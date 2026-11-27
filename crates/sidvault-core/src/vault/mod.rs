//! Format de fichier `.svault` et orchestration du coffre.
//!
//! Seul module de la crate à connaître la disposition binaire du fichier.
//! Il n'écrit ni ne lit aucun fichier : les octets entrent et sortent par
//! des tranches, `sidvault-agent` s'occupant des I/O.
//!
//! Une exception, explicite et bornée : [`backup`] porte la rotation des
//! sauvegardes, partagée par les deux écrivains du coffre. Sa partie
//! décisionnelle est pure comme le reste ; sa partie qui touche au système de
//! fichiers n'existe que si la fonctionnalité `fs` est activée, et n'est donc
//! pas compilée dans le crate par défaut. Voir l'en-tête de ce module.

pub mod backup;
pub mod blob;
pub mod header;

use std::collections::BTreeMap;

use crate::crypto::aead::{random_nonce, TAG_LEN};
use crate::crypto::kdf::{Argon2Params, M_KIB_MIN, P_MIN, T_MIN};
use crate::error::{Error, Result};
use crate::keyslot::{Credentials, Keyslot, KeyslotKind, MAX_KEYSLOTS};
use crate::model::{EntryId, EntryMeta, EntrySecret, VaultId};
use crate::recovery::{generate_recovery_key, RecoveryKey};
use crate::rng::{random_key, Rng};
use crate::secret::Key;

use blob::{open_index, seal_index, EntryRecord};
use header::Header;

/// Projection non secrète d'un keyslot, consultable sans déverrouiller le
/// coffre (`LockedVault::keyslots`) ou sur un coffre déjà déverrouillé
/// (`UnlockedVault::keyslots`).
///
/// Chaque champ ci-dessous est déjà en clair dans l'en-tête du fichier
/// `.svault` (`docs/format-svault.md` §2, §3) : `kind`, les paramètres
/// Argon2 et `label_id` n'ont jamais été chiffrés, qu'on détienne ou non les
/// facteurs de déverrouillage. Cette structure ne fait donc que les exposer
/// sous une forme pratique pour l'appelant — elle ne révèle rien de plus à
/// un attaquant qui ne détiendrait que le fichier. `argon2` est inclus pour
/// que l'appelant puisse décider s'il doit recalibrer les paramètres sur la
/// machine courante.
///
/// **Aucun champ secret ne doit jamais être ajouté à cette structure.** Le
/// sel, le nonce et la clé de coffre enveloppée (`wrapped`) doivent rester
/// exclusivement portés par [`Keyslot`] (`crate::keyslot`), jamais recopiés
/// ici : c'est précisément la garantie que documente ce commentaire, et
/// qu'une revue doit vérifier avant d'accepter un nouveau champ sur ce type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyslotInfo {
    /// Position du keyslot dans le fichier. Utilisable directement comme
    /// argument de [`UnlockedVault::remove_keyslot`].
    pub index: usize,
    /// Méthode de déverrouillage portée par ce slot.
    pub kind: KeyslotKind,
    /// Identifiant de machine pour un slot [`KeyslotKind::Machine`] ou
    /// [`KeyslotKind::Hello`], zéro pour tout autre type.
    pub label_id: u64,
    /// Paramètres Argon2id de ce slot, absents pour un slot
    /// [`KeyslotKind::Recovery`].
    pub argon2: Option<Argon2Params>,
}

/// Paramètres Argon2id présentés à [`Keyslot::create`] pour un keyslot de
/// récupération, qui n'en dérive rien.
///
/// [`Keyslot::create`] valide les paramètres qu'on lui donne avant de les
/// écarter pour un slot [`KeyslotKind::Recovery`], dont la dérivation est
/// HKDF-SHA256 et non Argon2id (spec §4.4) ; l'enregistrement écrit porte
/// alors trois zéros, comme l'exige `docs/format-svault.md` §3. N'importe
/// quel jeu valide conviendrait donc : le plancher des bornes admises évite
/// d'inventer un coût qui ne sera jamais payé, et évite surtout de laisser
/// croire, en recopiant les paramètres du slot mot de passe, que ce slot-ci
/// en dépend.
const ARGON2_INUTILISE_EN_RECUPERATION: Argon2Params = Argon2Params {
    m_kib: M_KIB_MIN,
    t: T_MIN,
    p: P_MIN,
};

fn projeter_keyslots(keyslots: &[Keyslot]) -> Vec<KeyslotInfo> {
    keyslots
        .iter()
        .enumerate()
        .map(|(index, slot)| KeyslotInfo {
            index,
            kind: slot.kind,
            label_id: slot.label_id,
            argon2: slot.argon2,
        })
        .collect()
}

/// Résout la clé de coffre correspondant aux facteurs fournis, parmi les
/// keyslots donnés.
///
/// Distingue les deux façons dont cette résolution peut échouer (spec
/// §4.2, §8) :
/// - [`Error::NoMatchingKeyslot`] si aucun keyslot de `keyslots` n'est du
///   type porté par `credentials` : ce coffre ne peut structurellement pas
///   s'ouvrir avec ce type de facteurs.
/// - [`Error::IntegrityFailure`] si au moins un keyslot de ce type existe
///   mais qu'aucun ne s'ouvre avec les facteurs fournis : le type de
///   facteur est le bon, sa valeur ne l'est pas.
///
/// Le type d'un keyslot est stocké en clair au premier octet de son
/// enregistrement de 128 octets (`docs/format-svault.md` §2, §3) : un
/// attaquant qui détient le fichier le lit directement sans avoir besoin
/// de cette distinction. Elle est en revanche précieuse pour un
/// utilisateur légitime, à qui elle évite de confondre « mauvais mot de
/// passe » et « ce coffre n'a pas un tel slot ».
///
/// Factorisée ici pour que [`LockedVault::unlock`] et
/// [`UnlockedVault::verify_credentials`] ne puissent plus diverger sur
/// cette distinction, comme ils l'ont fait par le passé.
fn resoudre_cle_de_coffre(
    keyslots: &[Keyslot],
    credentials: &Credentials,
    aad_core: &[u8],
) -> Result<Key> {
    let kind = credentials.kind();
    if !keyslots.iter().any(|s| s.kind == kind) {
        return Err(Error::NoMatchingKeyslot);
    }
    keyslots
        .iter()
        .filter(|s| s.kind == kind)
        .find_map(|s| s.unwrap_vault_key(credentials, aad_core).ok())
        .ok_or(Error::IntegrityFailure)
}

/// Coffre lu depuis un fichier, encore chiffré.
#[derive(Debug, Clone)]
pub struct LockedVault {
    header: Header,
    index_ciphertext: Vec<u8>,
    records: Vec<EntryRecord>,
}

impl LockedVault {
    /// Analyse un fichier `.svault` complet.
    ///
    /// Rejette tout octet résiduel : un fichier plus long que ce que son
    /// en-tête décrit est incohérent. Rejette également un `index_len`
    /// structurellement impossible (compris entre 1 et `TAG_LEN` exclu, un
    /// texte chiffré AEAD ne pouvant jamais être plus court qu'un tag) et
    /// un index vide annonçant pourtant des entrées.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let header = Header::decode(bytes)?;

        if header.index_len == 0 {
            if header.entry_count != 0 {
                // Un index vide ne peut décrire que zéro entrée.
                return Err(Error::Malformed);
            }
        } else if header.index_len < TAG_LEN as u64 {
            // Aucun texte chiffré AEAD ne peut faire moins que TAG_LEN
            // octets : cette longueur est structurellement impossible.
            return Err(Error::Malformed);
        }

        let debut_index = header.encoded_len();

        let fin_index = debut_index
            .checked_add(header.index_len as usize)
            .ok_or(Error::Malformed)?;
        if fin_index > bytes.len() {
            return Err(Error::Malformed);
        }

        let index_ciphertext = bytes[debut_index..fin_index].to_vec();
        let records = EntryRecord::decode_all(&bytes[fin_index..], header.entry_count)?;

        Ok(Self {
            header,
            index_ciphertext,
            records,
        })
    }

    /// Nombre d'octets précédant le premier enregistrement d'entrée.
    #[cfg(test)]
    pub(crate) fn taille_avant_corps_pour_test(&self) -> usize {
        self.header.encoded_len() + self.header.index_len as usize
    }

    /// Types de keyslots présents, dans l'ordre du fichier.
    pub fn keyslot_kinds(&self) -> Vec<KeyslotKind> {
        self.header.keyslots.iter().map(|s| s.kind).collect()
    }

    /// Énumère les keyslots de ce coffre sans le déverrouiller.
    ///
    /// Chaque [`KeyslotInfo`] ne porte que des champs déjà en clair dans
    /// l'en-tête (voir sa documentation) : cette méthode ne révèle rien
    /// qu'un attaquant tenant le fichier ne connaisse déjà. `index`
    /// correspond à la position attendue par
    /// [`UnlockedVault::remove_keyslot`] une fois le coffre déverrouillé.
    pub fn keyslots(&self) -> Vec<KeyslotInfo> {
        projeter_keyslots(&self.header.keyslots)
    }

    /// Compteur de génération porté par ce fichier.
    ///
    /// À comparer par l'appelant à un état qu'il conserve **en dehors** de
    /// ce fichier (spec §4.6) : une génération inférieure à la dernière
    /// connue signale un retour en arrière (rollback) accidentel — une
    /// mauvaise sauvegarde restaurée — ou un malware local peu sophistiqué
    /// qui l'ignore. Ce compteur **n'est pas une défense** contre un
    /// attaquant local déterminé, qui réécrit son compteur de génération en
    /// même temps que le reste du fichier : voir `docs/design.md` §4.6 pour
    /// le détail de pourquoi aucun état externe résistant à cet attaquant
    /// n'est disponible à un processus utilisateur sur Windows 11.
    pub fn generation(&self) -> u32 {
        self.header.generation
    }

    /// Indique si ce coffre contient un keyslot pour la machine donnée.
    ///
    /// C'est ce qui permet à l'agent de savoir s'il doit réclamer le
    /// fichier-clé ou se contenter de Windows Hello (spec §4.3).
    pub fn has_machine_slot(&self, label_id: u64) -> bool {
        self.header
            .keyslots
            .iter()
            .any(|s| s.kind == KeyslotKind::Machine && s.label_id == label_id)
    }

    /// Ouvre le coffre avec les facteurs fournis.
    ///
    /// Essaie chaque keyslot du type correspondant à `credentials`. Renvoie
    /// [`Error::NoMatchingKeyslot`] si aucun keyslot de ce type n'existe
    /// dans l'en-tête, et [`Error::IntegrityFailure`] si au moins un
    /// keyslot de ce type existe mais qu'aucun ne s'ouvre avec les facteurs
    /// fournis — les deux mêmes issues que
    /// [`UnlockedVault::verify_credentials`], via [`resoudre_cle_de_coffre`],
    /// le helper que les deux partagent.
    ///
    /// Une fois un keyslot ouvert, deux échecs distincts restent possibles
    /// et rapportent tous deux [`Error::VaultCorrupted`], jamais
    /// [`Error::IntegrityFailure`] : l'index chiffré n'authentifie pas, ou
    /// l'index et les corps d'entrées décrivent des ensembles différents.
    /// Ces deux phases n'existent que dans `unlock` — `verify_credentials`
    /// s'arrête avant, à la comparaison de la clé — donc lui seul peut
    /// renvoyer cette troisième variante (spec `docs/j2a-spec.md` §2.5).
    pub fn unlock(self, credentials: &Credentials) -> Result<UnlockedVault> {
        let aad_core = self.header.aad_core();

        let vault_key = resoudre_cle_de_coffre(&self.header.keyslots, credentials, &aad_core)?;

        // La clé de coffre est déjà retrouvée à ce point : tout échec
        // ci-dessous est une corruption du contenu, jamais un mauvais
        // facteur, et ne doit donc jamais remonter en `IntegrityFailure`,
        // qui redeviendrait ambigu entre les deux causes (spec §2.5).
        let metas = open_index(
            &vault_key,
            &self.header.aad_index(),
            &self.header.index_nonce,
            &self.index_ciphertext,
        )
        .map_err(|erreur| match erreur {
            Error::IntegrityFailure => Error::VaultCorrupted,
            autre => autre,
        })?;

        let nb_records = self.records.len();
        let records: BTreeMap<EntryId, EntryRecord> =
            self.records.into_iter().map(|r| (r.id, r)).collect();

        // `collect` dans une BTreeMap déduplique en silence : sans cette
        // comparaison, un fichier portant deux fois le même corps passerait
        // le contrôle de cohérence en n'en gardant qu'un. L'index et les
        // corps doivent décrire exactement le même ensemble, sans doublon.
        // La clé de coffre est déjà retrouvée ici aussi : cette incohérence
        // est elle aussi une corruption du contenu, pas un problème de
        // structure du fichier détectable sans clé — `VaultCorrupted`, pas
        // `Malformed`.
        if nb_records != records.len()
            || records.len() != metas.len()
            || metas.iter().any(|m| !records.contains_key(&m.id))
        {
            return Err(Error::VaultCorrupted);
        }

        Ok(UnlockedVault {
            vault_key,
            header: self.header,
            metas,
            records,
        })
    }
}

/// Coffre déverrouillé, détenant la clé de coffre.
pub struct UnlockedVault {
    vault_key: Key,
    header: Header,
    metas: Vec<EntryMeta>,
    records: BTreeMap<EntryId, EntryRecord>,
}

impl core::fmt::Debug for UnlockedVault {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("UnlockedVault")
            .field("vault_id", &self.header.vault_id)
            .field("entrees", &self.metas.len())
            .field("keyslots", &self.header.keyslots.len())
            .finish()
    }
}

impl UnlockedVault {
    /// Crée un coffre vide.
    ///
    /// Produit deux keyslots — mot de passe + fichier-clé, et récupération —
    /// et renvoie la clé de récupération. Celle-ci n'est conservée nulle
    /// part : c'est à l'appelant de la présenter immédiatement à
    /// l'impression du kit (spec §4.8).
    pub fn create(
        password: &[u8],
        keyfile: &[u8],
        argon2: Argon2Params,
        now_ms: i64,
        rng: &mut impl Rng,
    ) -> Result<(Self, RecoveryKey)> {
        let _ = now_ms; // Aucune entrée à horodater à la création.
        argon2.validate()?;

        let vault_key = random_key(rng);
        let vault_id = VaultId::generate(rng);
        let aad_core = header::aad_core_pour(&vault_id);

        let slot_mdp = Keyslot::create(
            &Credentials::PasswordKeyfile { password, keyfile },
            &vault_key,
            argon2,
            0,
            &aad_core,
            rng,
        )?;

        let recuperation = generate_recovery_key(rng);
        let slot_recup = Keyslot::create(
            &Credentials::Recovery { key: &recuperation },
            &vault_key,
            argon2,
            0,
            &aad_core,
            rng,
        )?;

        let header = Header {
            vault_id,
            index_nonce: random_nonce(rng),
            index_len: 0,
            entry_count: 0,
            generation: 0,
            keyslots: vec![slot_mdp, slot_recup],
        };

        Ok((
            Self {
                vault_key,
                header,
                metas: Vec::new(),
                records: BTreeMap::new(),
            },
            recuperation,
        ))
    }

    /// Identifiant du coffre.
    pub fn vault_id(&self) -> &VaultId {
        &self.header.vault_id
    }

    /// Clé de coffre, pour sceller ou ouvrir le fichier séparé des graines de
    /// portefeuille (`crate::wallet_seed`).
    ///
    /// N'existe que derrière la fonctionnalité `wallet-seed` — jamais activée
    /// par `sidvault-agent` (`crates/sidvault-agent/Cargo.toml`) : cette
    /// méthode n'est donc tout simplement pas compilée dans son binaire.
    /// C'est le seul moyen d'obtenir la clé de coffre brute depuis l'extérieur
    /// de ce module ; sans cette fonctionnalité, aucun code ne peut l'exiger.
    #[cfg(feature = "wallet-seed")]
    pub fn vault_key_for_wallet_seed(&self) -> &Key {
        &self.vault_key
    }

    /// Compteur de génération courant.
    ///
    /// Vaut `0` pour un coffre fraîchement créé et non encore sauvegardé ;
    /// [`serialize`](Self::serialize) l'incrémente avant de sceller l'index,
    /// donc un coffre créé puis sauvegardé une fois est à la génération `1`.
    ///
    /// À comparer par l'appelant à un état qu'il conserve **en dehors** de
    /// ce fichier (spec §4.6) : ce compteur détecte un retour en arrière
    /// accidentel — une mauvaise sauvegarde restaurée — ou un malware local
    /// peu sophistiqué qui l'ignore. Ce n'est **pas** une défense contre un
    /// attaquant local déterminé, qui réécrit son compteur de génération en
    /// même temps que le reste du fichier : voir `docs/design.md` §4.6 pour
    /// le détail.
    pub fn generation(&self) -> u32 {
        self.header.generation
    }

    /// Métadonnées de toutes les entrées.
    ///
    /// Ne contient jamais de secret : c'est ce que l'agent peut renvoyer à
    /// ses clients sans autorisation particulière (spec §5.1).
    pub fn list(&self) -> &[EntryMeta] {
        &self.metas
    }

    /// Déchiffre le corps secret d'une entrée.
    pub fn reveal(&self, id: &EntryId) -> Result<EntrySecret> {
        let record = self.records.get(id).ok_or(Error::EntryNotFound)?;
        record.open(&self.vault_key, &self.header.aad_core())
    }

    /// Énumère les keyslots de ce coffre.
    ///
    /// Chaque [`KeyslotInfo`] ne porte que des champs déjà en clair dans
    /// l'en-tête (voir sa documentation) : cette méthode ne révèle rien de
    /// plus que ce qu'un attaquant tenant le fichier connaît déjà. `index`
    /// est directement l'argument attendu par
    /// [`remove_keyslot`](Self::remove_keyslot) — sans lui, un appelant
    /// devrait lire les types de keyslots avant déverrouillage et transporter
    /// ce vecteur à travers `unlock` (qui consomme `self`), en espérant que
    /// les positions restent valides, ce qu'un `add_keyslot` entre-temps
    /// romprait.
    pub fn keyslots(&self) -> Vec<KeyslotInfo> {
        projeter_keyslots(&self.header.keyslots)
    }

    /// Revérifie que les facteurs fournis ouvrent bien la clé de coffre déjà
    /// tenue par cette instance, sans rien modifier.
    ///
    /// Renvoie [`Error::NoMatchingKeyslot`] si aucun keyslot de ce type de
    /// facteurs n'existe dans ce coffre, et [`Error::IntegrityFailure`] si un
    /// keyslot de ce type existe mais que les facteurs fournis sont
    /// incorrects — les deux mêmes issues que [`LockedVault::unlock`] pour
    /// ces deux mêmes causes, puisque les deux méthodes s'appuient sur le
    /// même helper, [`resoudre_cle_de_coffre`]. Cette méthode ne peut en
    /// revanche jamais renvoyer [`Error::VaultCorrupted`] : elle s'arrête à
    /// la comparaison de clé et n'atteint jamais l'index ni les corps
    /// d'entrées, seule zone où cette troisième variante peut apparaître.
    ///
    /// La comparaison entre la clé obtenue et celle déjà tenue par cette
    /// instance se fait en temps constant ([`Key`] implémente `PartialEq`
    /// via `subtle::ConstantTimeEq`, spec §4.4) : ce n'est pas un simple
    /// constat de succès de l'ouverture AEAD d'un keyslot quelconque du bon
    /// type, mais une vérification que les facteurs redonnent précisément
    /// *cette* clé de coffre. La clé candidate ([`Key`], qui implémente
    /// `ZeroizeOnDrop`) ne survit pas au delà de cette comparaison — comme
    /// [`Keyslot::unwrap_vault_key`] efface déjà ses copies intermédiaires.
    ///
    /// **Décision de politique volontairement absente d'ici** : cette
    /// méthode n'est câblée ni dans [`change_master_password`](Self::change_master_password),
    /// ni dans [`renew_recovery_key`](Self::renew_recovery_key), ni dans
    /// [`remove_keyslot`](Self::remove_keyslot). Décider si l'une de ces
    /// opérations destructrices doit exiger cette nouvelle preuve plutôt que
    /// de faire confiance à un coffre déjà déverrouillé est une décision de
    /// politique d'autorisation, tranchée par l'appelant, pas par cette
    /// bibliothèque. En mode direct, `sidvault change-mot-de-passe` la tranche
    /// en exigeant le mot de passe courant pour ouvrir le coffre.
    ///
    /// À ne pas confondre avec
    /// [`verifier_qu_un_slot_rend_la_cle_de_coffre`](Self::verifier_qu_un_slot_rend_la_cle_de_coffre),
    /// que les deux rotations appellent, elles : celle-là vérifie que le
    /// **nouveau** facteur rouvrira bien le coffre, ce qui est une garde
    /// contre la perte de données, pas une autorisation.
    pub fn verify_credentials(&self, credentials: &Credentials) -> Result<()> {
        let aad_core = self.header.aad_core();
        let candidate = resoudre_cle_de_coffre(&self.header.keyslots, credentials, &aad_core)?;
        if candidate == self.vault_key {
            Ok(())
        } else {
            // `candidate` sort de portée ici et s'efface (ZeroizeOnDrop).
            Err(Error::IntegrityFailure)
        }
    }

    /// Compare, en temps constant, la clé de coffre tenue par cette instance à
    /// celle tenue par une autre.
    ///
    /// Existe pour la vérification qui doit précéder l'écriture d'un keyslot
    /// réécrit : un fichier candidat, réanalysé depuis ses octets et
    /// déverrouillé par le facteur fraîchement réemballé, doit porter la
    /// **même** clé de coffre que l'instance qui l'a produit. C'est la
    /// propriété qu'énonce la spec §4.1 — « la clé de coffre ne change
    /// jamais » — et qu'un keyslot mal réécrit briserait, rendant illisible
    /// tout le contenu du coffre sans que rien ne le signale avant le
    /// déverrouillage suivant.
    ///
    /// Ne coûte **aucune dérivation** : les deux clés sont déjà en main de part
    /// et d'autre. Et ne révèle rien qu'un booléen : la comparaison passe par
    /// `Key: PartialEq`, c'est-à-dire `subtle::ConstantTimeEq` (spec §4.4).
    pub fn holds_same_vault_key(&self, other: &Self) -> bool {
        self.vault_key == other.vault_key
    }

    /// Crée l'entrée si son identifiant est inconnu, la remplace sinon.
    pub fn upsert(
        &mut self,
        mut meta: EntryMeta,
        secret: &EntrySecret,
        now_ms: i64,
        rng: &mut impl Rng,
    ) -> Result<()> {
        meta.updated_at = now_ms;
        let record = EntryRecord::seal(
            meta.id,
            secret,
            &self.vault_key,
            &self.header.aad_core(),
            rng,
        )?;

        match self.metas.iter_mut().find(|m| m.id == meta.id) {
            Some(existant) => *existant = meta,
            None => self.metas.push(meta),
        }
        self.records.insert(record.id, record);
        Ok(())
    }

    /// Supprime une entrée.
    pub fn remove(&mut self, id: &EntryId) -> Result<()> {
        if self.records.remove(id).is_none() {
            return Err(Error::EntryNotFound);
        }
        self.metas.retain(|m| m.id != *id);
        Ok(())
    }

    /// Ajoute un keyslot pour de nouveaux facteurs.
    ///
    /// N'affecte ni l'index ni les corps d'entrées : l'AAD des données ne
    /// dépend pas des keyslots (spec §4.2).
    ///
    /// Refuse un second keyslot `PasswordKeyfile` ou `Recovery` : ce sont
    /// des facteurs singuliers, dont la rotation a chacune sa propre méthode
    /// dédiée ([`change_master_password`](Self::change_master_password) et
    /// [`renew_recovery_key`](Self::renew_recovery_key)). En laisser survivre
    /// un second — l'ancien, potentiellement compromis — à côté du nouveau
    /// viderait la rotation de son intérêt. Les slots `Machine` restent
    /// librement ajoutables : chaque machine enrôlée a le sien.
    pub fn add_keyslot(
        &mut self,
        credentials: &Credentials,
        argon2: Argon2Params,
        label_id: u64,
        rng: &mut impl Rng,
    ) -> Result<()> {
        if self.header.keyslots.len() >= MAX_KEYSLOTS {
            return Err(Error::TooManyKeyslots);
        }
        let kind = credentials.kind();
        if matches!(kind, KeyslotKind::PasswordKeyfile | KeyslotKind::Recovery)
            && self.header.keyslots.iter().any(|s| s.kind == kind)
        {
            return Err(Error::DuplicateKeyslotKind);
        }
        let slot = Keyslot::create(
            credentials,
            &self.vault_key,
            argon2,
            label_id,
            &self.header.aad_core(),
            rng,
        )?;
        self.header.keyslots.push(slot);
        Ok(())
    }

    /// Retire un keyslot.
    ///
    /// Refuse toute suppression hors bornes ([`Error::NoSuchKeyslot`]), et
    /// toute suppression qui laisserait le coffre sans aucun keyslot
    /// `PasswordKeyfile` ni `Recovery` restant ([`Error::WouldStrandVault`]).
    /// Sur une machine non enrôlée, seul `PasswordKeyfile` ouvre le coffre
    /// (spec §4.3) ; sans lui ni la clé de récupération (spec §2), un
    /// coffre qui ne conserverait plus que des slots `Machine` mourrait
    /// avec la carte mère, par construction, sans porte de secours.
    pub fn remove_keyslot(&mut self, position: usize) -> Result<()> {
        if position >= self.header.keyslots.len() {
            return Err(Error::NoSuchKeyslot);
        }

        let survivrait = |kind: KeyslotKind| {
            self.header
                .keyslots
                .iter()
                .enumerate()
                .any(|(i, s)| i != position && s.kind == kind)
        };
        if !survivrait(KeyslotKind::PasswordKeyfile) && !survivrait(KeyslotKind::Recovery) {
            return Err(Error::WouldStrandVault);
        }

        self.header.keyslots.remove(position);
        Ok(())
    }

    /// Vérifie qu'un keyslot fraîchement fabriqué s'ouvre bien avec les
    /// facteurs qui l'ont produit **et** qu'il restitue exactement la clé de
    /// coffre tenue par cette instance — avant que l'appelant ne l'installe
    /// dans l'en-tête.
    ///
    /// C'est la garde qui empêche d'installer un keyslot inouvrable. Un slot
    /// mal emballé — données associées construites de travers, paramètres
    /// incohérents avec ceux inscrits — ne se découvrirait qu'au
    /// déverrouillage suivant, c'est-à-dire au moment précis où l'ancien
    /// facteur ne fonctionne déjà plus : la perte serait totale et
    /// irréversible. La vérifier ici coûte une dérivation, et supprime cette
    /// classe de défaut entière.
    ///
    /// La comparaison est en temps constant ([`Key`] implémente `PartialEq`
    /// via `subtle::ConstantTimeEq`, spec §4.4), comme dans
    /// [`verify_credentials`](Self::verify_credentials) : constater qu'une
    /// ouverture AEAD réussit ne suffirait pas, il faut que la clé retrouvée
    /// soit *celle-ci*.
    fn verifier_qu_un_slot_rend_la_cle_de_coffre(
        &self,
        slot: &Keyslot,
        credentials: &Credentials,
    ) -> Result<()> {
        let candidate = slot.unwrap_vault_key(credentials, &self.header.aad_core())?;
        if candidate == self.vault_key {
            Ok(())
        } else {
            // `candidate` sort de portée ici et s'efface (ZeroizeOnDrop).
            Err(Error::IntegrityFailure)
        }
    }

    /// Remplace le keyslot mot de passe + fichier-clé.
    ///
    /// Ne réécrit que 128 octets : la clé de coffre, elle, ne change jamais
    /// (spec §4.2). Tout autre slot `PasswordKeyfile` — l'API publique
    /// permet d'en créer plusieurs via `add_keyslot` — est supprimé : le
    /// laisser survivre permettrait à l'ancien mot de passe d'ouvrir encore
    /// le coffre après le changement.
    ///
    /// `argon2` est réinscrit dans le slot : c'est la porte d'entrée par
    /// laquelle un coffre calibré sur une machine plus modeste récupère un
    /// coût à la hauteur de la machine courante. L'appelant décide ce qu'il y
    /// met ; ce n'est pas cette bibliothèque qui mesure (`crate::crypto::kdf`
    /// n'a pas accès à l'horloge).
    ///
    /// Le nouveau slot est **vérifié avant d'être installé**
    /// ([`verifier_qu_un_slot_rend_la_cle_de_coffre`](Self::verifier_qu_un_slot_rend_la_cle_de_coffre)) :
    /// en cas d'échec, aucun keyslot n'est touché et l'ancien mot de passe
    /// continue d'ouvrir le coffre.
    pub fn change_master_password(
        &mut self,
        password: &[u8],
        keyfile: &[u8],
        argon2: Argon2Params,
        rng: &mut impl Rng,
    ) -> Result<()> {
        let position = self
            .header
            .keyslots
            .iter()
            .position(|s| s.kind == KeyslotKind::PasswordKeyfile)
            .ok_or(Error::NoMatchingKeyslot)?;

        let facteurs = Credentials::PasswordKeyfile { password, keyfile };
        let nouveau = Keyslot::create(
            &facteurs,
            &self.vault_key,
            argon2,
            0,
            &self.header.aad_core(),
            rng,
        )?;
        // Avant toute mutation de l'en-tête : un échec ici doit laisser le
        // coffre exactement dans l'état où il était.
        self.verifier_qu_un_slot_rend_la_cle_de_coffre(&nouveau, &facteurs)?;

        self.header.keyslots[position] = nouveau;

        let mut i = 0usize;
        self.header.keyslots.retain(|s| {
            let garder = i == position || s.kind != KeyslotKind::PasswordKeyfile;
            i += 1;
            garder
        });
        Ok(())
    }

    /// Tire une **nouvelle** clé de récupération et réemballe le keyslot de
    /// récupération autour d'elle. Renvoie la clé tirée, que rien ne conserve
    /// ailleurs : le coffre n'en garde que le keyslot qu'elle ouvre, jamais
    /// la clé (spec §4.2, §4.8). C'est à l'appelant de la présenter
    /// immédiatement, comme le fait [`create`](Self::create).
    ///
    /// C'est le seul remède à un kit de récupération perdu : la clé n'est pas
    /// récupérable depuis le fichier, il n'y a donc rien à réafficher — il
    /// faut en tirer une autre.
    ///
    /// Ne réécrit que 128 octets, pour la même raison que
    /// [`change_master_password`](Self::change_master_password) : la clé de
    /// coffre ne change pas, donc ni l'index ni les corps d'entrées ne sont
    /// retouchés. **L'ancienne clé cesse d'ouvrir le coffre dès que le
    /// fichier réécrit remplace l'ancien** — c'est l'objet même de
    /// l'opération, et c'est aussi pourquoi tout slot `Recovery`
    /// surnuméraire est supprimé au passage : en laisser survivre un
    /// laisserait valide le kit que l'on renouvelle précisément parce qu'il
    /// a pu fuiter.
    ///
    /// Un coffre qui ne portait **aucun** slot de récupération en reçoit un :
    /// c'est l'état d'un coffre dont ce slot a été retiré, et lui refuser un
    /// kit neuf n'aurait aucune justification. Cette opération ne peut donc
    /// jamais réduire le nombre de méthodes d'ouverture d'un coffre.
    ///
    /// Le nouveau slot est **vérifié avant d'être installé** : en cas
    /// d'échec, aucun keyslot n'est touché et l'ancienne clé — si elle est
    /// encore détenue — continue d'ouvrir le coffre.
    pub fn renew_recovery_key(&mut self, rng: &mut impl Rng) -> Result<RecoveryKey> {
        let position = self
            .header
            .keyslots
            .iter()
            .position(|s| s.kind == KeyslotKind::Recovery);
        if position.is_none() && self.header.keyslots.len() >= MAX_KEYSLOTS {
            return Err(Error::TooManyKeyslots);
        }

        let nouvelle = generate_recovery_key(rng);
        let facteurs = Credentials::Recovery { key: &nouvelle };
        let nouveau = Keyslot::create(
            &facteurs,
            &self.vault_key,
            ARGON2_INUTILISE_EN_RECUPERATION,
            0,
            &self.header.aad_core(),
            rng,
        )?;
        // `nouvelle` est un `SecretBytes<32>` : les chemins d'échec de ces
        // deux appels l'effacent en la détruisant, sans qu'un `?` nu ne
        // laisse survivre une clé de récupération en clair.
        self.verifier_qu_un_slot_rend_la_cle_de_coffre(&nouveau, &facteurs)?;

        match position {
            Some(position) => {
                self.header.keyslots[position] = nouveau;
                let mut i = 0usize;
                self.header.keyslots.retain(|s| {
                    let garder = i == position || s.kind != KeyslotKind::Recovery;
                    i += 1;
                    garder
                });
            }
            None => self.header.keyslots.push(nouveau),
        }
        Ok(nouvelle)
    }

    /// Sérialise le coffre complet.
    ///
    /// Un nonce d'index neuf est tiré à chaque appel : le contenu de
    /// l'index ayant pu changer, réutiliser le nonce briserait la sécurité
    /// du chiffrement par flot.
    ///
    /// Incrémente aussi le compteur de génération, par `saturating_add(1)`
    /// avant de sceller l'index — jamais un compteur enveloppant à `0`, qui
    /// ferait réapparaître silencieusement une génération déjà vue, et
    /// jamais un échec de sauvegarde à saturation : à `u32::MAX`, le
    /// compteur cesse simplement de progresser, et la détection de retour en
    /// arrière qui en dépend se dégrade silencieusement à partir de ce
    /// point. C'est très largement préférable à refuser à l'utilisateur la
    /// sauvegarde de son propre coffre pour cette raison — 2^32
    /// sauvegardes successives n'arriveront jamais en pratique.
    pub fn serialize(&mut self, rng: &mut impl Rng) -> Result<Vec<u8>> {
        self.header.generation = self.header.generation.saturating_add(1);
        let aad_index = self.header.aad_index();

        self.header.index_nonce = random_nonce(rng);
        let index = seal_index(
            &self.vault_key,
            &aad_index,
            &self.metas,
            &self.header.index_nonce,
        )?;

        self.header.index_len = index.len() as u64;
        self.header.entry_count = self.metas.len() as u32;

        // Échouer à l'écriture plutôt que produire un fichier que `parse`
        // refusera : le second cas ferait perdre le coffre en silence.
        if self.header.index_len > header::MAX_INDEX_LEN
            || self.header.entry_count > header::MAX_ENTRY_COUNT
        {
            return Err(Error::Malformed);
        }

        let mut out = self.header.encode();
        out.extend_from_slice(&index);
        // Les corps sont écrits dans l'ordre de l'index, pour que deux
        // sérialisations d'un même état produisent le même fichier.
        for m in &self.metas {
            let record = self.records.get(&m.id).ok_or(Error::Malformed)?;
            out.extend_from_slice(&record.encode());
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{EntryKind, EntryMeta};
    use crate::rng::TestRng;

    const MDP: &[u8] = b"un mot de passe maitre assez long";
    const KEYFILE: &[u8] = &[0x42; 32];
    const T0: i64 = 1_700_000_000_000;

    fn params() -> Argon2Params {
        Argon2Params {
            m_kib: 8192,
            t: 1,
            p: 1,
        }
    }

    fn creds() -> Credentials<'static> {
        Credentials::PasswordKeyfile {
            password: MDP,
            keyfile: KEYFILE,
        }
    }

    fn nouveau(rng: &mut TestRng) -> (UnlockedVault, RecoveryKey) {
        UnlockedVault::create(MDP, KEYFILE, params(), T0, rng).unwrap()
    }

    fn meta(rng: &mut TestRng, titre: &str) -> EntryMeta {
        EntryMeta {
            id: EntryId::generate(rng),
            kind: EntryKind::Login,
            title: titre.to_owned(),
            urls: vec![],
            username: Some("chris".to_owned()),
            folder: None,
            tags: vec![],
            created_at: T0,
            updated_at: T0,
        }
    }

    fn secret(mdp: &str) -> EntrySecret {
        EntrySecret {
            password: Some(mdp.to_owned()),
            note: None,
            totp: None,
        }
    }

    #[test]
    fn creation_produit_deux_keyslots() {
        let mut rng = TestRng::new(1);
        let (coffre, _) = nouveau(&mut rng);
        assert_eq!(coffre.header.keyslots.len(), 2);
        assert_eq!(coffre.header.keyslots[0].kind, KeyslotKind::PasswordKeyfile);
        assert_eq!(coffre.header.keyslots[1].kind, KeyslotKind::Recovery);
        assert!(coffre.list().is_empty());
    }

    #[test]
    fn cycle_complet_ecriture_lecture() {
        let mut rng = TestRng::new(2);
        let (mut coffre, _) = nouveau(&mut rng);
        let m = meta(&mut rng, "Banque");
        let id = m.id;
        coffre
            .upsert(m, &secret("correct-cheval"), T0, &mut rng)
            .unwrap();

        let octets = coffre.serialize(&mut rng).unwrap();
        let relu = LockedVault::parse(&octets)
            .unwrap()
            .unlock(&creds())
            .unwrap();

        assert_eq!(relu.list().len(), 1);
        assert_eq!(relu.list()[0].title, "Banque");
        assert_eq!(relu.reveal(&id).unwrap(), secret("correct-cheval"));
    }

    #[test]
    fn la_cle_de_recuperation_ouvre_seule_le_coffre() {
        let mut rng = TestRng::new(3);
        let (mut coffre, recuperation) = nouveau(&mut rng);
        let m = meta(&mut rng, "Courriel");
        let id = m.id;
        coffre
            .upsert(m, &secret("mdp-courriel"), T0, &mut rng)
            .unwrap();
        let octets = coffre.serialize(&mut rng).unwrap();

        let relu = LockedVault::parse(&octets)
            .unwrap()
            .unlock(&Credentials::Recovery { key: &recuperation })
            .unwrap();
        assert_eq!(relu.reveal(&id).unwrap(), secret("mdp-courriel"));
    }

    #[test]
    fn de_mauvais_facteurs_sont_refuses() {
        // Le slot PasswordKeyfile existe : un mauvais mot de passe est du
        // bon type de facteur mais d'une valeur incorrecte, donc
        // `IntegrityFailure`, pas `NoMatchingKeyslot`.
        let mut rng = TestRng::new(4);
        let (mut coffre, _) = nouveau(&mut rng);
        let octets = coffre.serialize(&mut rng).unwrap();
        let verrouille = LockedVault::parse(&octets).unwrap();

        let mauvais = Credentials::PasswordKeyfile {
            password: b"faux",
            keyfile: KEYFILE,
        };
        assert_eq!(
            verrouille.unlock(&mauvais).unwrap_err(),
            Error::IntegrityFailure
        );
    }

    #[test]
    fn un_type_de_facteur_absent_du_coffre_est_signale_distinctement() {
        // Cas que le test précédent est venu, à tort, faire tenir lieu :
        // un coffre fraîchement créé ne porte aucun slot Machine, donc
        // présenter des facteurs Machine doit rapporter `NoMatchingKeyslot`,
        // à distinguer d'un mauvais mot de passe sur un slot existant.
        let mut rng = TestRng::new(28);
        let (mut coffre, _) = nouveau(&mut rng);
        let octets = coffre.serialize(&mut rng).unwrap();
        let verrouille = LockedVault::parse(&octets).unwrap();

        let machine = Credentials::Machine {
            password: MDP,
            machine_secret: &[0xAB; 32],
        };
        assert_eq!(
            verrouille.unlock(&machine).unwrap_err(),
            Error::NoMatchingKeyslot
        );
    }

    #[test]
    fn un_mauvais_fichier_cle_est_une_integrity_failure() {
        // Même distinction que le mauvais mot de passe : le fichier-clé est
        // du bon type de facteur, la valeur fournie est simplement fausse.
        let mut rng = TestRng::new(29);
        let (mut coffre, _) = nouveau(&mut rng);
        let octets = coffre.serialize(&mut rng).unwrap();
        let verrouille = LockedVault::parse(&octets).unwrap();

        let mauvais = Credentials::PasswordKeyfile {
            password: MDP,
            keyfile: &[0x99; 32],
        };
        assert_eq!(
            verrouille.unlock(&mauvais).unwrap_err(),
            Error::IntegrityFailure
        );
    }

    /// Régression ciblée par cette révision : un index corrompu, ouvert
    /// avec les **bons** facteurs, ne doit jamais se confondre avec un
    /// mauvais mot de passe. La clé de coffre s'obtient normalement ici —
    /// la mutation ne porte que sur `index_ciphertext`, accessible depuis ce
    /// module puisque `tests` en est un sous-module — donc l'échec ne peut
    /// venir que de la phase suivante : l'authentification de l'index.
    #[test]
    fn un_index_corrompu_avec_les_bons_facteurs_est_un_vault_corrupted() {
        let mut rng = TestRng::new(32);
        let (mut coffre, _) = nouveau(&mut rng);
        coffre
            .upsert(meta(&mut rng, "A"), &secret("x"), T0, &mut rng)
            .unwrap();
        let octets = coffre.serialize(&mut rng).unwrap();

        let mut verrouille = LockedVault::parse(&octets).unwrap();
        verrouille.index_ciphertext[0] ^= 0x01;

        assert_eq!(
            verrouille.unlock(&creds()).unwrap_err(),
            Error::VaultCorrupted,
            "un index corrompu ouvert avec les bons facteurs a été confondu avec un mauvais mot \
             de passe"
        );
    }

    #[test]
    fn une_recuperation_sans_slot_de_recuperation_est_no_matching_keyslot() {
        // Le slot Recovery a été retiré : présenter une clé de récupération,
        // même valide par ailleurs, doit rapporter `NoMatchingKeyslot`, pas
        // `IntegrityFailure`.
        let mut rng = TestRng::new(30);
        let (mut coffre, recuperation) = nouveau(&mut rng);
        coffre.remove_keyslot(1).unwrap(); // Retire le slot Recovery.
        let octets = coffre.serialize(&mut rng).unwrap();
        let verrouille = LockedVault::parse(&octets).unwrap();

        assert_eq!(
            verrouille
                .unlock(&Credentials::Recovery { key: &recuperation })
                .unwrap_err(),
            Error::NoMatchingKeyslot
        );
    }

    /// Garde-fou contre la régression corrigée ici : `unlock` et
    /// `verify_credentials` doivent rapporter exactement la même variante
    /// d'erreur pour les mêmes mauvais facteurs, puisqu'ils s'appuient
    /// désormais tous les deux sur [`resoudre_cle_de_coffre`]. Ce test ne
    /// porte que sur cette phase commune : `verify_credentials` ne peut
    /// jamais atteindre `VaultCorrupted` (voir sa documentation), donc rien
    /// ici ne pourrait — ni ne doit — vérifier un accord sur cette
    /// troisième variante.
    #[test]
    fn unlock_et_verify_credentials_s_accordent_sur_les_memes_mauvais_facteurs() {
        let mut rng = TestRng::new(31);
        let (mut coffre, _) = nouveau(&mut rng);
        let octets = coffre.serialize(&mut rng).unwrap();

        let mauvais_mdp = Credentials::PasswordKeyfile {
            password: b"un mot de passe incorrect",
            keyfile: KEYFILE,
        };
        assert_eq!(
            LockedVault::parse(&octets)
                .unwrap()
                .unlock(&mauvais_mdp)
                .unwrap_err(),
            coffre.verify_credentials(&mauvais_mdp).unwrap_err(),
            "unlock et verify_credentials divergent sur un mauvais mot de passe"
        );

        let machine = Credentials::Machine {
            password: MDP,
            machine_secret: &[0xAB; 32],
        };
        assert_eq!(
            LockedVault::parse(&octets)
                .unwrap()
                .unlock(&machine)
                .unwrap_err(),
            coffre.verify_credentials(&machine).unwrap_err(),
            "unlock et verify_credentials divergent sur un type de facteur absent"
        );
    }

    #[test]
    fn enrolement_de_machine_puis_ouverture() {
        let mut rng = TestRng::new(5);
        let (mut coffre, _) = nouveau(&mut rng);
        let machine = Credentials::Machine {
            password: MDP,
            machine_secret: &[0xAB; 32],
        };
        coffre
            .add_keyslot(&machine, params(), 1234, &mut rng)
            .unwrap();

        let octets = coffre.serialize(&mut rng).unwrap();
        let verrouille = LockedVault::parse(&octets).unwrap();
        assert!(verrouille.has_machine_slot(1234));
        assert!(!verrouille.has_machine_slot(9999));
        assert!(verrouille.unlock(&machine).is_ok());
    }

    #[test]
    fn un_slot_hello_ouvre_le_coffre_sans_mot_de_passe_mais_ne_sert_pas_de_secours() {
        let mut rng = TestRng::new(51);
        let (mut coffre, _) = nouveau(&mut rng);
        let hello = Credentials::Hello {
            secret: &[0xCD; 32],
        };
        coffre.add_keyslot(&hello, params(), 42, &mut rng).unwrap();
        // Un second slot Hello (autre machine) est permis.
        coffre
            .add_keyslot(
                &Credentials::Hello {
                    secret: &[0xCE; 32],
                },
                params(),
                43,
                &mut rng,
            )
            .unwrap();

        let octets = coffre.serialize(&mut rng).unwrap();
        let verrouille = LockedVault::parse(&octets).unwrap();
        assert!(verrouille.clone().unlock(&hello).is_ok());
        assert_eq!(
            verrouille
                .unlock(&Credentials::Hello {
                    secret: &[0xCF; 32]
                })
                .unwrap_err(),
            Error::IntegrityFailure
        );

        // Retirer mot de passe et récupération en ne gardant que des slots
        // Hello laisserait le coffre lié à une seule puce : refusé.
        coffre.remove_keyslot(1).unwrap();
        assert_eq!(coffre.remove_keyslot(0), Err(Error::WouldStrandVault));
    }

    #[test]
    fn changement_de_mot_de_passe_conserve_le_contenu() {
        let mut rng = TestRng::new(6);
        let (mut coffre, _) = nouveau(&mut rng);
        let m = meta(&mut rng, "Banque");
        let id = m.id;
        coffre.upsert(m, &secret("inchange"), T0, &mut rng).unwrap();

        coffre
            .change_master_password(b"nouveau mot de passe maitre", KEYFILE, params(), &mut rng)
            .unwrap();
        let octets = coffre.serialize(&mut rng).unwrap();
        let verrouille = LockedVault::parse(&octets).unwrap();

        // Le slot PasswordKeyfile existe toujours (renouvelé) : l'ancien mot
        // de passe est du bon type mais d'une valeur qui n'est plus la
        // bonne, donc `IntegrityFailure`, pas `NoMatchingKeyslot`.
        assert_eq!(
            verrouille.clone().unlock(&creds()).unwrap_err(),
            Error::IntegrityFailure
        );
        let relu = verrouille
            .unlock(&Credentials::PasswordKeyfile {
                password: b"nouveau mot de passe maitre",
                keyfile: KEYFILE,
            })
            .unwrap();
        assert_eq!(relu.reveal(&id).unwrap(), secret("inchange"));
    }

    #[test]
    fn le_changement_de_mot_de_passe_neutralise_tout_ancien_slot() {
        // `add_keyslot` refuse désormais un second slot `PasswordKeyfile`
        // (voir `ajouter_un_second_slot_mot_de_passe_est_refuse`) : ce n'est
        // donc plus la voie publique par laquelle un tel doublon peut
        // apparaître. Mais un fichier produit par une version antérieure de
        // ce format — avant cette restriction — pourrait encore en porter
        // un ; on construit ce cas directement sur le champ privé du header
        // pour vérifier que `change_master_password` continue de tous les
        // neutraliser, pas seulement le premier trouvé.
        let mut rng = TestRng::new(16);
        let (mut coffre, _) = nouveau(&mut rng);
        let second: &[u8] = b"un deuxieme mot de passe maitre";
        let slot_second = Keyslot::create(
            &Credentials::PasswordKeyfile {
                password: second,
                keyfile: KEYFILE,
            },
            &coffre.vault_key,
            params(),
            0,
            &coffre.header.aad_core(),
            &mut rng,
        )
        .unwrap();
        coffre.header.keyslots.push(slot_second);

        coffre
            .change_master_password(b"le nouveau mot de passe", KEYFILE, params(), &mut rng)
            .unwrap();
        let octets = coffre.serialize(&mut rng).unwrap();
        let verrouille = LockedVault::parse(&octets).unwrap();

        assert!(
            verrouille.clone().unlock(&creds()).is_err(),
            "l'ancien mot de passe ouvre encore"
        );
        assert!(
            verrouille
                .clone()
                .unlock(&Credentials::PasswordKeyfile {
                    password: second,
                    keyfile: KEYFILE
                })
                .is_err(),
            "le second ancien mot de passe ouvre encore"
        );
        assert!(verrouille
            .unlock(&Credentials::PasswordKeyfile {
                password: b"le nouveau mot de passe",
                keyfile: KEYFILE
            })
            .is_ok());
    }

    /// Propriété centrale des deux rotations (spec §4.2) : **la clé de coffre
    /// ne change pas**, seule son enveloppe change. On le constate sans jamais
    /// exposer la clé : l'identifiant du coffre est inchangé, l'entrée se
    /// déchiffre à l'identique, et les corps d'entrées sont **binairement**
    /// identiques d'un fichier à l'autre — ce qui serait impossible si la clé
    /// avait changé, puisqu'il aurait fallu rescellers chaque corps.
    #[test]
    fn les_deux_rotations_ne_changent_ni_la_cle_de_coffre_ni_l_identifiant() {
        let mut rng = TestRng::new(40);
        let (mut coffre, _) = nouveau(&mut rng);
        let m = meta(&mut rng, "Banque");
        let id = m.id;
        coffre.upsert(m, &secret("inchange"), T0, &mut rng).unwrap();

        let avant = coffre.serialize(&mut rng).unwrap();
        let id_de_coffre = *coffre.vault_id();
        let debut_avant = LockedVault::parse(&avant)
            .unwrap()
            .taille_avant_corps_pour_test();

        coffre
            .change_master_password(b"un tout nouveau mot de passe", KEYFILE, params(), &mut rng)
            .unwrap();
        let nouvelle_recuperation = coffre.renew_recovery_key(&mut rng).unwrap();
        let apres = coffre.serialize(&mut rng).unwrap();

        assert_eq!(
            coffre.vault_id(),
            &id_de_coffre,
            "l'identifiant du coffre a changé"
        );

        let debut_apres = LockedVault::parse(&apres)
            .unwrap()
            .taille_avant_corps_pour_test();
        assert_eq!(
            &avant[debut_avant..],
            &apres[debut_apres..],
            "les corps d'entrées ont été rescellés : la clé de coffre a changé"
        );

        for facteurs in [
            Credentials::PasswordKeyfile {
                password: b"un tout nouveau mot de passe",
                keyfile: KEYFILE,
            },
            Credentials::Recovery {
                key: &nouvelle_recuperation,
            },
        ] {
            let relu = LockedVault::parse(&apres)
                .unwrap()
                .unlock(&facteurs)
                .unwrap();
            assert_eq!(relu.vault_id(), &id_de_coffre);
            assert_eq!(relu.reveal(&id).unwrap(), secret("inchange"));
        }
    }

    #[test]
    fn renouveler_la_cle_de_recuperation_invalide_l_ancienne_et_valide_la_nouvelle() {
        let mut rng = TestRng::new(41);
        let (mut coffre, ancienne) = nouveau(&mut rng);
        coffre
            .upsert(meta(&mut rng, "Courriel"), &secret("x"), T0, &mut rng)
            .unwrap();

        let nouvelle = coffre.renew_recovery_key(&mut rng).unwrap();
        assert_ne!(
            ancienne, nouvelle,
            "le renouvellement a rendu la même clé qu'avant"
        );
        let octets = coffre.serialize(&mut rng).unwrap();
        let verrouille = LockedVault::parse(&octets).unwrap();

        // Un slot Recovery existe toujours (renouvelé) : l'ancienne clé est du
        // bon type de facteur mais d'une valeur qui n'est plus la bonne, donc
        // `IntegrityFailure`, pas `NoMatchingKeyslot`.
        assert_eq!(
            verrouille
                .clone()
                .unlock(&Credentials::Recovery { key: &ancienne })
                .unwrap_err(),
            Error::IntegrityFailure,
            "l'ancienne clé de récupération ouvre encore le coffre"
        );
        assert!(verrouille
            .unlock(&Credentials::Recovery { key: &nouvelle })
            .is_ok());
    }

    #[test]
    fn le_renouvellement_conserve_le_mot_de_passe_maitre_et_le_nombre_de_slots() {
        let mut rng = TestRng::new(42);
        let (mut coffre, _) = nouveau(&mut rng);
        let avant = coffre.keyslots().len();

        let _ = coffre.renew_recovery_key(&mut rng).unwrap();
        assert_eq!(
            coffre.keyslots().len(),
            avant,
            "le renouvellement a changé le nombre de keyslots"
        );
        assert!(
            coffre.verify_credentials(&creds()).is_ok(),
            "le renouvellement a touché au keyslot mot de passe"
        );
    }

    /// Un slot de récupération renouvelé doit toujours porter trois zéros à la
    /// place des paramètres Argon2 (`docs/format-svault.md` §3) : les
    /// paramètres présentés à `Keyslot::create` ne servent qu'à sa validation
    /// et ne doivent jamais atteindre l'enregistrement.
    #[test]
    fn un_slot_de_recuperation_renouvele_ne_porte_aucun_parametre_argon2() {
        let mut rng = TestRng::new(43);
        let (mut coffre, _) = nouveau(&mut rng);
        let _ = coffre.renew_recovery_key(&mut rng).unwrap();

        let slot = coffre
            .header
            .keyslots
            .iter()
            .find(|s| s.kind == KeyslotKind::Recovery)
            .expect("le slot de récupération existe");
        assert!(slot.argon2.is_none());
        let record = slot.to_record();
        assert_eq!(&record[4..16], &[0u8; 12], "paramètres Argon2 non nuls");
        // Et l'enregistrement doit se relire : un lecteur conforme rejette un
        // slot Recovery portant des paramètres Argon2.
        assert_eq!(Keyslot::from_record(&record).unwrap(), *slot);
    }

    #[test]
    fn un_renouvellement_sur_un_coffre_sans_slot_de_recuperation_en_cree_un() {
        // Cas d'un coffre dont le slot de récupération a été retiré : lui
        // refuser un kit neuf n'aurait aucune justification, et une rotation
        // ne doit jamais réduire le nombre de méthodes d'ouverture.
        let mut rng = TestRng::new(44);
        let (mut coffre, _) = nouveau(&mut rng);
        coffre.remove_keyslot(1).unwrap(); // Retire le slot Recovery.
        assert!(!coffre
            .keyslots()
            .iter()
            .any(|i| i.kind == KeyslotKind::Recovery));

        let cle = coffre.renew_recovery_key(&mut rng).unwrap();
        let octets = coffre.serialize(&mut rng).unwrap();
        assert!(LockedVault::parse(&octets)
            .unwrap()
            .unlock(&Credentials::Recovery { key: &cle })
            .is_ok());
    }

    #[test]
    fn le_renouvellement_neutralise_tout_ancien_slot_de_recuperation() {
        // Même construction que
        // `le_changement_de_mot_de_passe_neutralise_tout_ancien_slot` : un
        // second slot `Recovery` n'est plus produisible par l'API publique,
        // mais un fichier d'une version antérieure pourrait en porter un, et le
        // laisser survivre laisserait valide un kit que l'on renouvelle.
        let mut rng = TestRng::new(45);
        let (mut coffre, premiere) = nouveau(&mut rng);
        let seconde = generate_recovery_key(&mut rng);
        let slot_second = Keyslot::create(
            &Credentials::Recovery { key: &seconde },
            &coffre.vault_key,
            params(),
            0,
            &coffre.header.aad_core(),
            &mut rng,
        )
        .unwrap();
        coffre.header.keyslots.push(slot_second);

        let troisieme = coffre.renew_recovery_key(&mut rng).unwrap();
        let octets = coffre.serialize(&mut rng).unwrap();
        let verrouille = LockedVault::parse(&octets).unwrap();

        for (ancienne, nom) in [(&premiere, "la première"), (&seconde, "la seconde")] {
            assert!(
                verrouille
                    .clone()
                    .unlock(&Credentials::Recovery { key: ancienne })
                    .is_err(),
                "{nom} ancienne clé de récupération ouvre encore"
            );
        }
        assert!(verrouille
            .unlock(&Credentials::Recovery { key: &troisieme })
            .is_ok());
        assert_eq!(
            coffre
                .keyslots()
                .iter()
                .filter(|i| i.kind == KeyslotKind::Recovery)
                .count(),
            1,
            "un slot de récupération surnuméraire a survécu"
        );
    }

    /// Le changement de mot de passe réinscrit les paramètres Argon2 fournis :
    /// c'est ce qui permet à un coffre calibré sur une machine plus modeste de
    /// récupérer un coût à la hauteur de la machine courante.
    #[test]
    fn le_changement_de_mot_de_passe_reinscrit_les_parametres_argon2_fournis() {
        let mut rng = TestRng::new(46);
        let (mut coffre, _) = nouveau(&mut rng);
        let plus_cher = Argon2Params {
            m_kib: 32_768,
            t: 3,
            p: 2,
        };
        assert_ne!(plus_cher, params());

        coffre
            .change_master_password(
                b"le nouveau mot de passe maitre",
                KEYFILE,
                plus_cher,
                &mut rng,
            )
            .unwrap();

        let inscrits = coffre
            .keyslots()
            .into_iter()
            .find(|i| i.kind == KeyslotKind::PasswordKeyfile)
            .and_then(|i| i.argon2)
            .expect("le slot mot de passe porte des paramètres Argon2");
        assert_eq!(inscrits, plus_cher);

        // Et le slot s'ouvre réellement avec ces paramètres-là, relus depuis un
        // fichier sérialisé.
        let octets = coffre.serialize(&mut rng).unwrap();
        assert!(LockedVault::parse(&octets)
            .unwrap()
            .unlock(&Credentials::PasswordKeyfile {
                password: b"le nouveau mot de passe maitre",
                keyfile: KEYFILE,
            })
            .is_ok());
    }

    /// Un changement de mot de passe qui échoue ne doit rien laisser derrière
    /// lui : ni keyslot à demi remplacé, ni ancien mot de passe invalidé.
    #[test]
    fn un_changement_de_mot_de_passe_qui_echoue_ne_touche_a_rien() {
        let mut rng = TestRng::new(47);
        let (mut coffre, _) = nouveau(&mut rng);
        let keyslots_avant = coffre.header.keyslots.clone();

        let hors_bornes = Argon2Params {
            m_kib: 1024, // sous M_KIB_MIN
            t: 1,
            p: 1,
        };
        assert_eq!(
            coffre
                .change_master_password(b"un nouveau mot de passe", KEYFILE, hors_bornes, &mut rng)
                .unwrap_err(),
            Error::InvalidKdfParams
        );

        assert_eq!(
            coffre.header.keyslots, keyslots_avant,
            "les keyslots ont été touchés malgré l'échec"
        );
        assert!(
            coffre.verify_credentials(&creds()).is_ok(),
            "l'ancien mot de passe a été invalidé par un changement raté"
        );
    }

    /// Garde-fou explicite sur la règle « jamais le dernier keyslot » : après
    /// les deux rotations, un coffre conserve au moins une méthode d'ouverture
    /// utilisable, et le retrait du dernier reste refusé.
    #[test]
    fn une_rotation_laisse_toujours_une_methode_d_ouverture_et_le_dernier_retrait_reste_refuse() {
        let mut rng = TestRng::new(48);
        let (mut coffre, _) = nouveau(&mut rng);
        coffre
            .change_master_password(b"mot de passe apres rotation", KEYFILE, params(), &mut rng)
            .unwrap();
        let cle = coffre.renew_recovery_key(&mut rng).unwrap();

        assert!(coffre
            .keyslots()
            .iter()
            .any(|i| matches!(i.kind, KeyslotKind::PasswordKeyfile | KeyslotKind::Recovery)));

        // Retirer la récupération reste permis : le mot de passe suffit.
        let position = coffre
            .keyslots()
            .iter()
            .find(|i| i.kind == KeyslotKind::Recovery)
            .unwrap()
            .index;
        coffre.remove_keyslot(position).unwrap();

        // Il ne reste que le slot mot de passe : le retirer stranderait le
        // coffre, et détruirait tous les mots de passe qu'il contient.
        let derniere = coffre
            .keyslots()
            .iter()
            .find(|i| i.kind == KeyslotKind::PasswordKeyfile)
            .unwrap()
            .index;
        assert_eq!(
            coffre.remove_keyslot(derniere).unwrap_err(),
            Error::WouldStrandVault
        );

        // Un renouvellement rend ensuite le coffre récupérable de nouveau.
        let autre = coffre.renew_recovery_key(&mut rng).unwrap();
        assert_ne!(cle, autre);
        assert_eq!(coffre.keyslots().len(), 2);
    }

    #[test]
    fn suppression_d_entree() {
        let mut rng = TestRng::new(7);
        let (mut coffre, _) = nouveau(&mut rng);
        let m = meta(&mut rng, "Temporaire");
        let id = m.id;
        coffre.upsert(m, &secret("x"), T0, &mut rng).unwrap();
        assert_eq!(coffre.list().len(), 1);

        coffre.remove(&id).unwrap();
        assert!(coffre.list().is_empty());
        assert_eq!(coffre.reveal(&id).unwrap_err(), Error::EntryNotFound);
        assert_eq!(coffre.remove(&id).unwrap_err(), Error::EntryNotFound);
    }

    #[test]
    fn mise_a_jour_d_entree_existante() {
        let mut rng = TestRng::new(8);
        let (mut coffre, _) = nouveau(&mut rng);
        let m = meta(&mut rng, "Site");
        let id = m.id;
        coffre
            .upsert(m.clone(), &secret("ancien"), T0, &mut rng)
            .unwrap();
        coffre
            .upsert(m, &secret("nouveau"), T0 + 1000, &mut rng)
            .unwrap();

        assert_eq!(coffre.list().len(), 1, "un doublon a été créé");
        assert_eq!(coffre.list()[0].updated_at, T0 + 1000);
        assert_eq!(coffre.reveal(&id).unwrap(), secret("nouveau"));
    }

    #[test]
    fn retirer_le_dernier_keyslot_est_refuse() {
        let mut rng = TestRng::new(9);
        let (mut coffre, _) = nouveau(&mut rng);
        // Retire la récupération : le mot de passe + fichier-clé suffit
        // encore, ce retrait est donc légitime.
        coffre.remove_keyslot(1).unwrap();
        // Il ne reste que le slot mot de passe + fichier-clé : le retirer
        // stranderait le coffre, pas juste une position hors bornes.
        assert_eq!(
            coffre.remove_keyslot(0).unwrap_err(),
            Error::WouldStrandVault
        );
        assert_eq!(coffre.remove_keyslot(5).unwrap_err(), Error::NoSuchKeyslot);
    }

    #[test]
    fn retirer_le_dernier_mot_de_passe_ou_recuperation_est_refuse_meme_avec_un_slot_machine() {
        // Un coffre qui ne conserverait que des slots `Machine` est
        // inouvrable sur une machine non enrôlée (spec §4.3) et non
        // récupérable via le kit papier (spec §2) : c'est un coffre mort,
        // pas un cas d'usage légitime.
        let mut rng = TestRng::new(22);
        let (mut coffre, _) = nouveau(&mut rng);
        let machine = Credentials::Machine {
            password: MDP,
            machine_secret: &[0xAB; 32],
        };
        coffre.add_keyslot(&machine, params(), 1, &mut rng).unwrap();
        // Ordre des slots : [PasswordKeyfile, Recovery, Machine].
        coffre.remove_keyslot(1).unwrap(); // Recovery : le mot de passe suffit encore.
        assert_eq!(
            coffre.remove_keyslot(0).unwrap_err(),
            Error::WouldStrandVault,
            "il ne resterait qu'un slot Machine"
        );
    }

    #[test]
    fn ajouter_un_second_slot_mot_de_passe_est_refuse() {
        // `change_master_password` est la voie dédiée à la rotation ; un
        // second slot `PasswordKeyfile` ajouté à côté du premier laisserait
        // un ancien mot de passe potentiellement compromis encore valide.
        let mut rng = TestRng::new(23);
        let (mut coffre, _) = nouveau(&mut rng);
        let second = Credentials::PasswordKeyfile {
            password: b"un second mot de passe maitre",
            keyfile: KEYFILE,
        };
        assert_eq!(
            coffre
                .add_keyslot(&second, params(), 0, &mut rng)
                .unwrap_err(),
            Error::DuplicateKeyslotKind
        );
    }

    #[test]
    fn ajouter_un_second_slot_de_recuperation_est_refuse() {
        // Un second kit de récupération laisserait le premier — celui que
        // l'utilisateur régénère précisément parce qu'il a peut-être fuité —
        // pleinement valide.
        let mut rng = TestRng::new(24);
        let (mut coffre, _) = nouveau(&mut rng);
        let cle = generate_recovery_key(&mut rng);
        assert_eq!(
            coffre
                .add_keyslot(&Credentials::Recovery { key: &cle }, params(), 0, &mut rng)
                .unwrap_err(),
            Error::DuplicateKeyslotKind
        );
    }

    #[test]
    fn ajouter_un_slot_ne_rechiffre_pas_le_contenu() {
        // Propriété de la spec §4.2 : l'AAD des données ne dépend pas des
        // keyslots, donc l'index et les entrées restent inchangés.
        let mut rng = TestRng::new(10);
        let (mut coffre, _) = nouveau(&mut rng);
        coffre
            .upsert(meta(&mut rng, "A"), &secret("x"), T0, &mut rng)
            .unwrap();
        let avant = coffre.records.clone();

        coffre
            .add_keyslot(
                &Credentials::Machine {
                    password: MDP,
                    machine_secret: &[1u8; 32],
                },
                params(),
                7,
                &mut rng,
            )
            .unwrap();
        assert_eq!(
            coffre.records, avant,
            "les corps d'entrées ont été réécrits"
        );
    }

    #[test]
    fn un_fichier_altere_est_detecte() {
        let mut rng = TestRng::new(11);
        let (mut coffre, _) = nouveau(&mut rng);
        coffre
            .upsert(meta(&mut rng, "A"), &secret("x"), T0, &mut rng)
            .unwrap();
        let octets = coffre.serialize(&mut rng).unwrap();

        // Altération d'un octet de l'identifiant de coffre : tout doit casser.
        let mut altere = octets.clone();
        altere[16] ^= 0x01;
        let resultat = LockedVault::parse(&altere).and_then(|v| v.unlock(&creds()));
        assert!(
            resultat.is_err(),
            "identifiant de coffre falsifié et pourtant accepté"
        );
    }

    #[test]
    fn une_creation_est_a_la_generation_zero_puis_incremente_a_chaque_sauvegarde() {
        let mut rng = TestRng::new(25);
        let (mut coffre, _) = nouveau(&mut rng);
        assert_eq!(
            coffre.generation(),
            0,
            "un coffre créé mais jamais sauvegardé"
        );

        let premier = coffre.serialize(&mut rng).unwrap();
        assert_eq!(coffre.generation(), 1);
        assert_eq!(LockedVault::parse(&premier).unwrap().generation(), 1);

        let second = coffre.serialize(&mut rng).unwrap();
        assert_eq!(coffre.generation(), 2);
        assert_eq!(LockedVault::parse(&second).unwrap().generation(), 2);
    }

    /// La propriété de sécurité que ce compteur existe pour rendre
    /// détectable : un fichier dont la génération inscrite dans l'en-tête a
    /// été ramenée en arrière — par exemple par la restauration d'une
    /// sauvegarde plus ancienne, ou par un attaquant — ne doit plus
    /// s'authentifier, alors même que le reste du fichier (index, entrées)
    /// est parfaitement cohérent avec lui-même. Sans lier `generation` à
    /// l'AAD de l'index, ce test échouerait : décrémenter un simple champ
    /// structurel n'aurait aucun effet sur le déchiffrement.
    ///
    /// Les facteurs fournis ici sont les **bons** : le keyslot s'ouvre sans
    /// difficulté, et seule l'authentification de l'index échoue ensuite à
    /// cause de l'AAD qui ne correspond plus. C'est donc exactement la
    /// phase que [`Error::VaultCorrupted`] couvre, pas un mot de passe
    /// incorrect : avant cette révision, ce test attendait à tort
    /// `IntegrityFailure`, ce qui aurait fait traiter un retour en arrière
    /// avéré comme une simple erreur de saisie (spec `docs/j2a-spec.md`
    /// §2.5).
    #[test]
    fn decrementer_la_generation_dans_le_fichier_est_detecte() {
        let mut rng = TestRng::new(26);
        let (mut coffre, _) = nouveau(&mut rng);
        coffre
            .upsert(meta(&mut rng, "A"), &secret("x"), T0, &mut rng)
            .unwrap();
        let _ = coffre.serialize(&mut rng).unwrap(); // génération 1

        coffre
            .upsert(meta(&mut rng, "A"), &secret("y"), T0 + 1, &mut rng)
            .unwrap();
        let mut octets = coffre.serialize(&mut rng).unwrap(); // génération 2
        assert_eq!(coffre.generation(), 2);

        // Décrémente uniquement le compteur de génération, en place, offset
        // 84 du préfixe d'en-tête, sans toucher à rien d'autre.
        let actuelle = u32::from_le_bytes(octets[84..88].try_into().unwrap());
        octets[84..88].copy_from_slice(&(actuelle - 1).to_le_bytes());

        let resultat = LockedVault::parse(&octets).unwrap().unlock(&creds());
        assert_eq!(
            resultat.unwrap_err(),
            Error::VaultCorrupted,
            "une génération antérieure épinglée dans le fichier n'a pas été détectée"
        );
    }

    /// L'asymétrie de l'AAD (§4.6) : l'index est lié à la génération, les
    /// corps d'entrées ne le sont pas. Une sauvegarde qui n'incrémente que
    /// la génération, sans toucher au contenu des entrées, doit produire des
    /// enregistrements d'entrée strictement identiques, nonce compris. S'ils
    /// avaient été rescellés, ne serait-ce qu'avec le même clair, leur nonce
    /// aléatoire aurait changé et cette égalité échouerait : c'est ce qui
    /// prouve qu'une sauvegarde reste en O(changé), pas O(tout le coffre).
    #[test]
    fn les_corps_d_entree_restent_identiques_a_travers_une_sauvegarde_qui_ne_fait_qu_incrementer_la_generation(
    ) {
        let mut rng = TestRng::new(27);
        let (mut coffre, _) = nouveau(&mut rng);
        coffre
            .upsert(meta(&mut rng, "A"), &secret("x"), T0, &mut rng)
            .unwrap();

        let premier = coffre.serialize(&mut rng).unwrap();
        let second = coffre.serialize(&mut rng).unwrap();
        assert_ne!(
            premier, second,
            "la génération et le nonce d'index doivent faire changer le fichier"
        );

        let debut_1 = LockedVault::parse(&premier)
            .unwrap()
            .taille_avant_corps_pour_test();
        let debut_2 = LockedVault::parse(&second)
            .unwrap()
            .taille_avant_corps_pour_test();

        assert_eq!(
            &premier[debut_1..],
            &second[debut_2..],
            "les corps d'entrée ont changé alors que seule la génération a été incrémentée"
        );
    }

    #[test]
    fn un_corps_duplique_est_rejete() {
        // `collect` dans une `BTreeMap` déduplique en silence : sans
        // comparer le nombre de corps lus au nombre d'ids distincts, un
        // fichier portant deux fois le même enregistrement passerait le
        // contrôle de cohérence.
        let mut rng = TestRng::new(17);
        let (mut coffre, _) = nouveau(&mut rng);
        coffre
            .upsert(meta(&mut rng, "A"), &secret("x"), T0, &mut rng)
            .unwrap();
        let octets = coffre.serialize(&mut rng).unwrap();

        // Le fichier contient un seul enregistrement, après l'en-tête et
        // l'index. On le recopie et on annonce deux entrées.
        let debut_corps = LockedVault::parse(&octets)
            .unwrap()
            .taille_avant_corps_pour_test();
        let corps = octets[debut_corps..].to_vec();

        let mut altere = octets.clone();
        altere.extend_from_slice(&corps);
        // entry_count est un u32 LE à l'offset 80 de l'en-tête.
        altere[80..84].copy_from_slice(&2u32.to_le_bytes());

        // La clé de coffre s'obtient normalement avant ce contrôle : c'est
        // une corruption du contenu déjà déverrouillé, pas un défaut de
        // structure détectable sans clé — `VaultCorrupted`, pas `Malformed`.
        assert_eq!(
            LockedVault::parse(&altere)
                .and_then(|v| v.unlock(&creds()))
                .unwrap_err(),
            Error::VaultCorrupted,
            "un corps dupliqué passe le contrôle de cohérence"
        );
    }

    #[test]
    fn octets_residuels_rejetes() {
        let mut rng = TestRng::new(12);
        let (mut coffre, _) = nouveau(&mut rng);
        let mut octets = coffre.serialize(&mut rng).unwrap();
        octets.push(0);
        assert_eq!(LockedVault::parse(&octets).unwrap_err(), Error::Malformed);
    }

    #[test]
    fn troncature_rejetee_sans_paniquer() {
        let mut rng = TestRng::new(13);
        let (mut coffre, _) = nouveau(&mut rng);
        coffre
            .upsert(meta(&mut rng, "A"), &secret("x"), T0, &mut rng)
            .unwrap();
        let octets = coffre.serialize(&mut rng).unwrap();
        for longueur in 0..octets.len() {
            assert!(
                LockedVault::parse(&octets[..longueur]).is_err(),
                "tronqué à {longueur} octets et pourtant accepté"
            );
        }
    }

    #[test]
    fn index_len_trop_court_rejete() {
        // Aucun texte chiffré AEAD ne peut faire moins que TAG_LEN octets :
        // une longueur d'index dans 1..TAG_LEN est structurellement
        // impossible, quel que soit le contenu du fichier.
        let mut rng = TestRng::new(14);
        let vault_key = crate::rng::random_key(&mut rng);
        let vault_id = crate::model::VaultId::generate(&mut rng);
        let aad_core = header::aad_core_pour(&vault_id);
        let slot = Keyslot::create(&creds(), &vault_key, params(), 0, &aad_core, &mut rng).unwrap();

        let h = Header {
            vault_id,
            index_nonce: random_nonce(&mut rng),
            index_len: (TAG_LEN - 1) as u64,
            entry_count: 0,
            generation: 0,
            keyslots: vec![slot],
        };
        let mut octets = h.encode();
        // Assez d'octets de bourrage pour satisfaire la borne générique de
        // longueur : seule la nouvelle règle doit rejeter ce fichier.
        octets.extend_from_slice(&[0u8; TAG_LEN - 1]);

        assert_eq!(LockedVault::parse(&octets).unwrap_err(), Error::Malformed);
    }

    // --- API 1 : `KeyslotInfo` / `keyslots()` -----------------------------

    #[test]
    fn keyslots_de_locked_vault_correspond_au_header_dans_l_ordre() {
        let mut rng = TestRng::new(102);
        let (mut coffre, _) = nouveau(&mut rng);
        coffre
            .add_keyslot(
                &Credentials::Machine {
                    password: MDP,
                    machine_secret: &[7u8; 32],
                },
                params(),
                5,
                &mut rng,
            )
            .unwrap();
        let octets = coffre.serialize(&mut rng).unwrap();
        let verrouille = LockedVault::parse(&octets).unwrap();

        let infos = verrouille.keyslots();
        assert_eq!(infos.len(), verrouille.header.keyslots.len());
        for (i, (info, slot)) in infos
            .iter()
            .zip(verrouille.header.keyslots.iter())
            .enumerate()
        {
            assert_eq!(info.index, i);
            assert_eq!(info.kind, slot.kind);
            assert_eq!(info.label_id, slot.label_id);
            assert_eq!(info.argon2, slot.argon2);
        }
    }

    #[test]
    fn keyslots_de_unlocked_vault_correspond_au_header_dans_l_ordre() {
        let mut rng = TestRng::new(103);
        let (mut coffre, _) = nouveau(&mut rng);
        coffre
            .add_keyslot(
                &Credentials::Machine {
                    password: MDP,
                    machine_secret: &[7u8; 32],
                },
                params(),
                5,
                &mut rng,
            )
            .unwrap();

        let infos = coffre.keyslots();
        assert_eq!(infos.len(), coffre.header.keyslots.len());
        for (i, (info, slot)) in infos.iter().zip(coffre.header.keyslots.iter()).enumerate() {
            assert_eq!(info.index, i);
            assert_eq!(info.kind, slot.kind);
            assert_eq!(info.label_id, slot.label_id);
            assert_eq!(info.argon2, slot.argon2);
        }
    }

    #[test]
    fn l_index_de_keyslots_est_utilisable_directement_avec_remove_keyslot() {
        let mut rng = TestRng::new(104);
        let (mut coffre, _) = nouveau(&mut rng);
        let machine = Credentials::Machine {
            password: MDP,
            machine_secret: &[0xAB; 32],
        };
        coffre
            .add_keyslot(&machine, params(), 42, &mut rng)
            .unwrap();

        let position_machine = coffre
            .keyslots()
            .iter()
            .find(|i| i.kind == KeyslotKind::Machine)
            .unwrap()
            .index;

        coffre.remove_keyslot(position_machine).unwrap();
        assert!(
            !coffre
                .keyslots()
                .iter()
                .any(|i| i.kind == KeyslotKind::Machine),
            "le slot Machine désigné par son index n'a pas été retiré"
        );
    }

    #[test]
    fn keyslots_reste_correct_apres_add_keyslot() {
        let mut rng = TestRng::new(105);
        let (mut coffre, _) = nouveau(&mut rng);
        assert_eq!(coffre.keyslots().len(), 2);

        coffre
            .add_keyslot(
                &Credentials::Machine {
                    password: MDP,
                    machine_secret: &[9u8; 32],
                },
                params(),
                77,
                &mut rng,
            )
            .unwrap();

        let infos = coffre.keyslots();
        assert_eq!(infos.len(), 3);
        let ajoute = infos.last().unwrap();
        assert_eq!(ajoute.index, 2);
        assert_eq!(ajoute.kind, KeyslotKind::Machine);
        assert_eq!(ajoute.label_id, 77);
        assert_eq!(ajoute.argon2, Some(params()));
    }

    #[test]
    fn keyslots_est_coherent_avec_keyslot_kinds_et_has_machine_slot() {
        let mut rng = TestRng::new(106);
        let (mut coffre, _) = nouveau(&mut rng);
        coffre
            .add_keyslot(
                &Credentials::Machine {
                    password: MDP,
                    machine_secret: &[3u8; 32],
                },
                params(),
                55,
                &mut rng,
            )
            .unwrap();
        let octets = coffre.serialize(&mut rng).unwrap();
        let verrouille = LockedVault::parse(&octets).unwrap();

        let infos = verrouille.keyslots();
        let kinds_depuis_infos: Vec<KeyslotKind> = infos.iter().map(|i| i.kind).collect();
        assert_eq!(kinds_depuis_infos, verrouille.keyslot_kinds());

        assert!(infos
            .iter()
            .any(|i| i.kind == KeyslotKind::Machine && i.label_id == 55));
        assert!(verrouille.has_machine_slot(55));
        assert!(!verrouille.has_machine_slot(999));
    }

    // --- API 2 : `verify_credentials` -------------------------------------

    #[test]
    fn verify_credentials_accepte_mot_de_passe_et_fichier_cle_corrects() {
        let mut rng = TestRng::new(110);
        let (coffre, _) = nouveau(&mut rng);
        assert!(coffre.verify_credentials(&creds()).is_ok());
    }

    #[test]
    fn verify_credentials_refuse_un_mauvais_mot_de_passe() {
        let mut rng = TestRng::new(111);
        let (coffre, _) = nouveau(&mut rng);
        let mauvais = Credentials::PasswordKeyfile {
            password: b"un mauvais mot de passe",
            keyfile: KEYFILE,
        };
        assert_eq!(
            coffre.verify_credentials(&mauvais).unwrap_err(),
            Error::IntegrityFailure
        );
    }

    #[test]
    fn verify_credentials_refuse_un_mauvais_fichier_cle() {
        let mut rng = TestRng::new(112);
        let (coffre, _) = nouveau(&mut rng);
        let mauvais = Credentials::PasswordKeyfile {
            password: MDP,
            keyfile: &[0x99; 32],
        };
        assert_eq!(
            coffre.verify_credentials(&mauvais).unwrap_err(),
            Error::IntegrityFailure
        );
    }

    #[test]
    fn verify_credentials_accepte_la_cle_de_recuperation() {
        let mut rng = TestRng::new(113);
        let (coffre, recuperation) = nouveau(&mut rng);
        assert!(coffre
            .verify_credentials(&Credentials::Recovery { key: &recuperation })
            .is_ok());
    }

    #[test]
    fn verify_credentials_accepte_un_secret_machine_existant() {
        let mut rng = TestRng::new(114);
        let (mut coffre, _) = nouveau(&mut rng);
        let machine = Credentials::Machine {
            password: MDP,
            machine_secret: &[0xAB; 32],
        };
        coffre.add_keyslot(&machine, params(), 1, &mut rng).unwrap();
        assert!(coffre.verify_credentials(&machine).is_ok());
    }

    #[test]
    fn verify_credentials_refuse_un_mauvais_type_de_facteur() {
        let mut rng = TestRng::new(115);
        let (coffre, _) = nouveau(&mut rng);
        // Ce coffre fraîchement créé ne porte aucun slot Machine.
        let machine = Credentials::Machine {
            password: MDP,
            machine_secret: &[0xAB; 32],
        };
        assert_eq!(
            coffre.verify_credentials(&machine).unwrap_err(),
            Error::NoMatchingKeyslot
        );
    }

    #[test]
    fn verify_credentials_apres_changement_de_mot_de_passe_accepte_le_nouveau_et_refuse_l_ancien() {
        let mut rng = TestRng::new(116);
        let (mut coffre, _) = nouveau(&mut rng);
        coffre
            .change_master_password(b"le tout nouveau mot de passe", KEYFILE, params(), &mut rng)
            .unwrap();

        assert!(coffre
            .verify_credentials(&Credentials::PasswordKeyfile {
                password: b"le tout nouveau mot de passe",
                keyfile: KEYFILE,
            })
            .is_ok());
        assert_eq!(
            coffre.verify_credentials(&creds()).unwrap_err(),
            Error::IntegrityFailure,
            "l'ancien mot de passe est encore accepté après changement"
        );
    }

    /// Propriété de sécurité centrale : `verify_credentials` doit comparer la
    /// clé obtenue à celle réellement tenue par cette instance, pas se
    /// contenter de constater qu'*un* keyslot du bon type s'ouvre. On
    /// fabrique ici un keyslot étranger qui enveloppe une clé de coffre
    /// différente de celle du coffre courant — scénario impossible à
    /// produire par l'API publique, reconstruit en manipulant directement le
    /// champ privé du header, comme le fait déjà
    /// `le_changement_de_mot_de_passe_neutralise_tout_ancien_slot` plus haut.
    /// Si l'implémentation ne comparait pas la clé (en temps constant, via
    /// `Key: PartialEq`), ce test échouerait.
    #[test]
    fn verify_credentials_compare_la_cle_reellement_tenue_pas_seulement_le_succes_aead() {
        let mut rng = TestRng::new(117);
        let (mut coffre, _) = nouveau(&mut rng);

        let autre_cle_de_coffre = crate::rng::random_key(&mut rng);
        let etranger = Credentials::PasswordKeyfile {
            password: b"mot de passe d'un autre coffre",
            keyfile: KEYFILE,
        };
        let slot_etranger = Keyslot::create(
            &etranger,
            &autre_cle_de_coffre,
            params(),
            0,
            &coffre.header.aad_core(),
            &mut rng,
        )
        .unwrap();
        coffre.header.keyslots.push(slot_etranger);

        assert_eq!(
            coffre.verify_credentials(&etranger).unwrap_err(),
            Error::IntegrityFailure,
            "un keyslot qui s'ouvre mais enveloppe une autre clé de coffre a été accepté"
        );
    }

    #[test]
    fn verify_credentials_ne_mute_rien() {
        let mut rng = TestRng::new(118);
        let (mut coffre, _) = nouveau(&mut rng);
        coffre
            .upsert(meta(&mut rng, "Test"), &secret("x"), T0, &mut rng)
            .unwrap();

        let generation_avant = coffre.generation();
        let liste_avant = coffre.list().to_vec();
        let keyslots_avant = coffre.header.keyslots.clone();

        let _ = coffre.verify_credentials(&creds());
        let _ = coffre.verify_credentials(&Credentials::PasswordKeyfile {
            password: b"un mauvais mot de passe",
            keyfile: KEYFILE,
        });

        assert_eq!(coffre.generation(), generation_avant, "generation modifiée");
        assert_eq!(
            coffre.list().to_vec(),
            liste_avant,
            "liste des entrées modifiée"
        );
        assert_eq!(
            coffre.header.keyslots, keyslots_avant,
            "les keyslots ont été modifiés"
        );
    }

    #[test]
    fn index_vide_avec_des_entrees_rejete() {
        // Un index de longueur nulle ne peut décrire zéro entrée que si
        // `entry_count` vaut lui aussi zéro : la combinaison inverse est
        // incohérente.
        let mut rng = TestRng::new(15);
        let vault_key = crate::rng::random_key(&mut rng);
        let vault_id = crate::model::VaultId::generate(&mut rng);
        let aad_core = header::aad_core_pour(&vault_id);
        let slot = Keyslot::create(&creds(), &vault_key, params(), 0, &aad_core, &mut rng).unwrap();

        let h = Header {
            vault_id,
            index_nonce: random_nonce(&mut rng),
            index_len: 0,
            entry_count: 1,
            generation: 0,
            keyslots: vec![slot],
        };
        let mut octets = h.encode();
        // Un enregistrement d'entrée valide, pour que seule la nouvelle
        // règle (et non un simple manque d'octets) rejette ce fichier.
        let entree = EntryRecord::seal(
            EntryId::generate(&mut rng),
            &secret("x"),
            &vault_key,
            &aad_core,
            &mut rng,
        )
        .unwrap();
        octets.extend_from_slice(&entree.encode());

        assert_eq!(LockedVault::parse(&octets).unwrap_err(), Error::Malformed);
    }
}
