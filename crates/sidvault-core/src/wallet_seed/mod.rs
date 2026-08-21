//! Graines mnémoniques de portefeuille crypto (BIP-39) — **hors** du fichier
//! `.svault` principal.
//!
//! # Pourquoi un fichier séparé, et pas un nouveau champ du coffre
//!
//! Contrairement à un mot de passe ou une note, une phrase mnémonique
//! `perdue` n'a aucun remède : les fonds qu'elle protège deviennent
//! irrécupérables, sans qu'aucune rotation ni qu'aucun changement de mot de
//! passe n'y change quoi que ce soit. C'est un secret d'une classe de risque
//! au-dessus du reste du coffre — au même titre que le mot de passe maître,
//! le fichier-clé ou la clé de récupération (`docs/design.md` §7.1), qui ne
//! traversent jamais un moteur de rendu web ni le pipe de l'agent.
//!
//! Une graine suit donc la même règle, avec un mécanisme plus strict encore :
//! elle ne vit même **pas** dans le fichier `.svault`, où le code de l'agent
//! (`sidvault-agent`) sait déjà lire chaque corps d'entrée pour servir
//! `ListEntries` et `RevealSecret`. Un second fichier, `vault.walletseeds`,
//! scellé avec la **même** clé de coffre (même dérivation, même keyslot),
//! mais dont le format n'a **aucun** lecteur dans `sidvault-agent` : ce
//! module entier n'est compilé que derrière la fonctionnalité Cargo
//! `wallet-seed`, que `sidvault-agent` n'active jamais
//! (`crates/sidvault-agent/Cargo.toml`, `crates/sidvault-core/Cargo.toml`).
//! L'agent ne peut donc pas faire fuiter une graine sur le pipe — pas parce
//! qu'un chemin de code le lui interdirait à l'exécution, mais parce
//! qu'aucun chemin de code capable de la lire n'existe dans son binaire.
//!
//! Seul `sidvault-cli`, en mode direct (jamais par le pipe — même modèle que
//! `crate::recovery` et le kit de récupération de `sidvault-cli`), active
//! cette fonctionnalité et manipule ce fichier.
//!
//! # Ce que ce module ne fait pas
//!
//! Il ne dérive, ne signe ni ne valide aucune adresse de portefeuille : ça
//! reste la responsabilité de l'appelant (`sidvault-cli`), qui range
//! l'adresse publique — qui n'est **pas** un secret, elle est faite pour
//! être communiquée — dans `EntrySecret` ordinaire, au même titre qu'un nom
//! d'utilisateur de connexion.

use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::crypto::aead::{open, random_nonce, seal, NONCE_LEN};
use crate::error::{Error, Result};
use crate::model::{EntryId, VaultId};
use crate::rng::Rng;
use crate::secret::Key;
use crate::vault::header::aad_core_pour;

/// Liste des 2048 mots BIP-39 anglais, un par ligne, dans l'ordre canonique
/// de la spécification — `https://github.com/bitcoin/bips/blob/master/bip-0039/english.txt`.
const LISTE_BRUTE: &str = include_str!("bip39_english.txt");

fn liste_de_mots() -> impl Iterator<Item = &'static str> {
    LISTE_BRUTE.lines()
}

/// 12 et 24 mots sont les deux seules longueurs que produisent les
/// portefeuilles courants. La norme BIP-39 admet aussi 15, 18 et 21 (par pas
/// de 3, jusqu'à 24) : les exclure resserre la validation d'une saisie
/// manuelle sans écarter aucun cas réel rencontré en pratique.
fn nombre_de_mots_valide(n: usize) -> bool {
    n == 12 || n == 24
}

/// Phrase mnémonique BIP-39, déjà validée : bon nombre de mots, chacun
/// appartenant à la liste anglaise standard.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct WalletSeed {
    words: Vec<String>,
}

impl core::fmt::Debug for WalletSeed {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("WalletSeed")
            .field("words", &"[REDACTED]")
            .field("count", &self.words.len())
            .finish()
    }
}

impl WalletSeed {
    /// Valide une liste de mots comme phrase mnémonique BIP-39.
    ///
    /// Refuse tout ce qui n'est pas 12 ou 24 mots, et tout mot absent de la
    /// liste anglaise standard — jamais de correction automatique (casse,
    /// espace superflu) qui masquerait silencieusement une faute de saisie.
    /// L'appelant est responsable d'avoir déjà mis chaque mot en minuscules
    /// et retiré les espaces de bord, comme pour toute saisie utilisateur.
    pub fn parse(mots: Vec<String>) -> Result<Self> {
        if !nombre_de_mots_valide(mots.len()) {
            return Err(Error::InvalidMnemonic);
        }
        for mot in &mots {
            if !liste_de_mots().any(|connu| connu == mot) {
                return Err(Error::InvalidMnemonic);
            }
        }
        Ok(Self { words: mots })
    }

    /// Les mots, dans l'ordre de saisie.
    pub fn words(&self) -> &[String] {
        &self.words
    }

    /// Reconstruit une graine depuis un contenu déjà déchiffré et authentifié
    /// par AEAD — jamais depuis une saisie utilisateur, qui doit toujours
    /// passer par [`WalletSeed::parse`]. Pas de revalidation ici : l'AEAD a
    /// déjà garanti que ces octets sont exactement ceux scellés par ce même
    /// code, jamais une saisie externe.
    fn depuis_contenu_dechiffre(mots: Vec<String>) -> Self {
        Self { words: mots }
    }
}

/// Donnée associée d'un enregistrement de graine : `AAD_CORE` du coffre,
/// suivi d'un séparateur de domaine et de l'identifiant d'entrée.
///
/// Le séparateur empêche qu'un enregistrement de ce fichier soit un jour
/// rejouable comme s'il appartenait à un autre format qui partagerait la
/// même clé — même principe que `crate::vault::blob::entry_aad`, appliqué
/// à un fichier entièrement distinct du coffre principal.
fn aad_pour(vault_id: &VaultId, id: &EntryId) -> Vec<u8> {
    let mut aad = aad_core_pour(vault_id).to_vec();
    aad.extend_from_slice(b"wallet-seed");
    aad.extend_from_slice(id.as_bytes());
    aad
}

/// Longueur du préfixe d'un enregistrement : identifiant, nonce, longueur.
const RECORD_PREFIX_LEN: usize = 16 + NONCE_LEN + 4;

/// Enregistrement scellé d'une graine, lié à l'entrée qui la porte.
struct WalletSeedRecord {
    id: EntryId,
    nonce: [u8; NONCE_LEN],
    ciphertext: Vec<u8>,
}

impl WalletSeedRecord {
    fn seal(
        id: EntryId,
        seed: &WalletSeed,
        key: &Key,
        vault_id: &VaultId,
        rng: &mut impl Rng,
    ) -> Result<Self> {
        let nonce = random_nonce(rng);
        let aad = aad_pour(vault_id, &id);

        let mut clair = Vec::new();
        let resultat = ciborium::into_writer(&seed.words, &mut clair)
            .map_err(|_| Error::Serialization)
            .and_then(|()| seal(key, &nonce, &aad, &clair));
        clair.zeroize();

        Ok(Self {
            id,
            nonce,
            ciphertext: resultat?,
        })
    }

    fn open(&self, key: &Key, vault_id: &VaultId) -> Result<WalletSeed> {
        let aad = aad_pour(vault_id, &self.id);
        let mut clair = open(key, &self.nonce, &aad, &self.ciphertext)?;
        let mots: Vec<String> =
            ciborium::from_reader(&clair[..]).map_err(|_| Error::Serialization)?;
        clair.zeroize();
        Ok(WalletSeed::depuis_contenu_dechiffre(mots))
    }

    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(RECORD_PREFIX_LEN + self.ciphertext.len());
        out.extend_from_slice(self.id.as_bytes());
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&(self.ciphertext.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.ciphertext);
        out
    }

    /// Analyse exactement `count` enregistrements consécutifs : des octets
    /// résiduels signalent un fichier incohérent, jamais ignorés en silence
    /// (même règle que `crate::vault::blob::EntryRecord::decode_all`).
    fn decode_all(bytes: &[u8], count: u32) -> Result<Vec<Self>> {
        let mut records = Vec::new();
        let mut position = 0usize;

        for _ in 0..count {
            let reste = bytes
                .len()
                .checked_sub(position)
                .ok_or(Error::WalletSeedFileMalformed)?;
            if reste < RECORD_PREFIX_LEN {
                return Err(Error::WalletSeedFileMalformed);
            }

            let id_bytes: [u8; 16] = bytes[position..position + 16]
                .try_into()
                .expect("16 octets");
            let id = EntryId::from_bytes(id_bytes);
            position += 16;

            let nonce: [u8; NONCE_LEN] = bytes[position..position + NONCE_LEN]
                .try_into()
                .expect("nonce");
            position += NONCE_LEN;

            let len =
                u32::from_le_bytes(bytes[position..position + 4].try_into().expect("4 octets"))
                    as usize;
            position += 4;

            if bytes.len() - position < len {
                return Err(Error::WalletSeedFileMalformed);
            }
            let ciphertext = bytes[position..position + len].to_vec();
            position += len;

            records.push(Self {
                id,
                nonce,
                ciphertext,
            });
        }

        if position != bytes.len() {
            return Err(Error::WalletSeedFileMalformed);
        }
        Ok(records)
    }
}

/// Magic du fichier des graines — distinct de celui du coffre principal,
/// pour qu'aucun outil ni aucune erreur de commande ne puisse confondre les
/// deux formats.
const MAGIC: [u8; 8] = *b"SVWALLET";

/// Longueur du préfixe de fichier : magic, nombre d'enregistrements.
const FILE_PREFIX_LEN: usize = 8 + 4;

/// Graines de portefeuille d'un coffre, déchiffrées en mémoire.
///
/// Analogue à `UnlockedVault` mais pour ce fichier séparé : chargé une fois,
/// modifié en mémoire, réécrit en bloc — jamais de mise à jour partielle sur
/// disque, pour la même raison que l'index du coffre principal.
pub struct WalletSeedStore {
    vault_id: VaultId,
    entries: Vec<(EntryId, WalletSeed)>,
}

impl core::fmt::Debug for WalletSeedStore {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("WalletSeedStore")
            .field("vault_id", &self.vault_id)
            .field("count", &self.entries.len())
            .finish()
    }
}

impl WalletSeedStore {
    /// Coffre sans aucune graine enregistrée — état initial avant toute
    /// écriture, ou fichier absent du disque (pas une erreur : aucune graine
    /// n'a simplement encore été ajoutée).
    pub fn empty(vault_id: VaultId) -> Self {
        Self {
            vault_id,
            entries: Vec::new(),
        }
    }

    /// Charge un fichier `vault.walletseeds` déjà lu en mémoire par
    /// l'appelant (`sidvault-cli`, seul à savoir où il vit sur le disque).
    pub fn load(bytes: &[u8], key: &Key, vault_id: VaultId) -> Result<Self> {
        if bytes.is_empty() {
            return Ok(Self::empty(vault_id));
        }
        if bytes.len() < FILE_PREFIX_LEN || bytes[..8] != MAGIC {
            return Err(Error::WalletSeedFileMalformed);
        }
        let count = u32::from_le_bytes(bytes[8..12].try_into().expect("4 octets"));
        let records = WalletSeedRecord::decode_all(&bytes[FILE_PREFIX_LEN..], count)?;

        let mut entries = Vec::with_capacity(records.len());
        for record in &records {
            let seed = record.open(key, &vault_id)?;
            entries.push((record.id, seed));
        }
        Ok(Self { vault_id, entries })
    }

    /// Graine enregistrée pour cette entrée, s'il y en a une.
    pub fn get(&self, id: &EntryId) -> Option<&WalletSeed> {
        self.entries.iter().find(|(i, _)| i == id).map(|(_, s)| s)
    }

    /// Enregistre ou remplace la graine d'une entrée.
    pub fn set(&mut self, id: EntryId, seed: WalletSeed) {
        match self.entries.iter_mut().find(|(i, _)| *i == id) {
            Some((_, existante)) => *existante = seed,
            None => self.entries.push((id, seed)),
        }
    }

    /// Retire la graine d'une entrée, si elle existait — sans effet sinon.
    ///
    /// À appeler quand l'entrée elle-même est supprimée du coffre, pour ne
    /// pas laisser une graine orpheline : responsabilité de l'appelant, ce
    /// module ne connaît pas le cycle de vie des entrées.
    pub fn remove(&mut self, id: &EntryId) {
        self.entries.retain(|(i, _)| i != id);
    }

    /// Nombre de graines actuellement enregistrées.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Vrai si aucune graine n'est enregistrée.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Rescelle l'ensemble et rend les octets à écrire sur disque.
    pub fn save(&self, key: &Key, rng: &mut impl Rng) -> Result<Vec<u8>> {
        let mut records = Vec::with_capacity(self.entries.len());
        for (id, seed) in &self.entries {
            records.push(WalletSeedRecord::seal(*id, seed, key, &self.vault_id, rng)?);
        }

        let mut out = Vec::with_capacity(FILE_PREFIX_LEN);
        out.extend_from_slice(&MAGIC);
        out.extend_from_slice(&(records.len() as u32).to_le_bytes());
        for record in &records {
            out.extend_from_slice(&record.encode());
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rng::{random_key, TestRng};

    fn mots_valides_12() -> Vec<String> {
        vec![
            "abandon", "abandon", "abandon", "abandon", "abandon", "abandon", "abandon", "abandon",
            "abandon", "abandon", "abandon", "about",
        ]
        .into_iter()
        .map(String::from)
        .collect()
    }

    fn mots_valides_24() -> Vec<String> {
        let mut mots = mots_valides_12();
        mots.extend(mots_valides_12());
        mots
    }

    #[test]
    fn douze_mots_valides_sont_acceptes() {
        assert!(WalletSeed::parse(mots_valides_12()).is_ok());
    }

    #[test]
    fn vingt_quatre_mots_valides_sont_acceptes() {
        assert!(WalletSeed::parse(mots_valides_24()).is_ok());
    }

    #[test]
    fn un_nombre_de_mots_hors_douze_et_vingt_quatre_est_refuse() {
        for n in [0, 1, 11, 13, 15, 18, 21, 23, 25] {
            let mots: Vec<String> = mots_valides_24().into_iter().take(n).collect();
            if mots.len() != n {
                continue;
            }
            assert_eq!(
                WalletSeed::parse(mots),
                Err(Error::InvalidMnemonic),
                "n={n}"
            );
        }
    }

    #[test]
    fn un_mot_hors_de_la_liste_est_refuse() {
        let mut mots = mots_valides_12();
        mots[5] = "cecinestpasunmotbip39".to_owned();
        assert_eq!(WalletSeed::parse(mots), Err(Error::InvalidMnemonic));
    }

    #[test]
    fn la_liste_contient_exactement_deux_mille_quarante_huit_mots_uniques() {
        let mots: Vec<&str> = liste_de_mots().collect();
        assert_eq!(mots.len(), 2048);
        let mut triee = mots.clone();
        triee.sort_unstable();
        triee.dedup();
        assert_eq!(triee.len(), 2048, "la liste contient des doublons");
    }

    #[test]
    fn premier_et_dernier_mot_de_la_liste_sont_ceux_attendus() {
        let mots: Vec<&str> = liste_de_mots().collect();
        assert_eq!(mots.first(), Some(&"abandon"));
        assert_eq!(mots.last(), Some(&"zoo"));
    }

    #[test]
    fn debug_de_la_graine_ne_revele_rien() {
        let graine = WalletSeed::parse(mots_valides_12()).unwrap();
        let rendu = format!("{graine:?}");
        assert!(rendu.contains("REDACTED"), "rendu : {rendu}");
        assert!(!rendu.contains("abandon"), "un mot a fuité : {rendu}");
    }

    #[test]
    fn un_magasin_vide_fait_un_aller_retour() {
        let mut rng = TestRng::new(1);
        let key = random_key(&mut rng);
        let vault_id = VaultId::generate(&mut rng);
        let vide = WalletSeedStore::empty(vault_id);
        let octets = vide.save(&key, &mut rng).unwrap();
        // Un magasin vide sérialise quand même son en-tête (magic + compte
        // nul), distinct d'un fichier absent — les deux sont traités
        // pareillement par `load`, mais l'un existe réellement sur disque.
        let relu = WalletSeedStore::load(&octets, &key, vault_id).unwrap();
        assert!(relu.is_empty());
    }

    #[test]
    fn un_fichier_absent_se_charge_comme_vide() {
        let mut rng = TestRng::new(2);
        let key = random_key(&mut rng);
        let vault_id = VaultId::generate(&mut rng);
        let charge = WalletSeedStore::load(&[], &key, vault_id).unwrap();
        assert!(charge.is_empty());
    }

    #[test]
    fn une_graine_ajoutee_fait_un_aller_retour_par_le_disque() {
        let mut rng = TestRng::new(3);
        let key = random_key(&mut rng);
        let vault_id = VaultId::generate(&mut rng);
        let id = EntryId::generate(&mut rng);
        let graine = WalletSeed::parse(mots_valides_24()).unwrap();

        let mut magasin = WalletSeedStore::empty(vault_id);
        magasin.set(id, graine.clone());
        let octets = magasin.save(&key, &mut rng).unwrap();

        let relu = WalletSeedStore::load(&octets, &key, vault_id).unwrap();
        assert_eq!(relu.get(&id), Some(&graine));
    }

    #[test]
    fn remplacer_une_graine_ne_duplique_pas_l_entree() {
        let mut rng = TestRng::new(4);
        let vault_id = VaultId::generate(&mut rng);
        let id = EntryId::generate(&mut rng);

        let mut magasin = WalletSeedStore::empty(vault_id);
        magasin.set(id, WalletSeed::parse(mots_valides_12()).unwrap());
        magasin.set(id, WalletSeed::parse(mots_valides_24()).unwrap());

        assert_eq!(magasin.len(), 1);
        assert_eq!(magasin.get(&id).unwrap().words().len(), 24);
    }

    #[test]
    fn retirer_une_graine_absente_ne_panique_pas() {
        let mut rng = TestRng::new(5);
        let vault_id = VaultId::generate(&mut rng);
        let mut magasin = WalletSeedStore::empty(vault_id);
        magasin.remove(&EntryId::generate(&mut rng));
        assert!(magasin.is_empty());
    }

    #[test]
    fn retirer_une_graine_l_efface_reellement() {
        let mut rng = TestRng::new(6);
        let key = random_key(&mut rng);
        let vault_id = VaultId::generate(&mut rng);
        let id = EntryId::generate(&mut rng);

        let mut magasin = WalletSeedStore::empty(vault_id);
        magasin.set(id, WalletSeed::parse(mots_valides_12()).unwrap());
        magasin.remove(&id);

        assert!(magasin.is_empty());
        let octets = magasin.save(&key, &mut rng).unwrap();
        let relu = WalletSeedStore::load(&octets, &key, vault_id).unwrap();
        assert!(relu.get(&id).is_none());
    }

    #[test]
    fn une_mauvaise_cle_ne_dechiffre_pas() {
        let mut rng = TestRng::new(7);
        let bonne_cle = random_key(&mut rng);
        let mauvaise_cle = random_key(&mut rng);
        let vault_id = VaultId::generate(&mut rng);
        let id = EntryId::generate(&mut rng);

        let mut magasin = WalletSeedStore::empty(vault_id);
        magasin.set(id, WalletSeed::parse(mots_valides_12()).unwrap());
        let octets = magasin.save(&bonne_cle, &mut rng).unwrap();

        assert!(WalletSeedStore::load(&octets, &mauvaise_cle, vault_id).is_err());
    }

    #[test]
    fn un_fichier_d_un_autre_coffre_ne_s_ouvre_pas() {
        // L'AAD lie chaque enregistrement au `vault_id` : un fichier de
        // graines copié d'un coffre à un autre, même avec la bonne clé
        // (improbable, mais l'AAD le refuse quand même), doit être refusé.
        let mut rng = TestRng::new(8);
        let key = random_key(&mut rng);
        let vault_id_a = VaultId::generate(&mut rng);
        let vault_id_b = VaultId::generate(&mut rng);
        let id = EntryId::generate(&mut rng);

        let mut magasin = WalletSeedStore::empty(vault_id_a);
        magasin.set(id, WalletSeed::parse(mots_valides_12()).unwrap());
        let octets = magasin.save(&key, &mut rng).unwrap();

        assert!(WalletSeedStore::load(&octets, &key, vault_id_b).is_err());
    }

    #[test]
    fn magic_errone_est_refuse() {
        let mut rng = TestRng::new(9);
        let key = random_key(&mut rng);
        let vault_id = VaultId::generate(&mut rng);
        let octets = b"NOTAWALLETFILE_______".to_vec();
        assert_eq!(
            WalletSeedStore::load(&octets, &key, vault_id).unwrap_err(),
            Error::WalletSeedFileMalformed
        );
    }

    #[test]
    fn octets_residuels_sont_refuses() {
        let mut rng = TestRng::new(10);
        let key = random_key(&mut rng);
        let vault_id = VaultId::generate(&mut rng);
        let id = EntryId::generate(&mut rng);

        let mut magasin = WalletSeedStore::empty(vault_id);
        magasin.set(id, WalletSeed::parse(mots_valides_12()).unwrap());
        let mut octets = magasin.save(&key, &mut rng).unwrap();
        octets.push(0xFF);

        assert_eq!(
            WalletSeedStore::load(&octets, &key, vault_id).unwrap_err(),
            Error::WalletSeedFileMalformed
        );
    }

    #[test]
    fn troncature_est_refusee_sans_paniquer() {
        let mut rng = TestRng::new(11);
        let key = random_key(&mut rng);
        let vault_id = VaultId::generate(&mut rng);
        let id = EntryId::generate(&mut rng);

        let mut magasin = WalletSeedStore::empty(vault_id);
        magasin.set(id, WalletSeed::parse(mots_valides_24()).unwrap());
        let octets = magasin.save(&key, &mut rng).unwrap();

        for troncature in [1, FILE_PREFIX_LEN, octets.len() - 1] {
            let tronque = &octets[..troncature.min(octets.len())];
            assert!(WalletSeedStore::load(tronque, &key, vault_id).is_err());
        }
    }

    #[test]
    fn deux_entrees_distinctes_cohabitent() {
        let mut rng = TestRng::new(12);
        let key = random_key(&mut rng);
        let vault_id = VaultId::generate(&mut rng);
        let id_a = EntryId::generate(&mut rng);
        let id_b = EntryId::generate(&mut rng);
        let graine_a = WalletSeed::parse(mots_valides_12()).unwrap();
        let graine_b = WalletSeed::parse(mots_valides_24()).unwrap();

        let mut magasin = WalletSeedStore::empty(vault_id);
        magasin.set(id_a, graine_a.clone());
        magasin.set(id_b, graine_b.clone());
        let octets = magasin.save(&key, &mut rng).unwrap();

        let relu = WalletSeedStore::load(&octets, &key, vault_id).unwrap();
        assert_eq!(relu.get(&id_a), Some(&graine_a));
        assert_eq!(relu.get(&id_b), Some(&graine_b));
    }
}
