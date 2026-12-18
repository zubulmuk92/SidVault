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

use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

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

/// Longueurs admises, en mots.
///
/// La norme les définit par pas de trois, de 12 à 24. Ce module s'en tenait
/// à 12 et 24 tant que rien ne validait le contenu de la phrase : resserrer
/// les longueurs était alors le seul garde-fou disponible contre une saisie
/// approximative. La somme de contrôle rend ce compromis inutile.
const LONGUEURS_VALIDES: [usize; 5] = [12, 15, 18, 21, 24];

fn nombre_de_mots_valide(n: usize) -> bool {
    LONGUEURS_VALIDES.contains(&n)
}

/// Indice d'un mot dans la liste canonique, ou `None` s'il n'y figure pas.
///
/// Balayage linéaire qui s'arrête au premier mot trouvé : son temps
/// d'exécution dépend donc de la position du mot dans la liste — un canal
/// dont la portée est discutée dans la documentation de
/// [`WalletSeedStore::verifie`].
fn indice_du_mot(mot: &str) -> Option<u16> {
    liste_de_mots()
        .position(|connu| connu == mot)
        .map(|i| i as u16)
}

/// Forme canonique de largeur fixe d'une graine, pour une comparaison à
/// temps constant qui ne fuit que le nombre de mots, jamais leur contenu.
///
/// Chaque mot est remplacé par son indice dans la liste BIP-39, deux octets
/// gros-boutistes : la longueur en octets du résultat est alors exactement
/// le double du nombre de mots, et cesse de dépendre de la longueur des mots
/// eux-mêmes — contrairement au texte joint (`words().join(" ")`), dont la
/// longueur varie avec le contenu et fuirait donc plus qu'un simple compte
/// de mots.
///
/// Rend `None` si un mot ne figure pas dans la liste BIP-39. Tout mot d'un
/// [`WalletSeed`] y figure en principe par construction : [`WalletSeed::parse`]
/// et [`WalletSeed::parse_sans_controle`] le garantissent tous deux, et
/// [`WalletSeed::depuis_contenu_dechiffre`] ne reconstruit que des mots déjà
/// scellés par ce même code — ce cas est donc inatteignable aujourd'hui.
/// Il est néanmoins rendu, jamais paniqué, parce que
/// [`WalletSeedStore::verifie`] est appelée depuis un `WNDPROC` Win32 — la
/// fenêtre de `verify-wallet-seed --fenetre` —, où une panique tue le
/// processus entier (`docs/design.md` §8) : un invariant rompu ailleurs doit
/// produire un verdict, jamais un chemin capable d'abattre la fenêtre qui
/// l'affiche. Le test
/// `une_graine_aux_mots_hors_liste_ne_correspond_a_rien_sans_paniquer`
/// couvre cette branche, pour qu'un retour à `.expect(...)` échoue au lieu
/// de passer au vert.
fn forme_canonique(graine: &WalletSeed) -> Option<Zeroizing<Vec<u8>>> {
    let mut octets = Zeroizing::new(Vec::with_capacity(graine.words().len() * 2));
    for mot in graine.words() {
        let indice = indice_du_mot(mot)?;
        octets.extend_from_slice(&indice.to_be_bytes());
    }
    Some(octets)
}

/// Vrai si la somme de contrôle BIP-39 de ces indices est correcte.
///
/// Chaque mot vaut son indice sur 11 bits ; la concaténation donne
/// `ENT + CS` bits, où `CS = ENT / 32`. Les `ENT` premiers bits sont
/// l'entropie, les `CS` derniers doivent égaler les `CS` premiers bits de
/// `SHA-256(entropie)`. `ENT` est toujours un multiple de 8 (128, 160, 192,
/// 224, 256) : la conversion en octets est exacte, sans bourrage, et `CS`
/// tient toujours dans le premier octet du condensat.
///
/// L'entropie reconstruite **est** le secret : elle vit dans un `Zeroizing`
/// le temps du calcul et rien n'en sort.
///
/// Les indices sont supposés déjà validés par [`indice_du_mot`], et leur
/// nombre par [`nombre_de_mots_valide`].
fn somme_de_controle_valide(indices: &[u16]) -> bool {
    let bits_total = indices.len() * 11;
    let cs = bits_total / 33;
    let ent = bits_total - cs;

    let mut octets = Zeroizing::new(vec![0u8; ent / 8]);
    // Les `cs` derniers bits, accumulés alignés à droite. `cs` vaut au plus
    // 8, donc un `u8` suffit.
    let mut queue: u8 = 0;

    for (position, indice) in indices.iter().enumerate() {
        for bit in 0..11 {
            let valeur = ((indice >> (10 - bit)) & 1) as u8;
            let rang = position * 11 + bit;
            if rang < ent {
                octets[rang / 8] |= valeur << (7 - rang % 8);
            } else {
                queue = (queue << 1) | valeur;
            }
        }
    }

    let attendu = Sha256::digest(octets.as_slice())[0] >> (8 - cs);
    attendu == queue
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
    /// Valide une liste de mots comme phrase mnémonique BIP-39, somme de
    /// contrôle comprise.
    ///
    /// Trois refus distincts, jamais un seul : la longueur, l'appartenance à
    /// la liste, puis la somme de contrôle — c'est cette dernière qui
    /// rattrape la faute de recopie tombée sur un autre mot de la liste, que
    /// les deux premières laissent passer.
    ///
    /// Jamais de correction automatique (casse, espace superflu) qui
    /// masquerait silencieusement une faute de saisie : l'appelant est
    /// responsable d'avoir déjà mis chaque mot en minuscules et retiré les
    /// espaces de bord.
    ///
    /// [`WalletSeed::parse_sans_controle`] saute la somme de contrôle, pour
    /// les portefeuilles dont le schéma n'est pas celui de BIP-39.
    ///
    /// Sur toute issue `Err`, `mots` est effacé avant de rendre la main —
    /// jamais laissé sur le tas non effacé le temps que l'appelant s'en
    /// débarrasse. Après [`WalletSeed::parse_sans_controle`], qui porte déjà
    /// cette garantie sur ses propres retours d'erreur, les mots vivent dans
    /// le `WalletSeed` intermédiaire (`ZeroizeOnDrop`) : un rejet plus loin
    /// ici (mot inconnu à la relecture, somme de contrôle) l'efface donc tout
    /// autant, par la destruction normale de cette valeur.
    pub fn parse(mots: Vec<String>) -> Result<Self> {
        let graine = Self::parse_sans_controle(mots)?;
        let indices = Zeroizing::new(
            graine
                .words
                .iter()
                .map(|mot| indice_du_mot(mot).ok_or(Error::MnemonicUnknownWord))
                .collect::<Result<Vec<u16>>>()?,
        );
        if !somme_de_controle_valide(&indices) {
            return Err(Error::MnemonicChecksum);
        }
        Ok(graine)
    }

    /// Valide la longueur et l'appartenance des mots à la liste, **sans** la
    /// somme de contrôle.
    ///
    /// Existe pour deux cas, et deux seulement (voir la spec du 2026-09-07
    /// §4.3 et §4.4) : enregistrer la graine d'un portefeuille dont le schéma
    /// de contrôle n'est pas celui de BIP-39 — Electrum utilise la même liste
    /// de mots et un autre schéma, donc ses graines échouent au contrôle par
    /// construction — et lire une phrase candidate destinée à une simple
    /// comparaison, où le contrôle n'apporterait rien puisque rien n'est
    /// écrit.
    ///
    /// Sur toute issue `Err`, `mots` est effacé avant de rendre la main :
    /// sinon les mots corrects d'une phrase mal recopiée resteraient sur le
    /// tas, non effacés, à la merci de l'allocateur — précisément le cas le
    /// plus courant d'appel à cette fonction.
    pub fn parse_sans_controle(mut mots: Vec<String>) -> Result<Self> {
        if !nombre_de_mots_valide(mots.len()) {
            mots.zeroize();
            return Err(Error::MnemonicWordCount);
        }
        for mot in &mots {
            if indice_du_mot(mot).is_none() {
                mots.zeroize();
                return Err(Error::MnemonicUnknownWord);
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

/// Nombre maximal d'anciennes phrases gardées par portefeuille.
pub const MAX_ANCIENNES: usize = 10;

/// Une phrase remplacée, gardée dans l'historique de son portefeuille.
///
/// Remplacer une phrase la détruirait pour toujours : le fichier des graines
/// est exclu des sauvegardes. L'ancienne phrase est donc gardée, scellée avec
/// la courante, et jamais supprimée
/// (`docs/conception/specs/2026-12-18-portefeuilles-historique-design.md`).
#[derive(Clone, PartialEq, Eq)]
pub struct AncienneGraine {
    graine: WalletSeed,
    remplacee_le: u64,
}

impl AncienneGraine {
    /// La phrase telle qu'elle était enregistrée.
    pub fn graine(&self) -> &WalletSeed {
        &self.graine
    }

    /// Moment du remplacement, en millisecondes Unix.
    pub fn remplacee_le(&self) -> u64 {
        self.remplacee_le
    }
}

impl core::fmt::Debug for AncienneGraine {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AncienneGraine")
            .field("graine", &self.graine)
            .field("remplacee_le", &self.remplacee_le)
            .finish()
    }
}

/// Clair d'un enregistrement **avec historique**. Sans historique, le clair
/// reste la liste CBOR de mots d'origine : un enregistrement jamais remplacé
/// s'écrit donc exactement comme avant, lisible de toutes les versions.
#[derive(serde::Serialize, serde::Deserialize)]
struct ClairV2 {
    v: u8,
    courante: Vec<String>,
    anciennes: Vec<AncienClair>,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct AncienClair {
    mots: Vec<String>,
    remplacee_le: u64,
}

impl Drop for ClairV2 {
    /// Les mots transitent par cette structure le temps d'un encodage ou
    /// d'un décodage : ils sont effacés à sa destruction.
    fn drop(&mut self) {
        self.courante.zeroize();
        for ancien in &mut self.anciennes {
            ancien.mots.zeroize();
        }
    }
}

/// Version du clair avec historique.
const VERSION_CLAIR: u8 = 2;

/// Décode le clair d'un enregistrement, sous l'une ou l'autre forme.
///
/// Le type majeur du premier octet CBOR tranche sans double analyse : un
/// tableau (4) est l'ancienne forme, une table (5) la forme versionnée. Une
/// version inconnue est refusée, jamais lue au mieux.
fn decoder_clair(clair: &[u8]) -> Result<(WalletSeed, Vec<AncienneGraine>)> {
    match clair.first().map(|octet| octet >> 5) {
        Some(4) => {
            let mots: Vec<String> =
                ciborium::from_reader(clair).map_err(|_| Error::Serialization)?;
            Ok((WalletSeed::depuis_contenu_dechiffre(mots), Vec::new()))
        }
        Some(5) => {
            let mut v2: ClairV2 = ciborium::from_reader(clair).map_err(|_| Error::Serialization)?;
            if v2.v != VERSION_CLAIR {
                return Err(Error::WalletSeedFileMalformed);
            }
            let courante = WalletSeed::depuis_contenu_dechiffre(core::mem::take(&mut v2.courante));
            let anciennes = v2
                .anciennes
                .iter_mut()
                .map(|ancien| AncienneGraine {
                    graine: WalletSeed::depuis_contenu_dechiffre(core::mem::take(&mut ancien.mots)),
                    remplacee_le: ancien.remplacee_le,
                })
                .collect();
            Ok((courante, anciennes))
        }
        _ => Err(Error::Serialization),
    }
}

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
        anciennes: &[AncienneGraine],
        key: &Key,
        vault_id: &VaultId,
        rng: &mut impl Rng,
    ) -> Result<Self> {
        let nonce = random_nonce(rng);
        let aad = aad_pour(vault_id, &id);

        let mut clair = Vec::new();
        let encodage = if anciennes.is_empty() {
            ciborium::into_writer(&seed.words, &mut clair)
        } else {
            let v2 = ClairV2 {
                v: VERSION_CLAIR,
                courante: seed.words.clone(),
                anciennes: anciennes
                    .iter()
                    .map(|ancienne| AncienClair {
                        mots: ancienne.graine.words.clone(),
                        remplacee_le: ancienne.remplacee_le,
                    })
                    .collect(),
            };
            ciborium::into_writer(&v2, &mut clair)
        };
        let resultat = encodage
            .map_err(|_| Error::Serialization)
            .and_then(|()| seal(key, &nonce, &aad, &clair));
        clair.zeroize();

        Ok(Self {
            id,
            nonce,
            ciphertext: resultat?,
        })
    }

    fn open(&self, key: &Key, vault_id: &VaultId) -> Result<(WalletSeed, Vec<AncienneGraine>)> {
        let aad = aad_pour(vault_id, &self.id);
        let mut clair = open(key, &self.nonce, &aad, &self.ciphertext)?;
        let resultat = decoder_clair(&clair);
        clair.zeroize();
        resultat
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
    /// Anciennes phrases, par entrée, de la plus ancienne à la plus récente.
    /// Une entrée sans historique n'y figure pas.
    historiques: Vec<(EntryId, Vec<AncienneGraine>)>,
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
            historiques: Vec::new(),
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
        let mut historiques = Vec::new();
        for record in &records {
            let (seed, anciennes) = record.open(key, &vault_id)?;
            entries.push((record.id, seed));
            if !anciennes.is_empty() {
                historiques.push((record.id, anciennes));
            }
        }
        Ok(Self {
            vault_id,
            entries,
            historiques,
        })
    }

    /// Graine enregistrée pour cette entrée, s'il y en a une.
    pub fn get(&self, id: &EntryId) -> Option<&WalletSeed> {
        self.entries.iter().find(|(i, _)| i == id).map(|(_, s)| s)
    }

    /// Anciennes phrases de cette entrée, de la plus ancienne à la plus
    /// récente. Vide si la phrase n'a jamais été remplacée.
    pub fn anciennes(&self, id: &EntryId) -> &[AncienneGraine] {
        self.historiques
            .iter()
            .find(|(i, _)| i == id)
            .map_or(&[], |(_, anciennes)| anciennes.as_slice())
    }

    /// Remplace la phrase d'une entrée en **gardant l'ancienne** dans son
    /// historique, horodatée `maintenant_ms`.
    ///
    /// Refusé, sans rien modifier, quand aucune phrase n'est enregistrée
    /// (rien à remplacer : c'est [`WalletSeedStore::set`] qui l'attache) ou
    /// quand l'historique compte déjà [`MAX_ANCIENNES`] phrases. Le refus ne
    /// supprime jamais la plus ancienne pour faire de la place.
    pub fn remplacer(
        &mut self,
        id: EntryId,
        nouvelle: WalletSeed,
        maintenant_ms: u64,
    ) -> Result<()> {
        let Some(position) = self.entries.iter().position(|(i, _)| *i == id) else {
            return Err(Error::WalletSeedNotFound);
        };
        if self.anciennes(&id).len() >= MAX_ANCIENNES {
            return Err(Error::HistoriqueGrainePlein);
        }
        let ancienne = core::mem::replace(&mut self.entries[position].1, nouvelle);
        let entree = AncienneGraine {
            graine: ancienne,
            remplacee_le: maintenant_ms,
        };
        match self.historiques.iter_mut().find(|(i, _)| *i == id) {
            Some((_, anciennes)) => anciennes.push(entree),
            None => self.historiques.push((id, vec![entree])),
        }
        Ok(())
    }

    /// Enregistre la graine d'une entrée qui n'en a pas encore.
    ///
    /// Pour remplacer une graine existante, passer par
    /// [`WalletSeedStore::remplacer`], qui garde l'ancienne : `set` sur une
    /// entrée qui en porte déjà une l'écrase sans historique, et n'est gardé
    /// que pour les appelants qui viennent de vérifier qu'elle était absente.
    pub fn set(&mut self, id: EntryId, seed: WalletSeed) {
        match self.entries.iter_mut().find(|(i, _)| *i == id) {
            Some((_, existante)) => *existante = seed,
            None => self.entries.push((id, seed)),
        }
    }

    /// Compare une phrase candidate à celle enregistrée pour cette entrée,
    /// sans jamais rendre ni afficher la phrase enregistrée.
    ///
    /// `None` quand aucune graine n'est enregistrée : un état distinct de
    /// « ça ne correspond pas », que l'appelant doit pouvoir dire autrement à
    /// l'utilisateur — l'un se corrige en enregistrant une graine, l'autre en
    /// relisant son papier.
    ///
    /// La comparaison ne porte jamais sur le texte joint des mots : sa
    /// longueur en octets varie avec le choix des mots eux-mêmes (de 47 à 107
    /// octets pour 12 mots, par exemple une soixantaine de valeurs), et
    /// fuirait donc au temps une statistique **du contenu** de la phrase, pas
    /// seulement de sa forme. Elle porte à la place sur [`forme_canonique`],
    /// une largeur fixe de deux octets par mot (son indice dans la liste
    /// BIP-39), à temps constant sur le contenu via `subtle`. Seul le nombre
    /// de mots reste distinguable au temps **de cette comparaison** : deux
    /// tampons de tailles différentes ne se comparent pas en temps constant.
    /// C'est un fait d'environ 2,3 bits — laquelle des cinq longueurs
    /// admises — sur un secret de 128 à 256 bits, et il ne mène à aucun
    /// chemin vers son contenu. Si [`forme_canonique`] rend `None` (mot hors
    /// liste BIP-39, cas inatteignable en pratique — voir sa documentation),
    /// le verdict est `Some(false)`, jamais une panique.
    ///
    /// Cette borne de temps constant ne couvre que la comparaison ci-dessous,
    /// pas la *construction* de `forme_canonique` : celle-ci appelle
    /// [`indice_du_mot`], dont le balayage de la liste s'arrête au premier
    /// mot trouvé, si bien que le temps de construction dépend des indices
    /// des mots **enregistrés** — une statistique du contenu, réintroduite au
    /// temps, à côté de la comparaison elle-même qui, elle, reste à temps
    /// constant. Ce canal est accepté, pas fermé, pour trois raisons :
    ///
    /// - son amplitude est bornée : au plus 2048 comparaisons de `&str` par
    ///   mot, soit quelques microsecondes ;
    /// - dans le binaire livré, aucun moyen de déclencher et chronométrer
    ///   cette mesure sans une action humaine par mesure. Les deux sites
    ///   d'appel de production sont le bouton « Vérifier » d'une fenêtre
    ///   Win32 native (`wallet_window::verification`) et le chemin terminal
    ///   de `verify-wallet-seed` sans `--fenetre`, qui lit la phrase
    ///   candidate à une invite masquée ; l'un comme l'autre exige d'avoir
    ///   déjà saisi le mot de passe maître de façon interactive — invite
    ///   masquée du terminal (`master_password::read_once`) ou champ de la
    ///   fenêtre d'ouverture (`wallet_window::ouverture`) —, puis un clic ou
    ///   une frappe de plus **par mesure**, que rien ne peut poser à la place
    ///   d'un humain. Compilé avec la fonctionnalité `devtest`, en revanche,
    ///   `--mot-de-passe-de-test` et `--graine-de-test` rendent la mesure
    ///   entièrement scriptable : cette borne ne vaut que pour le binaire
    ///   livré ;
    /// - surtout, atteindre `verifie` exige d'avoir **déjà ouvert le
    ///   coffre** — et quiconque peut l'ouvrir peut simplement lancer
    ///   `reveal-wallet-seed`, qui affiche la phrase directement. C'est
    ///   cette raison-là qui porte l'acceptation ; les deux autres ne font
    ///   que la border.
    pub fn verifie(&self, id: &EntryId, candidate: &WalletSeed) -> Option<bool> {
        let enregistree = self.get(id)?;
        let attendue = match forme_canonique(enregistree) {
            Some(forme) => forme,
            None => return Some(false),
        };
        let proposee = match forme_canonique(candidate) {
            Some(forme) => forme,
            None => return Some(false),
        };
        if attendue.len() != proposee.len() {
            return Some(false);
        }
        Some(bool::from(attendue.ct_eq(&proposee)))
    }

    /// Retire la graine d'une entrée, si elle existait — sans effet sinon.
    ///
    /// À appeler quand l'entrée elle-même est supprimée du coffre, pour ne
    /// pas laisser une graine orpheline : responsabilité de l'appelant, ce
    /// module ne connaît pas le cycle de vie des entrées.
    pub fn remove(&mut self, id: &EntryId) {
        self.entries.retain(|(i, _)| i != id);
        self.historiques.retain(|(i, _)| i != id);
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
            records.push(WalletSeedRecord::seal(
                *id,
                seed,
                self.anciennes(id),
                key,
                &self.vault_id,
                rng,
            )?);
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

    /// Vecteur officiel BIP-39, entropie de 128 bits à zéro.
    fn mots_valides_12() -> Vec<String> {
        mots(
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon \
              abandon about",
        )
    }

    /// Vecteur officiel BIP-39, entropie de 256 bits à zéro. **Pas** le
    /// vecteur 12 mots doublé : cette concaténation-là ne satisfait aucune
    /// somme de contrôle, et le contrôle la refuse depuis ce jalon.
    fn mots_valides_24() -> Vec<String> {
        mots(
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon \
              abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon \
              abandon abandon abandon art",
        )
    }

    /// Vecteur officiel BIP-39, entropie de 128 bits à `0x7f`. Utile là où
    /// une phrase valide ne doit pas être faite d'un seul mot répété.
    fn mots_valides_12_variés() -> Vec<String> {
        mots("legal winner thank year wave sausage worth useful legal winner thank yellow")
    }

    fn mots(phrase: &str) -> Vec<String> {
        phrase.split_whitespace().map(String::from).collect()
    }

    #[test]
    fn les_cinq_longueurs_de_la_norme_sont_acceptees() {
        // Vecteurs officiels, entropie à zéro sur 160, 192 et 224 bits.
        for phrase in [
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon \
             abandon abandon abandon abandon address",
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon \
             abandon abandon abandon abandon abandon abandon abandon agent",
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon \
             abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon \
             admit",
        ] {
            assert!(WalletSeed::parse(mots(phrase)).is_ok(), "{phrase}");
        }
        assert!(WalletSeed::parse(mots_valides_12()).is_ok());
        assert!(WalletSeed::parse(mots_valides_24()).is_ok());
        assert!(WalletSeed::parse(mots_valides_12_variés()).is_ok());
    }

    #[test]
    fn une_longueur_hors_norme_est_refusee_pour_sa_longueur() {
        for n in [0, 1, 11, 13, 14, 23, 25] {
            let mots: Vec<String> = if n == 25 {
                let mut mots = mots_valides_24();
                mots.push("about".to_owned());
                mots
            } else {
                mots_valides_24().into_iter().take(n).collect()
            };
            assert_eq!(
                WalletSeed::parse(mots),
                Err(Error::MnemonicWordCount),
                "n={n}"
            );
        }
    }

    #[test]
    fn un_mot_hors_de_la_liste_est_refuse_pour_ce_motif() {
        let mut mots = mots_valides_12();
        mots[5] = "cecinestpasunmotbip39".to_owned();
        assert_eq!(WalletSeed::parse(mots), Err(Error::MnemonicUnknownWord));
    }

    #[test]
    fn un_mot_substitue_par_un_autre_mot_de_la_liste_est_refuse_par_la_somme_de_controle() {
        // Le cœur de ce jalon : ces trois phrases n'ont que des mots
        // légitimes et la bonne longueur. Seule la somme de contrôle les
        // distingue d'une phrase authentique — et c'est exactement la faute
        // de recopie qu'un humain commet.
        for (position, remplacant) in [(0, "lemon"), (5, "salt"), (11, "yard")] {
            let mut mots = mots_valides_12_variés();
            mots[position] = remplacant.to_owned();
            assert_eq!(
                WalletSeed::parse(mots),
                Err(Error::MnemonicChecksum),
                "position={position}"
            );
        }
    }

    #[test]
    fn la_somme_de_controle_ne_depend_pas_de_la_repetition_d_un_mot() {
        // Le vecteur 12 mots doublé est fait de mots tous valides et compte
        // 24 mots : avant ce jalon il passait, et c'est précisément le genre
        // de phrase qu'aucun portefeuille n'a jamais produite.
        let mut mots = mots_valides_12();
        mots.extend(mots_valides_12());
        assert_eq!(WalletSeed::parse(mots), Err(Error::MnemonicChecksum));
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

    /// Un magasin d'une seule entrée, avec sa clé et ses identifiants.
    fn magasin_avec(
        graine: WalletSeed,
        n: u8,
    ) -> (WalletSeedStore, Key, VaultId, EntryId, TestRng) {
        let mut rng = TestRng::new(n);
        let key = random_key(&mut rng);
        let vault_id = VaultId::generate(&mut rng);
        let id = EntryId::generate(&mut rng);
        let mut magasin = WalletSeedStore::empty(vault_id);
        magasin.set(id, graine);
        (magasin, key, vault_id, id, rng)
    }

    #[test]
    fn remplacer_garde_l_ancienne_phrase_et_survit_au_disque() {
        let premiere = WalletSeed::parse(mots_valides_12()).unwrap();
        let seconde = WalletSeed::parse(mots_valides_12_variés()).unwrap();
        let troisieme = WalletSeed::parse(mots_valides_24()).unwrap();
        let (mut magasin, key, vault_id, id, mut rng) = magasin_avec(premiere.clone(), 40);

        magasin.remplacer(id, seconde.clone(), 1_000).unwrap();
        magasin.remplacer(id, troisieme.clone(), 2_000).unwrap();
        let octets = magasin.save(&key, &mut rng).unwrap();
        let relu = WalletSeedStore::load(&octets, &key, vault_id).unwrap();

        assert_eq!(relu.get(&id), Some(&troisieme));
        let anciennes = relu.anciennes(&id);
        assert_eq!(anciennes.len(), 2);
        // De la plus ancienne à la plus récente.
        assert_eq!(anciennes[0].graine(), &premiere);
        assert_eq!(anciennes[0].remplacee_le(), 1_000);
        assert_eq!(anciennes[1].graine(), &seconde);
        assert_eq!(anciennes[1].remplacee_le(), 2_000);
    }

    #[test]
    fn remplacer_est_refuse_quand_l_historique_est_plein_sans_rien_supprimer() {
        let premiere = WalletSeed::parse(mots_valides_12()).unwrap();
        let (mut magasin, _, _, id, _) = magasin_avec(premiere, 41);
        for n in 0..MAX_ANCIENNES {
            magasin
                .remplacer(
                    id,
                    WalletSeed::parse(mots_valides_12_variés()).unwrap(),
                    n as u64,
                )
                .unwrap();
        }
        let courante = magasin.get(&id).cloned();
        let avant = magasin.anciennes(&id).to_vec();
        assert!(matches!(
            magasin.remplacer(id, WalletSeed::parse(mots_valides_24()).unwrap(), 99),
            Err(Error::HistoriqueGrainePlein)
        ));
        assert_eq!(magasin.get(&id).cloned(), courante);
        assert_eq!(magasin.anciennes(&id), avant.as_slice());
    }

    #[test]
    fn remplacer_sans_phrase_enregistree_est_refuse() {
        let mut rng = TestRng::new(42);
        let vault_id = VaultId::generate(&mut rng);
        let mut magasin = WalletSeedStore::empty(vault_id);
        let id = EntryId::generate(&mut rng);
        assert!(matches!(
            magasin.remplacer(id, WalletSeed::parse(mots_valides_12()).unwrap(), 1),
            Err(Error::WalletSeedNotFound)
        ));
        assert!(magasin.is_empty());
    }

    #[test]
    fn une_phrase_jamais_remplacee_garde_l_ancienne_forme_lisible_de_tous() {
        let graine = WalletSeed::parse(mots_valides_12()).unwrap();
        let (magasin, key, vault_id, id, mut rng) = magasin_avec(graine.clone(), 43);
        let octets = magasin.save(&key, &mut rng).unwrap();
        // Le clair d'un enregistrement sans historique est la liste CBOR de
        // mots d'origine : c'est ce que décode une version antérieure.
        let records = WalletSeedRecord::decode_all(&octets[FILE_PREFIX_LEN..], 1).unwrap();
        let clair = open(
            &key,
            &records[0].nonce,
            &aad_pour(&vault_id, &id),
            &records[0].ciphertext,
        )
        .unwrap();
        let mots: Vec<String> = ciborium::from_reader(&clair[..]).unwrap();
        assert_eq!(WalletSeed::depuis_contenu_dechiffre(mots), graine);
    }

    #[test]
    fn une_version_de_clair_inconnue_est_refusee() {
        let mut clair = Vec::new();
        let v3 = ClairV2 {
            v: 3,
            courante: mots_valides_12(),
            anciennes: Vec::new(),
        };
        ciborium::into_writer(&v3, &mut clair).unwrap();
        assert!(matches!(
            decoder_clair(&clair),
            Err(Error::WalletSeedFileMalformed)
        ));
    }

    #[test]
    fn verifier_ne_compare_qu_a_la_phrase_courante() {
        let ancienne = WalletSeed::parse(mots_valides_12()).unwrap();
        let courante = WalletSeed::parse(mots_valides_24()).unwrap();
        let (mut magasin, _, _, id, _) = magasin_avec(ancienne.clone(), 44);
        magasin.remplacer(id, courante.clone(), 5).unwrap();
        assert_eq!(magasin.verifie(&id, &courante), Some(true));
        assert_eq!(magasin.verifie(&id, &ancienne), Some(false));
    }

    #[test]
    fn retirer_une_entree_retire_aussi_son_historique() {
        let (mut magasin, _, _, id, _) =
            magasin_avec(WalletSeed::parse(mots_valides_12()).unwrap(), 45);
        magasin
            .remplacer(id, WalletSeed::parse(mots_valides_24()).unwrap(), 1)
            .unwrap();
        magasin.remove(&id);
        assert!(magasin.anciennes(&id).is_empty());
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
    fn le_chemin_sans_controle_accepte_une_somme_de_controle_fausse() {
        let mut mots = mots_valides_12_variés();
        mots[5] = "salt".to_owned();
        // Refusée par le chemin par défaut…
        assert_eq!(
            WalletSeed::parse(mots.clone()),
            Err(Error::MnemonicChecksum)
        );
        // …acceptée par le chemin explicite, qui existe pour Electrum.
        assert!(WalletSeed::parse_sans_controle(mots).is_ok());
    }

    #[test]
    fn le_chemin_sans_controle_refuse_quand_meme_les_deux_autres_motifs() {
        let mut mots = mots_valides_12();
        mots[5] = "cecinestpasunmotbip39".to_owned();
        assert_eq!(
            WalletSeed::parse_sans_controle(mots),
            Err(Error::MnemonicUnknownWord)
        );
        assert_eq!(
            WalletSeed::parse_sans_controle(mots_valides_12().into_iter().take(11).collect()),
            Err(Error::MnemonicWordCount)
        );
    }

    #[test]
    fn une_graine_enregistree_sans_controle_se_relit_normalement() {
        // La preuve que le contournement ne crée pas un second format : ce
        // qu'il écrit passe par le même scellement et la même relecture.
        let mut mots = mots_valides_12_variés();
        mots[0] = "lemon".to_owned();
        let graine = WalletSeed::parse_sans_controle(mots).unwrap();

        let vault_id = VaultId::from_bytes([3u8; 32]);
        let cle = random_key(&mut TestRng::new(4));
        let id = EntryId::from_bytes([9u8; 16]);

        let mut magasin = WalletSeedStore::empty(vault_id);
        magasin.set(id, graine.clone());
        let octets = magasin.save(&cle, &mut TestRng::new(5)).unwrap();

        let relu = WalletSeedStore::load(&octets, &cle, vault_id).unwrap();
        assert_eq!(relu.get(&id), Some(&graine));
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

    #[test]
    fn verifie_reconnait_la_phrase_exacte_et_rejette_toute_autre() {
        let vault_id = VaultId::from_bytes([1u8; 32]);
        let id = EntryId::from_bytes([2u8; 16]);
        let mut magasin = WalletSeedStore::empty(vault_id);
        magasin.set(id, WalletSeed::parse(mots_valides_12_variés()).unwrap());

        let exacte = WalletSeed::parse(mots_valides_12_variés()).unwrap();
        assert_eq!(magasin.verifie(&id, &exacte), Some(true));

        // Une phrase qui n'en diffère que par un mot de même longueur que
        // l'original ("sausage" → "satisfy", sept caractères chacun) : le
        // même nombre de mots, donc la même forme canonique en longueur
        // (`forme_canonique`), donc une décision qui ne peut venir que de
        // `ct_eq` sur le contenu — jamais du court-circuit de longueur
        // ci-dessous. C'est le cas qui épingle un défaut de `ct_eq` lui-même,
        // pas seulement du contrôle de longueur qui le précède.
        let mut mots = mots_valides_12_variés();
        mots[5] = "satisfy".to_owned();
        let approchante = WalletSeed::parse_sans_controle(mots).unwrap();
        assert_eq!(magasin.verifie(&id, &approchante), Some(false));

        // Une phrase valide mais d'une autre longueur (nombre de mots
        // différent) : c'est la seule chose que le court-circuit de longueur
        // observe désormais, voir `forme_canonique`.
        let autre = WalletSeed::parse(mots_valides_24()).unwrap();
        assert_eq!(magasin.verifie(&id, &autre), Some(false));
    }

    #[test]
    fn verifie_rejette_un_mot_de_longueur_differente_sans_court_circuiter_dessus() {
        // Même nombre de mots que l'original, mais un mot remplacé par un
        // mot d'une longueur en caractères différente ("sausage", sept
        // caractères, → "salt", quatre). Sous l'ancienne comparaison par
        // texte joint, ce cas sortait par le court-circuit de longueur sans
        // jamais atteindre `ct_eq` : le texte joint de la candidate était
        // plus court de trois octets. Avec `forme_canonique` (deux octets
        // par mot, quel que soit sa longueur en caractères), la longueur en
        // octets comparée ne dépend plus que du nombre de mots — identique
        // ici — et ce cas est donc, lui aussi, décidé par `ct_eq`.
        let vault_id = VaultId::from_bytes([1u8; 32]);
        let id = EntryId::from_bytes([3u8; 16]);
        let mut magasin = WalletSeedStore::empty(vault_id);
        magasin.set(id, WalletSeed::parse(mots_valides_12_variés()).unwrap());

        let mut mots = mots_valides_12_variés();
        mots[5] = "salt".to_owned();
        let approchante = WalletSeed::parse_sans_controle(mots).unwrap();
        assert_eq!(magasin.verifie(&id, &approchante), Some(false));
    }

    /// [`forme_canonique`] rend `None` sur un mot hors liste BIP-39, et
    /// [`WalletSeedStore::verifie`] en fait un `Some(false)` plutôt qu'une
    /// panique — parce qu'elle est appelée depuis un `WNDPROC` Win32, où une
    /// panique tue le processus entier (`docs/design.md` §8).
    ///
    /// Cette branche est inatteignable par les portes d'entrée publiques,
    /// qui refusent toutes un mot hors liste. Elle est atteignable **sans
    /// aucun artifice** par [`WalletSeed::depuis_contenu_dechiffre`], `fn`
    /// privé du module donc visible d'ici, et qui ne revalide rien par
    /// conception : c'est exactement la porte par laquelle un invariant
    /// rompu ailleurs (fichier scellé par une version future, bogue de
    /// sérialisation) arriverait jusqu'ici en production.
    ///
    /// Sans ce test, un retour à `.expect(...)` passerait au vert et
    /// abattrait la fenêtre de vérification.
    #[test]
    fn une_graine_aux_mots_hors_liste_ne_correspond_a_rien_sans_paniquer() {
        let vault_id = VaultId::from_bytes([1u8; 32]);
        let id = EntryId::from_bytes([5u8; 16]);
        let hors_liste = mots("zzz zzz zzz zzz zzz zzz zzz zzz zzz zzz zzz zzz");

        // Côté graine enregistrée.
        let mut magasin = WalletSeedStore::empty(vault_id);
        magasin.set(id, WalletSeed::depuis_contenu_dechiffre(hors_liste.clone()));
        let candidate = WalletSeed::parse(mots_valides_12()).unwrap();
        assert_eq!(magasin.verifie(&id, &candidate), Some(false));

        // Côté candidate, l'autre appel à `forme_canonique`.
        let mut magasin = WalletSeedStore::empty(vault_id);
        magasin.set(id, WalletSeed::parse(mots_valides_12()).unwrap());
        let candidate = WalletSeed::depuis_contenu_dechiffre(hors_liste);
        assert_eq!(magasin.verifie(&id, &candidate), Some(false));
    }

    #[test]
    fn verifie_distingue_l_absence_de_graine_d_une_non_correspondance() {
        let vault_id = VaultId::from_bytes([1u8; 32]);
        let magasin = WalletSeedStore::empty(vault_id);
        let inconnue = EntryId::from_bytes([7u8; 16]);
        let candidate = WalletSeed::parse(mots_valides_12()).unwrap();
        assert_eq!(magasin.verifie(&inconnue, &candidate), None);
    }
}
