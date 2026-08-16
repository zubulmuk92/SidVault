//! En-tête du fichier `.svault` : disposition binaire et données associées.
//!
//! Ce parseur lit des octets qui ont pu être entièrement fabriqués par un
//! attaquant. Chaque longueur déclarée est bornée avant toute allocation et
//! chaque champ réservé est vérifié nul.

use crate::crypto::aead::NONCE_LEN;
use crate::error::{Error, Result};
use crate::keyslot::{Keyslot, KEYSLOT_RECORD_LEN, MAX_KEYSLOTS};
use crate::model::VaultId;

/// Signature du format.
pub const MAGIC: [u8; 8] = *b"SIDVAULT";

/// Version de format produite par cette version du code.
pub const FORMAT_VERSION: u16 = 1;

/// Taille du préfixe d'en-tête, hors keyslots.
pub const HEADER_PREFIX_LEN: usize = 88;

/// Taille des données associées communes : magic, version, identifiant de coffre.
pub const AAD_CORE_LEN: usize = 42;

/// Taille maximale admise pour l'index chiffré : 64 Mio.
pub const MAX_INDEX_LEN: u64 = 64 * 1024 * 1024;

/// Nombre maximal d'entrées dans un coffre.
pub const MAX_ENTRY_COUNT: u32 = 100_000;

// La somme des champs du préfixe doit valoir exactement HEADER_PREFIX_LEN.
// Un champ ajouté ou redimensionné doit casser la compilation, pas produire
// un recouvrement silencieux.
const _: () = assert!(HEADER_PREFIX_LEN == 8 + 2 + 2 + 1 + 3 + 32 + NONCE_LEN + 8 + 4 + 4);

/// Calcule les données associées communes à partir d'un identifiant de coffre.
pub fn aad_core_pour(vault_id: &VaultId) -> [u8; AAD_CORE_LEN] {
    let mut aad = [0u8; AAD_CORE_LEN];
    aad[..8].copy_from_slice(&MAGIC);
    aad[8..10].copy_from_slice(&FORMAT_VERSION.to_le_bytes());
    aad[10..42].copy_from_slice(vault_id.as_bytes());
    aad
}

/// En-tête décodé.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    /// Identifiant immuable du coffre.
    pub vault_id: VaultId,
    /// Nonce du blob d'index.
    pub index_nonce: [u8; NONCE_LEN],
    /// Longueur du blob d'index chiffré.
    pub index_len: u64,
    /// Nombre d'enregistrements d'entrée qui suivent l'index.
    pub entry_count: u32,
    /// Compteur de génération : incrémenté à chaque [`serialize`](crate::vault::UnlockedVault::serialize).
    ///
    /// N'importe quelle valeur `u32` est valide ; aucune borne n'est imposée
    /// à la lecture. Voir [`Header::aad_index`] pour ce que ce compteur
    /// apporte réellement, et ce qu'il n'apporte pas.
    pub generation: u32,
    /// Keyslots, au moins un.
    pub keyslots: Vec<Keyslot>,
}

impl Header {
    /// Données associées communes à l'index et aux entrées.
    ///
    /// Volontairement limitées au magic, à la version et à l'identifiant de
    /// coffre. `header_len`, `keyslot_count`, `index_len` et `entry_count`
    /// en sont exclus : ce sont des champs structurels, dont la
    /// falsification produit une erreur d'analyse ou un échec
    /// d'authentification, jamais un affaiblissement cryptographique. Cette
    /// exclusion est ce qui permet d'ajouter un keyslot sans réchiffrer le
    /// coffre (spec §4.2).
    ///
    /// Le compteur de génération (`generation`) en est délibérément exclu
    /// lui aussi — voir [`Header::aad_index`] pour la raison.
    pub fn aad_core(&self) -> [u8; AAD_CORE_LEN] {
        aad_core_pour(&self.vault_id)
    }

    /// Données associées de l'opération AEAD de l'index : `AAD_CORE ‖ generation` (LE, 4 octets).
    ///
    /// L'index est déjà entièrement rescellé à chaque sauvegarde ; lier le
    /// compteur de génération ici ne coûte donc rien. Le lier à `AAD_CORE`
    /// à la place forcerait un rechiffrement de **chaque** corps d'entrée à
    /// chaque sauvegarde, ce qui détruirait la stabilité binaire des
    /// enregistrements d'entrée inchangés et transformerait une sauvegarde
    /// en coût proportionnel à la taille totale du coffre plutôt qu'à ce qui
    /// a réellement changé. C'est pourquoi l'AAD d'un corps d'entrée
    /// ([`crate::vault::blob::entry_aad`]) reste `AAD_CORE ‖ id`, sans le
    /// compteur de génération.
    pub fn aad_index(&self) -> Vec<u8> {
        let mut aad = self.aad_core().to_vec();
        aad.extend_from_slice(&self.generation.to_le_bytes());
        aad
    }

    /// Taille de l'en-tête encodé, keyslots compris.
    pub fn encoded_len(&self) -> usize {
        HEADER_PREFIX_LEN + self.keyslots.len() * KEYSLOT_RECORD_LEN
    }

    /// Sérialise l'en-tête.
    ///
    /// # Panics
    ///
    /// Panique si `self.keyslots.len() > MAX_KEYSLOTS`. C'est une erreur de
    /// programmation sur des données que la crate a elle-même construites —
    /// jamais une entrée à faire échouer proprement : sans ce garde-fou,
    /// `self.keyslots.len() as u8` (position 12) et `encoded_len() as u16`
    /// (position 10) tronqueraient silencieusement le nombre réel de
    /// keyslots, et `decode` accepterait ensuite l'en-tête tronqué comme
    /// s'il était cohérent. `assert!` plutôt que `debug_assert!` : un build
    /// release ne doit pas pouvoir corrompre un coffre en silence.
    pub fn encode(&self) -> Vec<u8> {
        assert!(
            self.keyslots.len() <= MAX_KEYSLOTS,
            "en-tête construit avec {} keyslots, au-delà du maximum admis ({MAX_KEYSLOTS}) : \
             erreur de programmation dans le code appelant, pas une donnée à valider",
            self.keyslots.len()
        );
        let mut out = vec![0u8; self.encoded_len()];
        out[..8].copy_from_slice(&MAGIC);
        out[8..10].copy_from_slice(&FORMAT_VERSION.to_le_bytes());
        out[10..12].copy_from_slice(&(self.encoded_len() as u16).to_le_bytes());
        out[12] = self.keyslots.len() as u8;
        // out[13..16] : réservé, nul.
        out[16..48].copy_from_slice(self.vault_id.as_bytes());
        out[48..72].copy_from_slice(&self.index_nonce);
        out[72..80].copy_from_slice(&self.index_len.to_le_bytes());
        out[80..84].copy_from_slice(&self.entry_count.to_le_bytes());
        out[84..88].copy_from_slice(&self.generation.to_le_bytes());

        for (i, slot) in self.keyslots.iter().enumerate() {
            let debut = HEADER_PREFIX_LEN + i * KEYSLOT_RECORD_LEN;
            out[debut..debut + KEYSLOT_RECORD_LEN].copy_from_slice(&slot.to_record());
        }
        out
    }

    /// Analyse un en-tête depuis le début de `bytes`.
    ///
    /// `bytes` peut être plus long que l'en-tête : le reste est ignoré.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < HEADER_PREFIX_LEN {
            return Err(Error::Malformed);
        }
        if bytes[..8] != MAGIC {
            return Err(Error::BadMagic);
        }

        let version = u16::from_le_bytes(bytes[8..10].try_into().expect("2 octets"));
        if version != FORMAT_VERSION {
            return Err(Error::UnsupportedVersion(version));
        }

        let header_len = u16::from_le_bytes(bytes[10..12].try_into().expect("2 octets")) as usize;
        let keyslot_count = bytes[12] as usize;

        if bytes[13] != 0 || bytes[14] != 0 || bytes[15] != 0 {
            return Err(Error::ReservedFieldSet);
        }
        // Les octets 84..88 ne sont plus réservés depuis l'ajout du compteur
        // de génération : ils portent désormais `generation`, décodé plus
        // bas. N'importe quelle valeur `u32` y est valide.

        if keyslot_count == 0 {
            // Un coffre sans keyslot est définitivement inouvrable.
            return Err(Error::Malformed);
        }
        if keyslot_count > MAX_KEYSLOTS {
            return Err(Error::TooManyKeyslots);
        }
        if header_len != HEADER_PREFIX_LEN + keyslot_count * KEYSLOT_RECORD_LEN {
            return Err(Error::Malformed);
        }
        if bytes.len() < header_len {
            return Err(Error::Malformed);
        }

        let mut vault_id_octets = [0u8; 32];
        vault_id_octets.copy_from_slice(&bytes[16..48]);
        let mut index_nonce = [0u8; NONCE_LEN];
        index_nonce.copy_from_slice(&bytes[48..72]);

        let index_len = u64::from_le_bytes(bytes[72..80].try_into().expect("8 octets"));
        if index_len > MAX_INDEX_LEN {
            return Err(Error::Malformed);
        }

        let entry_count = u32::from_le_bytes(bytes[80..84].try_into().expect("4 octets"));
        if entry_count > MAX_ENTRY_COUNT {
            return Err(Error::Malformed);
        }

        let generation = u32::from_le_bytes(bytes[84..88].try_into().expect("4 octets"));

        let mut keyslots = Vec::with_capacity(keyslot_count);
        for i in 0..keyslot_count {
            let debut = HEADER_PREFIX_LEN + i * KEYSLOT_RECORD_LEN;
            let record: &[u8; KEYSLOT_RECORD_LEN] = bytes[debut..debut + KEYSLOT_RECORD_LEN]
                .try_into()
                .expect("tranche de taille fixe");
            keyslots.push(Keyslot::from_record(record)?);
        }

        Ok(Self {
            vault_id: VaultId::from_bytes(vault_id_octets),
            index_nonce,
            index_len,
            entry_count,
            generation,
            keyslots,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::kdf::Argon2Params;
    use crate::keyslot::{Credentials, Keyslot};
    // `Rng` est requis dans la portée pour appeler `fill_bytes`.
    use crate::rng::{random_key, Rng, TestRng};

    fn en_tete_exemple() -> Header {
        let mut rng = TestRng::new(1);
        let vault_key = random_key(&mut rng);
        let vault_id = VaultId::generate(&mut rng);
        let aad_core = aad_core_pour(&vault_id);
        let params = Argon2Params {
            m_kib: 8192,
            t: 1,
            p: 1,
        };

        let slot = Keyslot::create(
            &Credentials::PasswordKeyfile {
                password: b"mdp",
                keyfile: &[7u8; 32],
            },
            &vault_key,
            params,
            0,
            &aad_core,
            &mut rng,
        )
        .unwrap();

        Header {
            vault_id,
            index_nonce: [0x33; NONCE_LEN],
            index_len: 512,
            entry_count: 3,
            generation: 0,
            keyslots: vec![slot],
        }
    }

    #[test]
    fn aad_core_fait_42_octets_et_est_stable() {
        let h = en_tete_exemple();
        let a = h.aad_core();
        assert_eq!(a.len(), AAD_CORE_LEN);
        assert_eq!(&a[..8], &MAGIC);
        assert_eq!(&a[8..10], &FORMAT_VERSION.to_le_bytes());
        assert_eq!(&a[10..42], h.vault_id.as_bytes());
        assert_eq!(a, h.aad_core());
    }

    /// L'AAD ne doit dépendre ni du nombre de keyslots ni de la taille de
    /// l'index : c'est ce qui permet d'ajouter un slot sans réchiffrer le
    /// coffre (spec §4.2).
    #[test]
    fn aad_core_ignore_les_champs_structurels() {
        let h = en_tete_exemple();
        let attendu = h.aad_core();

        let mut variante = en_tete_exemple();
        variante.index_len = 999_999;
        variante.entry_count = 42;
        variante.keyslots.push(variante.keyslots[0].clone());
        assert_eq!(variante.aad_core(), attendu);
    }

    #[test]
    fn aller_retour_binaire() {
        let h = en_tete_exemple();
        let octets = h.encode();
        assert_eq!(octets.len(), h.encoded_len());
        assert_eq!(octets.len(), HEADER_PREFIX_LEN + KEYSLOT_RECORD_LEN);
        assert_eq!(Header::decode(&octets).unwrap(), h);
    }

    #[test]
    fn aller_retour_avec_plusieurs_slots() {
        let mut h = en_tete_exemple();
        h.keyslots.push(h.keyslots[0].clone());
        h.keyslots.push(h.keyslots[0].clone());
        assert_eq!(Header::decode(&h.encode()).unwrap(), h);
    }

    #[test]
    fn magic_errone_rejete() {
        let mut octets = en_tete_exemple().encode();
        octets[0] = b'X';
        assert_eq!(Header::decode(&octets), Err(Error::BadMagic));
    }

    #[test]
    fn version_future_rejetee_explicitement() {
        let mut octets = en_tete_exemple().encode();
        octets[8..10].copy_from_slice(&999u16.to_le_bytes());
        assert_eq!(Header::decode(&octets), Err(Error::UnsupportedVersion(999)));
    }

    #[test]
    fn champs_reserves_non_nuls_rejetes() {
        // Seuls les octets 13..16 restent réservés : 84..88 portent
        // désormais le compteur de génération, dont n'importe quelle valeur
        // est valide (voir `generation_fait_un_aller_retour...` ci-dessous).
        for position in [13usize, 14, 15] {
            let mut octets = en_tete_exemple().encode();
            octets[position] = 1;
            assert_eq!(
                Header::decode(&octets),
                Err(Error::ReservedFieldSet),
                "octet réservé {position} accepté"
            );
        }
    }

    /// Le compteur de génération fait un aller-retour à l'offset 84, en
    /// little-endian. La valeur choisie n'est pas un palindrome d'octets
    /// (`0D 0C 0B 0A` inversé donne `0A 0B 0C 0D`, différent) : une erreur de
    /// boutisme dans `encode`/`decode` ferait échouer cette assertion.
    #[test]
    fn generation_fait_un_aller_retour_a_l_offset_84_en_little_endian() {
        let mut h = en_tete_exemple();
        h.generation = 0x0A0B_0C0D;
        let octets = h.encode();

        assert_eq!(
            &octets[84..88],
            &[0x0D, 0x0C, 0x0B, 0x0A],
            "generation absente de l'offset 84, ou mauvais boutisme"
        );
        assert_eq!(Header::decode(&octets).unwrap().generation, 0x0A0B_0C0D);
    }

    /// N'importe quelle valeur `u32`, y compris 0 et `u32::MAX`, est acceptée
    /// sans borne : aucune plage n'est imposée sur ce compteur.
    #[test]
    fn generation_n_a_aucune_borne() {
        for valeur in [0u32, 1, u32::MAX, u32::MAX - 1] {
            let mut h = en_tete_exemple();
            h.generation = valeur;
            assert_eq!(Header::decode(&h.encode()).unwrap().generation, valeur);
        }
    }

    /// `AAD_CORE` ne dépend pas de la génération : c'est `aad_index` qui la
    /// lie, pas `aad_core`. Sans cette distinction, un keyslot ou un corps
    /// d'entrée devrait être rechiffré à chaque incrément de génération.
    #[test]
    fn aad_core_ignore_la_generation_mais_aad_index_en_depend() {
        let mut h = en_tete_exemple();
        h.generation = 1;
        let aad_core_1 = h.aad_core();
        let aad_index_1 = h.aad_index();

        h.generation = 2;
        let aad_core_2 = h.aad_core();
        let aad_index_2 = h.aad_index();

        assert_eq!(aad_core_1, aad_core_2, "aad_core dépend de la génération");
        assert_ne!(
            aad_index_1, aad_index_2,
            "aad_index ne dépend pas de la génération"
        );
        assert_eq!(aad_index_1.len(), AAD_CORE_LEN + 4);
    }

    #[test]
    fn header_len_incoherent_rejete() {
        let mut octets = en_tete_exemple().encode();
        octets[10..12].copy_from_slice(&12345u16.to_le_bytes());
        assert_eq!(Header::decode(&octets), Err(Error::Malformed));
    }

    #[test]
    fn troncature_rejetee_sans_paniquer() {
        let octets = en_tete_exemple().encode();
        for longueur in 0..octets.len() {
            assert!(
                Header::decode(&octets[..longueur]).is_err(),
                "un en-tête tronqué à {longueur} octets a été accepté"
            );
        }
    }

    #[test]
    fn index_len_demesure_rejete() {
        let mut octets = en_tete_exemple().encode();
        octets[72..80].copy_from_slice(&u64::MAX.to_le_bytes());
        assert_eq!(Header::decode(&octets), Err(Error::Malformed));
    }

    #[test]
    fn entry_count_demesure_rejete() {
        let mut octets = en_tete_exemple().encode();
        octets[80..84].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(Header::decode(&octets), Err(Error::Malformed));
    }

    #[test]
    fn trop_de_keyslots_rejete() {
        let mut octets = en_tete_exemple().encode();
        octets[12] = (MAX_KEYSLOTS + 1) as u8;
        assert!(matches!(
            Header::decode(&octets),
            Err(Error::TooManyKeyslots) | Err(Error::Malformed)
        ));
    }

    #[test]
    fn zero_keyslot_rejete() {
        // Un coffre sans aucun keyslot est définitivement inouvrable :
        // c'est un fichier incohérent, pas un cas nominal.
        let mut octets = en_tete_exemple().encode();
        octets.truncate(HEADER_PREFIX_LEN);
        octets[10..12].copy_from_slice(&(HEADER_PREFIX_LEN as u16).to_le_bytes());
        octets[12] = 0;
        assert_eq!(Header::decode(&octets), Err(Error::Malformed));
    }

    #[test]
    fn la_disposition_de_l_en_tete_est_figee() {
        let mut h = en_tete_exemple();
        h.index_nonce = [0xA5; NONCE_LEN];
        h.index_len = 0x0102_0304_0506_0708;
        h.entry_count = 0x0A0B_0C0D;
        h.generation = 0x1122_3344;
        let o = h.encode();

        assert_eq!(&o[..8], &MAGIC, "magic hors position 0");
        assert_eq!(
            u16::from_le_bytes(o[8..10].try_into().unwrap()),
            FORMAT_VERSION
        );
        assert_eq!(
            u16::from_le_bytes(o[10..12].try_into().unwrap()) as usize,
            h.encoded_len()
        );
        assert_eq!(
            o[12] as usize,
            h.keyslots.len(),
            "keyslot_count hors position 12"
        );
        assert_eq!(&o[13..16], &[0u8; 3], "premiers octets réservés non nuls");
        assert_eq!(
            &o[16..48],
            h.vault_id.as_bytes(),
            "vault_id hors position 16"
        );
        assert_eq!(&o[48..72], &h.index_nonce, "index_nonce hors position 48");
        assert_eq!(
            u64::from_le_bytes(o[72..80].try_into().unwrap()),
            0x0102_0304_0506_0708,
            "index_len hors position 72 ou mauvais boutisme"
        );
        assert_eq!(
            u32::from_le_bytes(o[80..84].try_into().unwrap()),
            0x0A0B_0C0D,
            "entry_count hors position 80 ou mauvais boutisme"
        );
        assert_eq!(
            u32::from_le_bytes(o[84..88].try_into().unwrap()),
            0x1122_3344,
            "generation hors position 84 ou mauvais boutisme"
        );
        assert_eq!(o.len(), HEADER_PREFIX_LEN + KEYSLOT_RECORD_LEN);
    }

    /// `encode` doit paniquer plutôt que produire un en-tête dont
    /// `keyslot_count` (position 12, un `u8`) ou `header_len` (position 10,
    /// un `u16`) mentirait silencieusement sur le nombre réel de keyslots.
    #[test]
    #[should_panic(expected = "keyslots")]
    fn encoder_plus_que_le_maximum_de_keyslots_panique() {
        let mut h = en_tete_exemple();
        let modele = h.keyslots[0].clone();
        h.keyslots = vec![modele; MAX_KEYSLOTS + 1];
        let _ = h.encode();
    }

    #[test]
    fn aucune_entree_de_fuzzing_ne_panique() {
        // Balayage grossier : aucune suite d'octets ne doit provoquer de
        // panique, seulement des erreurs.
        let mut rng = TestRng::new(99);
        let mut tampon = vec![0u8; 300];
        for _ in 0..2_000 {
            rng.fill_bytes(&mut tampon);
            let _ = Header::decode(&tampon);
        }
    }
}
