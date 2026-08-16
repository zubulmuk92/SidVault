//! Keyslots : la clé de coffre, enveloppée une fois par méthode de
//! déverrouillage (spec §4.2).
//!
//! Ce mécanisme est calqué sur LUKS. Il permet de changer le mot de passe
//! maître sans réchiffrer le coffre, d'ouvrir le coffre par une clé de
//! récupération sans affaiblir les autres facteurs, et d'enrôler une
//! machine en ajoutant simplement un slot.

use zeroize::Zeroize;

use crate::crypto::aead::{open, random_nonce, seal, NONCE_LEN, TAG_LEN};
use crate::crypto::kdf::{derive_master_key, Argon2Params};
use crate::crypto::kx::derive_from_recovery_key;
use crate::error::{Error, Result};
use crate::recovery::RecoveryKey;
use crate::rng::{random_array, Rng};
use crate::secret::Key;

/// Taille d'un enregistrement de keyslot dans le fichier, en octets.
pub const KEYSLOT_RECORD_LEN: usize = 128;

/// Longueur de la clé de coffre enveloppée : 32 octets de clé, 16 de tag.
pub const WRAPPED_LEN: usize = 48;

/// Nombre maximal de keyslots dans un coffre.
pub const MAX_KEYSLOTS: usize = 32;

/// Longueur du préfixe d'enregistrement entrant dans les données associées.
const AAD_RECORD_PREFIX: usize = 72;

// La disposition binaire fige ces tailles : un changement d'AEAD doit
// échouer à la compilation, pas produire une panique à l'exécution.
const _: () = assert!(NONCE_LEN == 24);
const _: () = assert!(WRAPPED_LEN == 32 + TAG_LEN);

/// Méthode de déverrouillage portée par un keyslot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyslotKind {
    /// Mot de passe maître combiné au fichier-clé. Obligatoire sur toute
    /// machine non enrôlée.
    PasswordKeyfile,
    /// Clé de récupération du kit papier. Ouvre le coffre à elle seule.
    Recovery,
    /// Mot de passe maître combiné au secret scellé par le TPM d'une machine.
    Machine,
}

impl KeyslotKind {
    /// Code de ce type dans le format de fichier.
    pub fn as_u8(self) -> u8 {
        match self {
            Self::PasswordKeyfile => 0,
            Self::Recovery => 1,
            Self::Machine => 2,
        }
    }

    /// Décode un type depuis le format de fichier.
    pub fn from_u8(v: u8) -> Result<Self> {
        match v {
            0 => Ok(Self::PasswordKeyfile),
            1 => Ok(Self::Recovery),
            2 => Ok(Self::Machine),
            _ => Err(Error::Malformed),
        }
    }

    /// Indique si ce type dérive sa clé par Argon2id.
    fn utilise_argon2(self) -> bool {
        !matches!(self, Self::Recovery)
    }
}

/// Facteurs présentés pour ouvrir un keyslot.
pub enum Credentials<'a> {
    /// Mot de passe maître et fichier-clé.
    PasswordKeyfile {
        /// Mot de passe maître, en octets UTF-8.
        password: &'a [u8],
        /// Contenu du fichier-clé.
        keyfile: &'a [u8],
    },
    /// Clé de récupération seule.
    Recovery {
        /// Clé issue du kit papier.
        key: &'a RecoveryKey,
    },
    /// Mot de passe maître et secret de machine fourni par le TPM.
    Machine {
        /// Mot de passe maître, en octets UTF-8.
        password: &'a [u8],
        /// Secret non exportable descellé par Windows Hello.
        machine_secret: &'a [u8],
    },
}

impl Credentials<'_> {
    /// Type de keyslot que ces facteurs peuvent ouvrir.
    pub fn kind(&self) -> KeyslotKind {
        match self {
            Self::PasswordKeyfile { .. } => KeyslotKind::PasswordKeyfile,
            Self::Recovery { .. } => KeyslotKind::Recovery,
            Self::Machine { .. } => KeyslotKind::Machine,
        }
    }
}

/// Une enveloppe de la clé de coffre.
#[derive(Clone, PartialEq, Eq)]
pub struct Keyslot {
    /// Méthode de déverrouillage.
    pub kind: KeyslotKind,
    /// Paramètres Argon2id, absents pour un slot de récupération.
    pub argon2: Option<Argon2Params>,
    /// Sel de dérivation, propre à ce slot.
    pub salt: [u8; 32],
    /// Nonce de l'enveloppe.
    pub nonce: [u8; NONCE_LEN],
    /// Clé de coffre enveloppée, tag compris.
    pub wrapped: [u8; WRAPPED_LEN],
    /// Identifiant de machine pour un slot `Machine`, zéro sinon.
    pub label_id: u64,
}

impl core::fmt::Debug for Keyslot {
    /// Masque `salt`, `nonce` et `wrapped` : un `LockedVault` peut se
    /// retrouver dans un journal, et ces trois champs sont tout ce qu'il
    /// faut, hors ligne, pour attaquer ce keyslot précis (spec §8).
    /// `kind`, `argon2` et `label_id` restent lisibles : ils ne sont pas
    /// sensibles et servent au diagnostic.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Keyslot")
            .field("kind", &self.kind)
            .field("argon2", &self.argon2)
            .field("label_id", &self.label_id)
            .field("salt", &"[REDACTED]")
            .field("nonce", &"[REDACTED]")
            .field("wrapped", &"[REDACTED]")
            .finish()
    }
}

impl Keyslot {
    /// Données associées de ce slot : `aad_core` suivi du préfixe de son
    /// propre enregistrement.
    ///
    /// Inclure le préfixe lie `kind`, les paramètres Argon2, le sel et le
    /// nonce au texte chiffré : les falsifier rend le slot inouvrable.
    pub fn aad(&self, aad_core: &[u8]) -> Vec<u8> {
        let record = self.to_record();
        let mut aad = Vec::with_capacity(aad_core.len() + AAD_RECORD_PREFIX);
        aad.extend_from_slice(aad_core);
        aad.extend_from_slice(&record[..AAD_RECORD_PREFIX]);
        aad
    }

    /// Dérive la clé d'enveloppe correspondant aux facteurs fournis.
    fn derive_wrapping_key(&self, credentials: &Credentials) -> Result<Key> {
        if credentials.kind() != self.kind {
            return Err(Error::NoMatchingKeyslot);
        }
        match credentials {
            Credentials::PasswordKeyfile { password, keyfile } => {
                let params = self.argon2.ok_or(Error::Malformed)?;
                derive_master_key(password, &self.salt, Some(keyfile), &params)
            }
            Credentials::Machine {
                password,
                machine_secret,
            } => {
                let params = self.argon2.ok_or(Error::Malformed)?;
                derive_master_key(password, &self.salt, Some(machine_secret), &params)
            }
            Credentials::Recovery { key } => derive_from_recovery_key(key, &self.salt),
        }
    }

    /// Crée un keyslot enveloppant `vault_key` pour les facteurs fournis.
    pub fn create(
        credentials: &Credentials,
        vault_key: &Key,
        argon2: Argon2Params,
        label_id: u64,
        aad_core: &[u8],
        rng: &mut impl Rng,
    ) -> Result<Self> {
        let kind = credentials.kind();
        argon2.validate()?;

        let mut slot = Self {
            kind,
            argon2: kind.utilise_argon2().then_some(argon2),
            salt: random_array::<32>(rng),
            nonce: random_nonce(rng),
            wrapped: [0u8; WRAPPED_LEN],
            label_id: if kind == KeyslotKind::Machine {
                label_id
            } else {
                0
            },
        };

        let wrapping = slot.derive_wrapping_key(credentials)?;
        let aad = slot.aad(aad_core);
        let chiffre = seal(&wrapping, &slot.nonce, &aad, vault_key.expose())?;

        if chiffre.len() != WRAPPED_LEN {
            return Err(Error::Serialization);
        }
        slot.wrapped.copy_from_slice(&chiffre);
        Ok(slot)
    }

    /// Ouvre le slot et restitue la clé de coffre.
    ///
    /// Renvoie [`Error::NoMatchingKeyslot`] si les facteurs ne sont pas du
    /// bon type, et [`Error::IntegrityFailure`] s'ils sont du bon type mais
    /// incorrects — ou si l'enregistrement a été falsifié.
    pub fn unwrap_vault_key(&self, credentials: &Credentials, aad_core: &[u8]) -> Result<Key> {
        let wrapping = self.derive_wrapping_key(credentials)?;
        let aad = self.aad(aad_core);
        let mut clair = open(&wrapping, &self.nonce, &aad, &self.wrapped)?;

        if clair.len() != 32 {
            clair.zeroize();
            return Err(Error::IntegrityFailure);
        }
        let mut octets = [0u8; 32];
        octets.copy_from_slice(&clair);
        clair.zeroize();
        let key = Key::new(octets);
        octets.zeroize();
        Ok(key)
    }

    /// Sérialise le slot en son enregistrement de 128 octets.
    pub fn to_record(&self) -> [u8; KEYSLOT_RECORD_LEN] {
        let mut r = [0u8; KEYSLOT_RECORD_LEN];
        r[0] = self.kind.as_u8();
        // r[1..4] : drapeaux et réservé, laissés à zéro.
        if let Some(p) = self.argon2 {
            r[4..8].copy_from_slice(&p.m_kib.to_le_bytes());
            r[8..12].copy_from_slice(&p.t.to_le_bytes());
            r[12..16].copy_from_slice(&p.p.to_le_bytes());
        }
        r[16..48].copy_from_slice(&self.salt);
        r[48..72].copy_from_slice(&self.nonce);
        r[72..120].copy_from_slice(&self.wrapped);
        r[120..128].copy_from_slice(&self.label_id.to_le_bytes());
        r
    }

    /// Analyse un enregistrement de 128 octets.
    pub fn from_record(record: &[u8; KEYSLOT_RECORD_LEN]) -> Result<Self> {
        let kind = KeyslotKind::from_u8(record[0])?;

        if record[1] != 0 || record[2] != 0 || record[3] != 0 {
            return Err(Error::ReservedFieldSet);
        }

        let lire_u32 =
            |a: usize| u32::from_le_bytes(record[a..a + 4].try_into().expect("4 octets"));
        let m_kib = lire_u32(4);
        let t = lire_u32(8);
        let p = lire_u32(12);

        let argon2 = if kind.utilise_argon2() {
            let params = Argon2Params { m_kib, t, p };
            params.validate()?;
            Some(params)
        } else {
            // Un slot de récupération ne dérive pas par Argon2 : des
            // paramètres non nuls signalent un fichier incohérent.
            if m_kib != 0 || t != 0 || p != 0 {
                return Err(Error::Malformed);
            }
            None
        };

        let mut salt = [0u8; 32];
        salt.copy_from_slice(&record[16..48]);
        let mut nonce = [0u8; NONCE_LEN];
        nonce.copy_from_slice(&record[48..72]);
        let mut wrapped = [0u8; WRAPPED_LEN];
        wrapped.copy_from_slice(&record[72..120]);
        let label_id = u64::from_le_bytes(record[120..128].try_into().expect("8 octets"));

        if kind != KeyslotKind::Machine && label_id != 0 {
            return Err(Error::Malformed);
        }

        Ok(Self {
            kind,
            argon2,
            salt,
            nonce,
            wrapped,
            label_id,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::recovery::generate_recovery_key;
    use crate::rng::{random_key, TestRng};

    const AAD: &[u8] = b"aad-core-de-test-42-octets-simules-ici----";

    fn params() -> Argon2Params {
        Argon2Params {
            m_kib: 8192,
            t: 1,
            p: 1,
        }
    }

    #[test]
    fn aller_retour_mot_de_passe_et_fichier_cle() {
        let mut rng = TestRng::new(1);
        let vault_key = random_key(&mut rng);
        let creds = Credentials::PasswordKeyfile {
            password: b"mdp",
            keyfile: &[7u8; 32],
        };

        let slot = Keyslot::create(&creds, &vault_key, params(), 0, AAD, &mut rng).unwrap();
        assert_eq!(slot.kind, KeyslotKind::PasswordKeyfile);
        assert_eq!(slot.unwrap_vault_key(&creds, AAD).unwrap(), vault_key);
    }

    #[test]
    fn aller_retour_recuperation() {
        let mut rng = TestRng::new(2);
        let vault_key = random_key(&mut rng);
        let cle = generate_recovery_key(&mut rng);
        let creds = Credentials::Recovery { key: &cle };

        let slot = Keyslot::create(&creds, &vault_key, params(), 0, AAD, &mut rng).unwrap();
        assert_eq!(slot.kind, KeyslotKind::Recovery);
        assert!(
            slot.argon2.is_none(),
            "un slot de récupération n'a pas de paramètres Argon2"
        );
        assert_eq!(slot.unwrap_vault_key(&creds, AAD).unwrap(), vault_key);
    }

    #[test]
    fn aller_retour_machine() {
        let mut rng = TestRng::new(3);
        let vault_key = random_key(&mut rng);
        let creds = Credentials::Machine {
            password: b"mdp",
            machine_secret: &[0xAB; 32],
        };

        let slot = Keyslot::create(&creds, &vault_key, params(), 77, AAD, &mut rng).unwrap();
        assert_eq!(slot.kind, KeyslotKind::Machine);
        assert_eq!(slot.label_id, 77);
        assert_eq!(slot.unwrap_vault_key(&creds, AAD).unwrap(), vault_key);
    }

    #[test]
    fn le_fichier_cle_est_indispensable() {
        let mut rng = TestRng::new(4);
        let vault_key = random_key(&mut rng);
        let bon = Credentials::PasswordKeyfile {
            password: b"mdp",
            keyfile: &[7u8; 32],
        };
        let slot = Keyslot::create(&bon, &vault_key, params(), 0, AAD, &mut rng).unwrap();

        let mauvais = Credentials::PasswordKeyfile {
            password: b"mdp",
            keyfile: &[8u8; 32],
        };
        assert_eq!(
            slot.unwrap_vault_key(&mauvais, AAD),
            Err(Error::IntegrityFailure),
            "un fichier-clé erroné ouvre le slot"
        );
    }

    #[test]
    fn le_mot_de_passe_est_indispensable() {
        let mut rng = TestRng::new(5);
        let vault_key = random_key(&mut rng);
        let bon = Credentials::PasswordKeyfile {
            password: b"mdp",
            keyfile: &[7u8; 32],
        };
        let slot = Keyslot::create(&bon, &vault_key, params(), 0, AAD, &mut rng).unwrap();

        let mauvais = Credentials::PasswordKeyfile {
            password: b"autre",
            keyfile: &[7u8; 32],
        };
        assert_eq!(
            slot.unwrap_vault_key(&mauvais, AAD),
            Err(Error::IntegrityFailure)
        );
    }

    #[test]
    fn le_secret_machine_est_indispensable() {
        let mut rng = TestRng::new(6);
        let vault_key = random_key(&mut rng);
        let bon = Credentials::Machine {
            password: b"mdp",
            machine_secret: &[0xAB; 32],
        };
        let slot = Keyslot::create(&bon, &vault_key, params(), 1, AAD, &mut rng).unwrap();

        let autre_machine = Credentials::Machine {
            password: b"mdp",
            machine_secret: &[0xCD; 32],
        };
        assert_eq!(
            slot.unwrap_vault_key(&autre_machine, AAD),
            Err(Error::IntegrityFailure),
            "le slot machine s'ouvre sur une autre machine"
        );
    }

    #[test]
    fn un_type_de_facteur_ne_peut_pas_en_ouvrir_un_autre() {
        let mut rng = TestRng::new(7);
        let vault_key = random_key(&mut rng);
        let cle = generate_recovery_key(&mut rng);

        let slot_mdp = Keyslot::create(
            &Credentials::PasswordKeyfile {
                password: b"mdp",
                keyfile: &[7u8; 32],
            },
            &vault_key,
            params(),
            0,
            AAD,
            &mut rng,
        )
        .unwrap();

        assert_eq!(
            slot_mdp.unwrap_vault_key(&Credentials::Recovery { key: &cle }, AAD),
            Err(Error::NoMatchingKeyslot)
        );
    }

    /// Propriété de sécurité centrale : affaiblir les paramètres Argon2
    /// d'un coffre volé casse le déchiffrement (spec §4.5).
    #[test]
    fn affaiblir_les_parametres_argon2_casse_le_slot() {
        let mut rng = TestRng::new(8);
        let vault_key = random_key(&mut rng);
        let creds = Credentials::PasswordKeyfile {
            password: b"mdp",
            keyfile: &[7u8; 32],
        };
        let slot = Keyslot::create(
            &creds,
            &vault_key,
            Argon2Params {
                m_kib: 16384,
                t: 2,
                p: 1,
            },
            0,
            AAD,
            &mut rng,
        )
        .unwrap();

        let mut affaibli = slot.clone();
        affaibli.argon2 = Some(Argon2Params {
            m_kib: 8192,
            t: 1,
            p: 1,
        });
        assert_eq!(
            affaibli.unwrap_vault_key(&creds, AAD),
            Err(Error::IntegrityFailure),
            "les paramètres Argon2 ne sont pas liés au texte chiffré"
        );
    }

    #[test]
    fn modifier_le_sel_casse_le_slot() {
        let mut rng = TestRng::new(9);
        let vault_key = random_key(&mut rng);
        let creds = Credentials::PasswordKeyfile {
            password: b"mdp",
            keyfile: &[7u8; 32],
        };
        let slot = Keyslot::create(&creds, &vault_key, params(), 0, AAD, &mut rng).unwrap();

        let mut altere = slot.clone();
        altere.salt[0] ^= 0x01;
        assert_eq!(
            altere.unwrap_vault_key(&creds, AAD),
            Err(Error::IntegrityFailure)
        );
    }

    #[test]
    fn un_aad_core_different_casse_le_slot() {
        let mut rng = TestRng::new(10);
        let vault_key = random_key(&mut rng);
        let creds = Credentials::PasswordKeyfile {
            password: b"mdp",
            keyfile: &[7u8; 32],
        };
        let slot = Keyslot::create(&creds, &vault_key, params(), 0, AAD, &mut rng).unwrap();

        assert_eq!(
            slot.unwrap_vault_key(&creds, b"un-autre-coffre-entierement-different-4242"),
            Err(Error::IntegrityFailure),
            "le slot n'est pas lié à son coffre"
        );
    }

    #[test]
    fn deux_slots_du_meme_facteur_ont_des_sels_distincts() {
        let mut rng = TestRng::new(11);
        let vault_key = random_key(&mut rng);
        let creds = Credentials::PasswordKeyfile {
            password: b"mdp",
            keyfile: &[7u8; 32],
        };
        let a = Keyslot::create(&creds, &vault_key, params(), 0, AAD, &mut rng).unwrap();
        let b = Keyslot::create(&creds, &vault_key, params(), 0, AAD, &mut rng).unwrap();
        assert_ne!(a.salt, b.salt);
        assert_ne!(a.nonce, b.nonce);
        assert_ne!(a.wrapped, b.wrapped);
    }

    #[test]
    fn enregistrement_fait_un_aller_retour_binaire() {
        let mut rng = TestRng::new(12);
        let vault_key = random_key(&mut rng);
        for creds in [
            Credentials::PasswordKeyfile {
                password: b"mdp",
                keyfile: &[7u8; 32],
            },
            Credentials::Machine {
                password: b"mdp",
                machine_secret: &[0xAB; 32],
            },
        ] {
            let slot = Keyslot::create(&creds, &vault_key, params(), 5, AAD, &mut rng).unwrap();
            let record = slot.to_record();
            assert_eq!(record.len(), KEYSLOT_RECORD_LEN);
            assert_eq!(Keyslot::from_record(&record).unwrap(), slot);
        }
    }

    #[test]
    fn enregistrement_de_recuperation_fait_un_aller_retour() {
        let mut rng = TestRng::new(13);
        let vault_key = random_key(&mut rng);
        let cle = generate_recovery_key(&mut rng);
        let slot = Keyslot::create(
            &Credentials::Recovery { key: &cle },
            &vault_key,
            params(),
            0,
            AAD,
            &mut rng,
        )
        .unwrap();
        let relu = Keyslot::from_record(&slot.to_record()).unwrap();
        assert_eq!(relu, slot);
        assert!(relu.argon2.is_none());
        assert_eq!(
            relu.unwrap_vault_key(&Credentials::Recovery { key: &cle }, AAD)
                .unwrap(),
            vault_key
        );
    }

    #[test]
    fn enregistrement_invalide_rejete() {
        let mut record = [0u8; KEYSLOT_RECORD_LEN];

        // Type inconnu.
        record[0] = 9;
        assert_eq!(Keyslot::from_record(&record), Err(Error::Malformed));

        // Champ réservé non nul.
        record[0] = 0;
        record[1] = 1;
        assert_eq!(Keyslot::from_record(&record), Err(Error::ReservedFieldSet));

        // Paramètres Argon2 hors bornes sur un slot qui en exige.
        record[1] = 0;
        assert_eq!(Keyslot::from_record(&record), Err(Error::InvalidKdfParams));
    }

    #[test]
    fn un_slot_de_recuperation_refuse_des_parametres_argon2() {
        let mut record = [0u8; KEYSLOT_RECORD_LEN];
        record[0] = KeyslotKind::Recovery.as_u8();
        record[4..8].copy_from_slice(&8192u32.to_le_bytes());
        assert_eq!(Keyslot::from_record(&record), Err(Error::Malformed));
    }

    #[test]
    fn un_slot_non_machine_refuse_un_label_id() {
        let mut record = [0u8; KEYSLOT_RECORD_LEN];
        record[0] = KeyslotKind::PasswordKeyfile.as_u8();
        record[4..8].copy_from_slice(&8192u32.to_le_bytes());
        record[8..12].copy_from_slice(&1u32.to_le_bytes());
        record[12..16].copy_from_slice(&1u32.to_le_bytes());
        record[120] = 1;
        assert_eq!(Keyslot::from_record(&record), Err(Error::Malformed));
    }

    /// `LockedVault` dérive `Debug` et peut atterrir dans un journal : un
    /// `Keyslot` ne doit jamais y révéler son sel, son nonce ou sa clé de
    /// coffre enveloppée, faute de quoi le journal livre à lui seul la
    /// moitié sécurité-critique du fichier coffre.
    #[test]
    fn debug_de_keyslot_ne_revele_pas_ses_octets() {
        let mut rng = TestRng::new(21);
        let vault_key = random_key(&mut rng);
        let creds = Credentials::PasswordKeyfile {
            password: b"mdp",
            keyfile: &[7u8; 32],
        };
        let slot = Keyslot::create(&creds, &vault_key, params(), 0, AAD, &mut rng).unwrap();

        let rendu = format!("{slot:?}");
        assert!(rendu.contains("REDACTED"), "rendu : {rendu}");

        let hex = |octets: &[u8]| {
            octets
                .iter()
                .map(|o| format!("{o:02x}"))
                .collect::<String>()
        };
        assert!(
            !rendu.contains(&hex(&slot.wrapped)),
            "la clé de coffre enveloppée a fuité dans Debug : {rendu}"
        );
        assert!(
            !rendu.contains(&hex(&slot.salt)),
            "le sel a fuité dans Debug : {rendu}"
        );
        assert!(
            !rendu.contains(&hex(&slot.nonce)),
            "le nonce a fuité dans Debug : {rendu}"
        );
    }

    #[test]
    fn la_disposition_binaire_est_figee() {
        let mut rng = TestRng::new(20);
        let vault_key = random_key(&mut rng);
        let creds = Credentials::Machine {
            password: b"mdp",
            machine_secret: &[0xAB; 32],
        };
        let slot = Keyslot::create(
            &creds,
            &vault_key,
            params(),
            0x0102_0304_0506_0708,
            AAD,
            &mut rng,
        )
        .unwrap();
        let r = slot.to_record();

        assert_eq!(r[0], KeyslotKind::Machine.as_u8(), "kind hors position 0");
        assert_eq!(&r[1..4], &[0u8; 3], "octets réservés non nuls");
        assert_eq!(
            u32::from_le_bytes(r[4..8].try_into().unwrap()),
            8192,
            "m_kib hors position 4"
        );
        assert_eq!(
            u32::from_le_bytes(r[8..12].try_into().unwrap()),
            1,
            "t hors position 8"
        );
        assert_eq!(
            u32::from_le_bytes(r[12..16].try_into().unwrap()),
            1,
            "p hors position 12"
        );
        assert_eq!(&r[16..48], &slot.salt, "sel hors position 16");
        assert_eq!(&r[48..72], &slot.nonce, "nonce hors position 48");
        assert_eq!(&r[72..120], &slot.wrapped, "wrapped hors position 72");
        assert_eq!(
            u64::from_le_bytes(r[120..128].try_into().unwrap()),
            0x0102_0304_0506_0708,
            "label_id hors position 120 ou mauvais boutisme"
        );
    }
}
