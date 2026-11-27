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
use crate::crypto::kx::{derive_from_hello_secret, derive_from_recovery_key};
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
    /// Mot de passe maître combiné à la réponse HMAC-SHA1 d'un YubiKey en
    /// mode challenge-response. Voir la documentation de
    /// [`Credentials::PasswordYubikey`] pour le protocole exact.
    PasswordYubikey,
    /// Secret aléatoire de 32 octets scellé par une clé Windows Hello de la
    /// machine. Ouvre le coffre **sans mot de passe maître** : c'est l'option
    /// que l'utilisateur active explicitement, avec les conséquences consignées
    /// en `docs/design.md` §4.3.
    Hello,
}

impl KeyslotKind {
    /// Code de ce type dans le format de fichier.
    pub fn as_u8(self) -> u8 {
        match self {
            Self::PasswordKeyfile => 0,
            Self::Recovery => 1,
            Self::Machine => 2,
            Self::PasswordYubikey => 3,
            Self::Hello => 4,
        }
    }

    /// Décode un type depuis le format de fichier.
    pub fn from_u8(v: u8) -> Result<Self> {
        match v {
            0 => Ok(Self::PasswordKeyfile),
            1 => Ok(Self::Recovery),
            2 => Ok(Self::Machine),
            3 => Ok(Self::PasswordYubikey),
            4 => Ok(Self::Hello),
            _ => Err(Error::Malformed),
        }
    }

    /// Indique si ce type dérive sa clé par Argon2id.
    fn utilise_argon2(self) -> bool {
        !matches!(self, Self::Recovery | Self::Hello)
    }

    /// Indique si ce type porte un `label_id` reliant le slot à une machine.
    fn porte_un_label(self) -> bool {
        matches!(self, Self::Machine | Self::Hello)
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
    /// Mot de passe maître et réponse d'un YubiKey en mode challenge-response
    /// HMAC-SHA1 (compatible YubiKey 2.2 et ultérieurs, comme KeePass).
    ///
    /// # Le protocole que ce crate impose à l'appelant
    ///
    /// `sidvault-core` ne parle à aucun périphérique — comme pour
    /// [`Credentials::Machine`], c'est l'appelant qui obtient `response` et
    /// le fait vivre le temps d'un appel. Mais à la différence du fichier-clé
    /// ou du secret de machine, la réponse d'un YubiKey n'est pas un secret
    /// stable : elle dépend d'un **défi** envoyé au périphérique, et le
    /// même défi doit être envoyé à chaque déverrouillage pour obtenir la
    /// même réponse (HMAC-SHA1 est déterministe pour un défi donné, jamais
    /// pour un défi différent).
    ///
    /// **Le défi est le sel du keyslot lui-même** (`Keyslot::salt`, 32
    /// octets — sous la limite de 64 octets qu'accepte un YubiKey). Ce n'est
    /// pas un choix arbitraire : le sel existe déjà, est déjà unique par
    /// slot, est déjà stocké en clair dans l'enregistrement, et n'a besoin
    /// d'aucun champ de format supplémentaire pour jouer ce second rôle. La
    /// conséquence directe : à la **création** d'un slot `PasswordYubikey`,
    /// le sel doit être connu **avant** d'interroger le périphérique, donc
    /// avant d'appeler [`Keyslot::create`] — voir
    /// [`Keyslot::salt_for_new_slot`] et [`Keyslot::create_with_salt`], le
    /// couple qui rend cet ordre possible sans dupliquer la logique de
    /// création.
    PasswordYubikey {
        /// Mot de passe maître, en octets UTF-8.
        password: &'a [u8],
        /// Réponse HMAC-SHA1 (20 octets) au défi `Keyslot::salt`, déjà
        /// obtenue du périphérique par l'appelant.
        response: &'a [u8],
        /// Slot OTP du YubiKey interrogé (1 ou 2) — un YubiKey en porte
        /// deux, indépendants l'un de l'autre. Conservé pour que
        /// l'appelant sache lequel réinterroger au prochain déverrouillage ;
        /// `sidvault-core` ne s'en sert pour rien d'autre.
        device_slot: YubikeySlot,
    },
    /// Secret de 32 octets descellé par Windows Hello. Comme pour
    /// [`Credentials::Machine`], c'est l'appelant qui l'obtient du système :
    /// ce crate ne parle à aucun périphérique.
    Hello {
        /// Secret aléatoire tiré à l'activation, jamais montré à l'utilisateur.
        secret: &'a [u8],
    },
}

/// Lequel des deux slots OTP d'un YubiKey porte le secret challenge-response
/// utilisé par un keyslot `PasswordYubikey`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum YubikeySlot {
    /// Premier slot OTP du périphérique.
    Slot1,
    /// Second slot OTP du périphérique — celui que la plupart des outils
    /// (dont `ykman`) proposent par défaut pour le challenge-response, le
    /// premier slot restant le plus souvent occupé par un Yubico OTP.
    Slot2,
}

impl YubikeySlot {
    fn as_u8(self) -> u8 {
        match self {
            Self::Slot1 => 1,
            Self::Slot2 => 2,
        }
    }

    fn from_u8(v: u8) -> Result<Self> {
        match v {
            1 => Ok(Self::Slot1),
            2 => Ok(Self::Slot2),
            _ => Err(Error::Malformed),
        }
    }
}

impl Credentials<'_> {
    /// Type de keyslot que ces facteurs peuvent ouvrir.
    pub fn kind(&self) -> KeyslotKind {
        match self {
            Self::PasswordKeyfile { .. } => KeyslotKind::PasswordKeyfile,
            Self::Recovery { .. } => KeyslotKind::Recovery,
            Self::Machine { .. } => KeyslotKind::Machine,
            Self::PasswordYubikey { .. } => KeyslotKind::PasswordYubikey,
            Self::Hello { .. } => KeyslotKind::Hello,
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
    /// Slot OTP (1 ou 2) pour un slot `PasswordYubikey`, zéro sinon — la
    /// même convention « zéro hors de propos » que `label_id`, pour ne pas
    /// ajouter un second mécanisme de valeur absente au format.
    pub yubikey_device_slot: u8,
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
            .field("yubikey_device_slot", &self.yubikey_device_slot)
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
            Credentials::PasswordYubikey {
                password,
                response,
                device_slot,
            } => {
                // Le slot déclaré doit correspondre à celui inscrit dans ce
                // keyslot : une réponse obtenue du mauvais slot OTP échouerait
                // de toute façon à ouvrir (`IntegrityFailure`), mais le
                // rejeter ici évite de payer Argon2id pour une combinaison
                // qu'un simple octet suffit à écarter.
                if device_slot.as_u8() != self.yubikey_device_slot {
                    return Err(Error::NoMatchingKeyslot);
                }
                let params = self.argon2.ok_or(Error::Malformed)?;
                derive_master_key(password, &self.salt, Some(response), &params)
            }
            Credentials::Recovery { key } => derive_from_recovery_key(key, &self.salt),
            Credentials::Hello { secret } => derive_from_hello_secret(secret, &self.salt),
        }
    }

    /// Tire le sel qu'un futur keyslot `PasswordYubikey` portera.
    ///
    /// C'est aussi le **défi** à envoyer au périphérique — voir la
    /// documentation de [`Credentials::PasswordYubikey`] pour pourquoi les
    /// deux rôles se confondent délibérément. Pure : aucune E/S, aucun
    /// contact avec un périphérique, testable comme le reste du crate.
    /// Existe pour que l'appelant obtienne un défi **avant** que le slot
    /// n'existe, puisque [`Credentials::PasswordYubikey`] doit déjà porter
    /// la réponse au moment de créer le slot.
    pub fn salt_for_new_slot(rng: &mut impl Rng) -> [u8; 32] {
        random_array::<32>(rng)
    }

    /// Crée un keyslot enveloppant `vault_key` pour les facteurs fournis.
    ///
    /// Refuse `Credentials::PasswordYubikey` : ce type exige un sel choisi
    /// **avant** l'appel — voir [`Keyslot::salt_for_new_slot`] et
    /// [`Keyslot::create_with_salt`]. Un sel tiré ici, après coup, ne
    /// correspondrait pas au défi contre lequel `response` a déjà été
    /// obtenue : le slot créé semblerait valide et n'ouvrirait plus jamais,
    /// une corruption silencieuse que ce refus rend impossible plutôt que
    /// simplement improbable.
    pub fn create(
        credentials: &Credentials,
        vault_key: &Key,
        argon2: Argon2Params,
        label_id: u64,
        aad_core: &[u8],
        rng: &mut impl Rng,
    ) -> Result<Self> {
        if matches!(credentials, Credentials::PasswordYubikey { .. }) {
            return Err(Error::Malformed);
        }
        let salt = random_array::<32>(rng);
        Self::create_with_salt(
            credentials,
            vault_key,
            argon2,
            salt,
            label_id,
            aad_core,
            rng,
        )
    }

    /// Comme [`Keyslot::create`], avec un sel déjà choisi par l'appelant
    /// plutôt que tiré ici. Seul point d'entrée qui accepte
    /// `Credentials::PasswordYubikey`, dont le sel doit être connu avant
    /// même l'appel — voir [`Keyslot::salt_for_new_slot`].
    pub fn create_with_salt(
        credentials: &Credentials,
        vault_key: &Key,
        argon2: Argon2Params,
        salt: [u8; 32],
        label_id: u64,
        aad_core: &[u8],
        rng: &mut impl Rng,
    ) -> Result<Self> {
        let kind = credentials.kind();
        argon2.validate()?;

        let mut slot = Self {
            kind,
            argon2: kind.utilise_argon2().then_some(argon2),
            salt,
            nonce: random_nonce(rng),
            wrapped: [0u8; WRAPPED_LEN],
            label_id: if kind.porte_un_label() { label_id } else { 0 },
            yubikey_device_slot: match credentials {
                Credentials::PasswordYubikey { device_slot, .. } => device_slot.as_u8(),
                _ => 0,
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
        // r[1] : slot OTP (1 ou 2) pour un keyslot `PasswordYubikey`, zéro
        // sinon — voir `Keyslot::yubikey_device_slot`. r[2..4] : réservé,
        // laissé à zéro.
        r[1] = self.yubikey_device_slot;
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

        // r[1] a un sens pour `PasswordYubikey` (voir plus bas) ; r[2..4]
        // restent réservés sans exception.
        if record[2] != 0 || record[3] != 0 {
            return Err(Error::ReservedFieldSet);
        }
        let yubikey_device_slot = record[1];
        if kind == KeyslotKind::PasswordYubikey {
            // Valide que la valeur inscrite désigne réellement un des deux
            // slots OTP d'un YubiKey, pas une valeur reconstruite par
            // erreur ou falsifiée.
            YubikeySlot::from_u8(yubikey_device_slot)?;
        } else if yubikey_device_slot != 0 {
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

        if !kind.porte_un_label() && label_id != 0 {
            return Err(Error::Malformed);
        }

        Ok(Self {
            kind,
            argon2,
            salt,
            nonce,
            wrapped,
            label_id,
            yubikey_device_slot,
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

    #[test]
    fn un_slot_hello_s_ouvre_avec_son_secret_et_garde_son_label() {
        let mut rng = TestRng::new(31);
        let vault_key = random_key(&mut rng);
        let creds = Credentials::Hello {
            secret: &[0x42; 32],
        };
        let slot = Keyslot::create(&creds, &vault_key, params(), 77, AAD, &mut rng).unwrap();
        assert_eq!(slot.argon2, None, "un slot Hello ne dérive pas par Argon2");

        let relu = Keyslot::from_record(&slot.to_record()).unwrap();
        assert_eq!(relu.label_id, 77);
        assert_eq!(relu.unwrap_vault_key(&creds, AAD).unwrap(), vault_key);
        assert_eq!(
            relu.unwrap_vault_key(
                &Credentials::Hello {
                    secret: &[0x43; 32]
                },
                AAD
            ),
            Err(Error::IntegrityFailure)
        );
    }

    /// Un secret Hello présenté comme clé de récupération (même forme, 32
    /// octets) ne doit rien ouvrir : c'est ce que garantit l'étiquette HKDF
    /// distincte.
    #[test]
    fn un_secret_hello_n_ouvre_pas_un_slot_de_recuperation() {
        let mut rng = TestRng::new(32);
        let vault_key = random_key(&mut rng);
        let cle = RecoveryKey::new([0x42; 32]);
        let slot = Keyslot::create(
            &Credentials::Recovery { key: &cle },
            &vault_key,
            params(),
            0,
            AAD,
            &mut rng,
        )
        .unwrap();
        let mut faux = slot.clone();
        faux.kind = KeyslotKind::Hello;
        assert_eq!(
            faux.unwrap_vault_key(
                &Credentials::Hello {
                    secret: &[0x42; 32]
                },
                AAD
            ),
            Err(Error::IntegrityFailure)
        );
    }

    #[test]
    fn un_slot_hello_a_parametres_argon2_est_malforme() {
        let mut record = [0u8; KEYSLOT_RECORD_LEN];
        record[0] = KeyslotKind::Hello.as_u8();
        record[8..12].copy_from_slice(&1u32.to_le_bytes());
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
    fn aller_retour_yubikey() {
        let mut rng = TestRng::new(22);
        let vault_key = random_key(&mut rng);
        let salt = Keyslot::salt_for_new_slot(&mut rng);
        let creds = Credentials::PasswordYubikey {
            password: b"mdp",
            response: &[0x5Au8; 20],
            device_slot: YubikeySlot::Slot2,
        };

        let slot = Keyslot::create_with_salt(&creds, &vault_key, params(), salt, 0, AAD, &mut rng)
            .unwrap();
        assert_eq!(slot.kind, KeyslotKind::PasswordYubikey);
        assert_eq!(
            slot.salt, salt,
            "le sel du slot est le défi choisi par l'appelant"
        );
        assert_eq!(slot.yubikey_device_slot, YubikeySlot::Slot2.as_u8());
        assert_eq!(slot.unwrap_vault_key(&creds, AAD).unwrap(), vault_key);
    }

    #[test]
    fn enregistrement_yubikey_fait_un_aller_retour_binaire() {
        let mut rng = TestRng::new(23);
        let vault_key = random_key(&mut rng);
        let salt = Keyslot::salt_for_new_slot(&mut rng);
        let creds = Credentials::PasswordYubikey {
            password: b"mdp",
            response: &[0x5Au8; 20],
            device_slot: YubikeySlot::Slot1,
        };
        let slot = Keyslot::create_with_salt(&creds, &vault_key, params(), salt, 0, AAD, &mut rng)
            .unwrap();

        let record = slot.to_record();
        assert_eq!(
            record[1],
            YubikeySlot::Slot1.as_u8(),
            "slot OTP hors position 1"
        );
        let relu = Keyslot::from_record(&record).unwrap();
        assert_eq!(relu, slot);
        assert_eq!(relu.unwrap_vault_key(&creds, AAD).unwrap(), vault_key);
    }

    #[test]
    fn la_mauvaise_reponse_yubikey_est_rejetee() {
        let mut rng = TestRng::new(24);
        let vault_key = random_key(&mut rng);
        let salt = Keyslot::salt_for_new_slot(&mut rng);
        let bonne = Credentials::PasswordYubikey {
            password: b"mdp",
            response: &[0x5Au8; 20],
            device_slot: YubikeySlot::Slot1,
        };
        let slot = Keyslot::create_with_salt(&bonne, &vault_key, params(), salt, 0, AAD, &mut rng)
            .unwrap();

        let mauvaise = Credentials::PasswordYubikey {
            password: b"mdp",
            response: &[0x5Bu8; 20],
            device_slot: YubikeySlot::Slot1,
        };
        assert_eq!(
            slot.unwrap_vault_key(&mauvaise, AAD),
            Err(Error::IntegrityFailure),
            "une réponse HMAC différente ouvre le slot"
        );
    }

    #[test]
    fn le_mauvais_slot_otp_yubikey_est_rejete() {
        let mut rng = TestRng::new(25);
        let vault_key = random_key(&mut rng);
        let salt = Keyslot::salt_for_new_slot(&mut rng);
        let bonne = Credentials::PasswordYubikey {
            password: b"mdp",
            response: &[0x5Au8; 20],
            device_slot: YubikeySlot::Slot1,
        };
        let slot = Keyslot::create_with_salt(&bonne, &vault_key, params(), salt, 0, AAD, &mut rng)
            .unwrap();

        // Même mot de passe, même réponse, mais slot OTP annoncé différent :
        // rejeté avant même de dériver Argon2id (voir derive_wrapping_key).
        let autre_slot = Credentials::PasswordYubikey {
            password: b"mdp",
            response: &[0x5Au8; 20],
            device_slot: YubikeySlot::Slot2,
        };
        assert_eq!(
            slot.unwrap_vault_key(&autre_slot, AAD),
            Err(Error::NoMatchingKeyslot)
        );
    }

    #[test]
    fn create_refuse_yubikey_sans_sel_prealable() {
        let mut rng = TestRng::new(26);
        let vault_key = random_key(&mut rng);
        let creds = Credentials::PasswordYubikey {
            password: b"mdp",
            response: &[0x5Au8; 20],
            device_slot: YubikeySlot::Slot1,
        };
        assert_eq!(
            Keyslot::create(&creds, &vault_key, params(), 0, AAD, &mut rng),
            Err(Error::Malformed),
            "PasswordYubikey exige salt_for_new_slot + create_with_salt"
        );
    }

    #[test]
    fn enregistrement_yubikey_avec_slot_otp_invalide_rejete() {
        let mut record = [0u8; KEYSLOT_RECORD_LEN];
        record[0] = KeyslotKind::PasswordYubikey.as_u8();
        record[1] = 3; // ni 1 ni 2
        record[4..8].copy_from_slice(&8192u32.to_le_bytes());
        record[8..12].copy_from_slice(&1u32.to_le_bytes());
        record[12..16].copy_from_slice(&1u32.to_le_bytes());
        assert_eq!(Keyslot::from_record(&record), Err(Error::Malformed));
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
