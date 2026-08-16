//! Blobs chiffrés du fichier : index en un bloc, corps d'entrées un par un.

use zeroize::Zeroize;

use crate::crypto::aead::{open, random_nonce, seal, NONCE_LEN, TAG_LEN};
use crate::error::{Error, Result};
use crate::model::{EntryId, EntryMeta, EntrySecret};
use crate::rng::Rng;
use crate::secret::Key;

/// Taille maximale admise pour le corps chiffré d'une entrée : 1 Mio.
pub const MAX_ENTRY_CIPHERTEXT_LEN: u32 = 1024 * 1024;

/// Taille de l'en-tête d'un enregistrement d'entrée : id, nonce, longueur.
const ENTRY_PREFIX_LEN: usize = 16 + NONCE_LEN + 4;

/// Chiffre l'index complet.
pub fn seal_index(
    key: &Key,
    aad_core: &[u8],
    metas: &[EntryMeta],
    nonce: &[u8; NONCE_LEN],
) -> Result<Vec<u8>> {
    let mut clair = Vec::new();
    let resultat = ciborium::into_writer(metas, &mut clair)
        .map_err(|_| Error::Serialization)
        .and_then(|()| seal(key, nonce, aad_core, &clair));
    // L'index n'est pas un secret au même titre qu'un mot de passe, mais il
    // décrit intégralement le coffre : on ne laisse pas traîner le clair,
    // y compris si la sérialisation elle-même échoue.
    clair.zeroize();
    resultat
}

/// Déchiffre l'index complet.
pub fn open_index(
    key: &Key,
    aad_core: &[u8],
    nonce: &[u8; NONCE_LEN],
    ciphertext: &[u8],
) -> Result<Vec<EntryMeta>> {
    let mut clair = open(key, nonce, aad_core, ciphertext)?;
    let resultat = ciborium::from_reader(&clair[..]).map_err(|_| Error::Serialization);
    clair.zeroize();
    resultat
}

/// Données associées du corps d'une entrée : le noyau, suivi de son identifiant.
///
/// Lier l'identifiant empêche d'échanger deux corps d'entrées dans le
/// fichier pour substituer un mot de passe à un autre.
pub fn entry_aad(aad_core: &[u8], id: &EntryId) -> Vec<u8> {
    let mut aad = Vec::with_capacity(aad_core.len() + 16);
    aad.extend_from_slice(aad_core);
    aad.extend_from_slice(id.as_bytes());
    aad
}

/// Corps chiffré d'une entrée, tel qu'il figure dans le fichier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryRecord {
    /// Identifiant de l'entrée.
    pub id: EntryId,
    /// Nonce propre à ce corps.
    pub nonce: [u8; NONCE_LEN],
    /// Corps chiffré, tag compris.
    pub ciphertext: Vec<u8>,
}

impl EntryRecord {
    /// Chiffre le corps secret d'une entrée.
    pub fn seal(
        id: EntryId,
        secret: &EntrySecret,
        key: &Key,
        aad_core: &[u8],
        rng: &mut impl Rng,
    ) -> Result<Self> {
        let nonce = random_nonce(rng);

        let mut clair = Vec::new();
        let chiffre = ciborium::into_writer(secret, &mut clair)
            .map_err(|_| Error::Serialization)
            .and_then(|()| seal(key, &nonce, &entry_aad(aad_core, &id), &clair));
        // Ce tampon contient le mot de passe en clair : `Vec<u8>` n'offre
        // aucune garantie d'effacement, on le fait explicitement — y compris
        // si la sérialisation échoue avant même le chiffrement.
        clair.zeroize();

        Ok(Self {
            id,
            nonce,
            ciphertext: chiffre?,
        })
    }

    /// Déchiffre le corps secret d'une entrée.
    pub fn open(&self, key: &Key, aad_core: &[u8]) -> Result<EntrySecret> {
        let mut clair = open(
            key,
            &self.nonce,
            &entry_aad(aad_core, &self.id),
            &self.ciphertext,
        )?;
        let resultat = ciborium::from_reader(&clair[..]).map_err(|_| Error::Serialization);
        clair.zeroize();
        resultat
    }

    /// Sérialise l'enregistrement.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(ENTRY_PREFIX_LEN + self.ciphertext.len());
        out.extend_from_slice(self.id.as_bytes());
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&(self.ciphertext.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.ciphertext);
        out
    }

    /// Analyse exactement `count` enregistrements consécutifs.
    ///
    /// Échoue si les octets fournis en contiennent un nombre différent :
    /// des octets résiduels signalent un fichier incohérent.
    pub fn decode_all(bytes: &[u8], count: u32) -> Result<Vec<Self>> {
        let mut records = Vec::new();
        let mut position = 0usize;

        for _ in 0..count {
            let reste = bytes.len().checked_sub(position).ok_or(Error::Malformed)?;
            if reste < ENTRY_PREFIX_LEN {
                return Err(Error::Malformed);
            }

            let mut id_octets = [0u8; 16];
            id_octets.copy_from_slice(&bytes[position..position + 16]);
            let mut nonce = [0u8; NONCE_LEN];
            nonce.copy_from_slice(&bytes[position + 16..position + 16 + NONCE_LEN]);

            let debut_len = position + 16 + NONCE_LEN;
            let len = u32::from_le_bytes(
                bytes[debut_len..debut_len + 4]
                    .try_into()
                    .expect("4 octets"),
            );

            if len > MAX_ENTRY_CIPHERTEXT_LEN || (len as usize) < TAG_LEN {
                return Err(Error::Malformed);
            }

            let debut_ct = debut_len + 4;
            let fin_ct = debut_ct.checked_add(len as usize).ok_or(Error::Malformed)?;
            if fin_ct > bytes.len() {
                return Err(Error::Malformed);
            }

            records.push(Self {
                id: EntryId::from_bytes(id_octets),
                nonce,
                ciphertext: bytes[debut_ct..fin_ct].to_vec(),
            });
            position = fin_ct;
        }

        if position != bytes.len() {
            return Err(Error::Malformed);
        }
        Ok(records)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{EntryKind, TotpAlgorithm, TotpConfig};
    // `Rng` est requis dans la portée pour appeler `fill_bytes`.
    use crate::rng::{random_key, Rng, TestRng};

    const AAD: &[u8] = b"aad-core-de-test-42-octets-simules-ici----";

    fn meta(rng: &mut TestRng, titre: &str) -> EntryMeta {
        EntryMeta {
            id: EntryId::generate(rng),
            kind: EntryKind::Login,
            title: titre.to_owned(),
            urls: vec!["https://exemple.test".to_owned()],
            username: Some("chris".to_owned()),
            folder: None,
            tags: vec![],
            created_at: 1_700_000_000_000,
            updated_at: 1_700_000_000_000,
        }
    }

    fn secret(mdp: &str) -> EntrySecret {
        EntrySecret {
            password: Some(mdp.to_owned()),
            note: None,
            totp: Some(TotpConfig {
                secret: b"12345678901234567890".to_vec(),
                digits: 6,
                period_secs: 30,
                algorithm: TotpAlgorithm::Sha1,
            }),
        }
    }

    #[test]
    fn index_fait_un_aller_retour() {
        let mut rng = TestRng::new(1);
        let key = random_key(&mut rng);
        let nonce = random_nonce(&mut rng);
        let metas = vec![meta(&mut rng, "Banque"), meta(&mut rng, "Courriel")];

        let chiffre = seal_index(&key, AAD, &metas, &nonce).unwrap();
        assert_eq!(open_index(&key, AAD, &nonce, &chiffre).unwrap(), metas);
    }

    #[test]
    fn index_vide_fait_un_aller_retour() {
        let mut rng = TestRng::new(2);
        let key = random_key(&mut rng);
        let nonce = random_nonce(&mut rng);
        let chiffre = seal_index(&key, AAD, &[], &nonce).unwrap();
        assert!(open_index(&key, AAD, &nonce, &chiffre).unwrap().is_empty());
    }

    #[test]
    fn index_altere_est_detecte() {
        let mut rng = TestRng::new(3);
        let key = random_key(&mut rng);
        let nonce = random_nonce(&mut rng);
        let mut chiffre = seal_index(&key, AAD, &[meta(&mut rng, "X")], &nonce).unwrap();
        chiffre[0] ^= 0x01;
        assert_eq!(
            open_index(&key, AAD, &nonce, &chiffre),
            Err(Error::IntegrityFailure)
        );
    }

    #[test]
    fn entree_fait_un_aller_retour() {
        let mut rng = TestRng::new(4);
        let key = random_key(&mut rng);
        let id = EntryId::generate(&mut rng);
        let s = secret("correct-cheval");

        let rec = EntryRecord::seal(id, &s, &key, AAD, &mut rng).unwrap();
        assert_eq!(rec.id, id);
        assert_eq!(rec.open(&key, AAD).unwrap(), s);
    }

    /// Échanger deux corps d'entrées doit être détecté (liaison de l'id).
    #[test]
    fn echanger_deux_corps_est_detecte() {
        let mut rng = TestRng::new(5);
        let key = random_key(&mut rng);
        let id_a = EntryId::generate(&mut rng);
        let id_b = EntryId::generate(&mut rng);

        let a = EntryRecord::seal(id_a, &secret("mdp-a"), &key, AAD, &mut rng).unwrap();

        // On prétend que le corps de A appartient à B.
        let usurpe = EntryRecord {
            id: id_b,
            nonce: a.nonce,
            ciphertext: a.ciphertext.clone(),
        };
        assert_eq!(
            usurpe.open(&key, AAD),
            Err(Error::IntegrityFailure),
            "l'identifiant n'est pas lié au corps chiffré"
        );
    }

    #[test]
    fn enregistrements_font_un_aller_retour_binaire() {
        let mut rng = TestRng::new(6);
        let key = random_key(&mut rng);
        let recs: Vec<EntryRecord> = (0..3)
            .map(|i| {
                let id = EntryId::generate(&mut rng);
                EntryRecord::seal(id, &secret(&format!("mdp-{i}")), &key, AAD, &mut rng).unwrap()
            })
            .collect();

        let mut octets = Vec::new();
        for r in &recs {
            octets.extend_from_slice(&r.encode());
        }
        assert_eq!(EntryRecord::decode_all(&octets, 3).unwrap(), recs);
    }

    #[test]
    fn nombre_annonce_different_du_reel_rejete() {
        let mut rng = TestRng::new(7);
        let key = random_key(&mut rng);
        let id = EntryId::generate(&mut rng);
        let octets = EntryRecord::seal(id, &secret("x"), &key, AAD, &mut rng)
            .unwrap()
            .encode();

        assert_eq!(EntryRecord::decode_all(&octets, 2), Err(Error::Malformed));
        assert_eq!(EntryRecord::decode_all(&octets, 0), Err(Error::Malformed));
    }

    #[test]
    fn troncature_rejetee_sans_paniquer() {
        let mut rng = TestRng::new(8);
        let key = random_key(&mut rng);
        let id = EntryId::generate(&mut rng);
        let octets = EntryRecord::seal(id, &secret("x"), &key, AAD, &mut rng)
            .unwrap()
            .encode();
        for longueur in 0..octets.len() {
            assert!(
                EntryRecord::decode_all(&octets[..longueur], 1).is_err(),
                "tronqué à {longueur} octets et pourtant accepté"
            );
        }
    }

    #[test]
    fn longueur_declaree_demesuree_rejetee() {
        let mut octets = vec![0u8; 16 + NONCE_LEN + 4];
        octets[16 + NONCE_LEN..].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(EntryRecord::decode_all(&octets, 1), Err(Error::Malformed));
    }

    #[test]
    fn texte_chiffre_plus_court_que_le_tag_rejete() {
        let mut octets = vec![0u8; 16 + NONCE_LEN + 4];
        octets[16 + NONCE_LEN..].copy_from_slice(&(TAG_LEN as u32 - 1).to_le_bytes());
        octets.extend_from_slice(&[0u8; TAG_LEN - 1]);
        assert_eq!(EntryRecord::decode_all(&octets, 1), Err(Error::Malformed));
    }

    #[test]
    fn aucune_entree_de_fuzzing_ne_panique() {
        let mut rng = TestRng::new(99);
        let mut tampon = vec![0u8; 200];
        for _ in 0..2_000 {
            rng.fill_bytes(&mut tampon);
            let _ = EntryRecord::decode_all(&tampon, 1);
            let _ = EntryRecord::decode_all(&tampon, 5);
        }
    }
}
