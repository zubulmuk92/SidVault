//! Enveloppes de secrets du protocole.
//!
//! `sidvault-proto` ne dépend jamais de `sidvault-core` : il définit donc ses
//! propres enveloppes, plus sommaires que celles du noyau, puisqu'un client
//! ne fait aucune cryptographie dessus — il les reçoit, les affiche ou les
//! retransmet, jamais ne les manipule bit à bit (`docs/j2a-spec.md` §5).
//!
//! Ces enveloppes n'affichent jamais leur contenu dans un `Debug` et
//! s'effacent à la destruction. L'accès passe par [`SecretText::expose`] /
//! [`SecretBlob::expose`], nommés pour rester visibles en revue : ni
//! `Deref`, ni `From<String>`, ni `AsRef<str>` ne sont implémentés, pour
//! qu'un secret ne finisse jamais dans un `format!` sans que personne ne
//! l'ait décidé.

use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Secret textuel : mot de passe maître, mot de passe d'entrée, note.
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(transparent)]
pub struct SecretText(String);

impl SecretText {
    /// Prend possession du texte fourni.
    pub fn new(texte: String) -> Self {
        Self(texte)
    }

    /// Emprunte le texte. À n'appeler qu'au plus près de l'usage.
    pub fn expose(&self) -> &str {
        &self.0
    }

    /// Longueur en octets UTF-8.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Indique si le secret est vide.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl core::fmt::Debug for SecretText {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "SecretText([REDACTED])")
    }
}

impl PartialEq for SecretText {
    fn eq(&self, other: &Self) -> bool {
        self.0.len() == other.0.len() && self.0.as_bytes().ct_eq(other.0.as_bytes()).into()
    }
}

impl Eq for SecretText {}

/// Secret binaire : octets du fichier-clé.
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(transparent)]
pub struct SecretBlob(#[serde(with = "serde_bytes")] Vec<u8>);

impl SecretBlob {
    /// Prend possession des octets fournis.
    pub fn new(octets: Vec<u8>) -> Self {
        Self(octets)
    }

    /// Emprunte les octets. À n'appeler qu'au plus près de l'usage.
    pub fn expose(&self) -> &[u8] {
        &self.0
    }

    /// Longueur en octets.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Indique si le secret est vide.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl core::fmt::Debug for SecretBlob {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "SecretBlob({} octets, [REDACTED])", self.0.len())
    }
}

impl PartialEq for SecretBlob {
    fn eq(&self, other: &Self) -> bool {
        // `ct_eq` exige des longueurs égales ; les comparer d'abord ne
        // divulgue rien qu'un attaquant ne mesure déjà sur la taille de la
        // trame.
        self.0.len() == other.0.len() && self.0.ct_eq(&other.0).into()
    }
}

impl Eq for SecretBlob {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_ne_revele_jamais_le_texte() {
        let s = SecretText::new("correct-cheval-batterie-agrafe".to_owned());
        let rendu = format!("{s:?}");
        assert!(rendu.contains("REDACTED"), "rendu obtenu : {rendu}");
        assert!(!rendu.contains("cheval"), "le contenu a fuité : {rendu}");
    }

    #[test]
    fn debug_ne_revele_jamais_les_octets() {
        let b = SecretBlob::new(vec![0xAB; 32]);
        let rendu = format!("{b:?}");
        assert!(rendu.contains("REDACTED"), "rendu obtenu : {rendu}");
        assert!(!rendu.contains("ab"), "le contenu a fuité : {rendu}");
        assert!(
            rendu.contains("32"),
            "la longueur doit rester lisible : {rendu}"
        );
    }

    #[test]
    fn expose_rend_ce_qui_a_ete_confie() {
        assert_eq!(SecretText::new("abc".to_owned()).expose(), "abc");
        assert_eq!(SecretBlob::new(vec![1, 2, 3]).expose(), &[1, 2, 3]);
    }

    #[test]
    fn egalite_correcte_en_temps_constant() {
        let a = SecretText::new("meme".to_owned());
        let b = SecretText::new("meme".to_owned());
        let c = SecretText::new("autre".to_owned());
        assert!(a == b);
        assert!(a != c);

        let x = SecretBlob::new(vec![7; 8]);
        let y = SecretBlob::new(vec![7; 8]);
        let z = SecretBlob::new(vec![8; 8]);
        assert!(x == y);
        assert!(x != z);
        assert!(x != SecretBlob::new(vec![7; 9]));
    }

    #[test]
    fn le_blob_est_encode_en_chaine_d_octets_cbor() {
        // Une chaîne d'octets CBOR de 3 octets commence par 0x43 ; un
        // tableau de 3 entiers commencerait par 0x83. C'est toute la raison
        // du choix de CBOR (`docs/design.md` §5.3).
        let mut octets = Vec::new();
        ciborium::into_writer(&SecretBlob::new(vec![1, 2, 3]), &mut octets).unwrap();
        assert_eq!(
            octets,
            vec![0x43, 0x01, 0x02, 0x03],
            "encodage : {octets:02x?}"
        );
    }

    #[test]
    fn les_secrets_font_un_aller_retour_cbor() {
        let s = SecretText::new("clé de récupération".to_owned());
        let mut octets = Vec::new();
        ciborium::into_writer(&s, &mut octets).unwrap();
        let relu: SecretText = ciborium::from_reader(&octets[..]).unwrap();
        assert!(relu == s);
    }
}
