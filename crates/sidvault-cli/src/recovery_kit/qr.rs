//! Code QR du fichier-clé, encodé en Rust pur.
//!
//! # Pourquoi le fichier-clé et pas la clé de récupération
//!
//! La clé de récupération se recopie à la main : 56 caractères Base32 groupés,
//! c'est fait pour ça (`sidvault_core::encode_recovery_key`). Le fichier-clé,
//! lui, est un secret de 256 bits **sans forme transcriptible prévue**, et il
//! est obligatoire au premier accès depuis une autre machine ou un autre
//! profil Windows (`docs/design.md` §4.3). Sans lui sur le kit, la feuille
//! papier ne suffirait pas là où elle sert le plus. Sa taille fixe et connue
//! est précisément ce qui rend sa reproduction intégrale possible ici
//! (`docs/design.md` §4.2).
//!
//! # Ce que le code QR contient exactement
//!
//! Les 32 octets du fichier-clé encodés en **Base32 RFC 4648 sans
//! remplissage**, soit 52 caractères de `A`–`Z` et `2`–`7`. Le choix du
//! Base32 plutôt que du mode binaire brut de la spécification QR est
//! délibéré, pour trois raisons :
//!
//! 1. Les lecteurs QR grand public — l'appareil photo d'un téléphone, le jour
//!    où le propriétaire du coffre devra s'en servir — rendent un *texte*. Un
//!    QR en mode binaire leur fait produire des octets qu'ils affichent en
//!    mojibake, ou qu'ils réinterprètent selon une heuristique de jeu de
//!    caractères : le contenu cesse alors d'être récupérable de façon fiable.
//! 2. Le même alphabet que la clé de récupération : ni `0`, ni `1`, ni `8`,
//!    ni `9`, ni minuscule. Ce qui se relit à l'œil en cas de code QR abîmé se
//!    relit sans ambiguïté.
//! 3. Le mode alphanumérique de la spécification QR encode cet alphabet à
//!    5,5 bits par caractère au lieu de 8 : le symbole obtenu est **plus
//!    petit** qu'en mode binaire, donc plus lisible à l'impression.
//!
//! # Encodeur
//!
//! `qrcodegen` (Project Nayuki), Rust pur, sans dépendance, sans accès
//! réseau ni processus externe. Aucune primitive n'est écrite à la main ici :
//! ce module ne fait que fournir le texte et recopier la matrice obtenue.
//!
//! # Effacement mémoire — ce qui est atteint et ce qui ne l'est pas
//!
//! Atteint : le texte Base32 ([`Zeroizing`]), et la matrice recopiée dans
//! [`QrMatrix`] ([`Zeroizing`] également, car cette matrice *est* le
//! fichier-clé sous une autre forme).
//!
//! **Non atteint, et il faut le dire** : `qrcodegen` alloue en interne un
//! tampon de bits (`Vec<bool>` d'un `QrSegment`), un vecteur de mots de code
//! (`Vec<u8>`) et la matrice de modules du `QrCode` qu'il rend. Ces trois
//! tampons sont des champs privés du crate, sans accesseur mutable et sans
//! prise en charge de `zeroize` : ils sont libérés sans être remis à zéro, et
//! rien depuis l'extérieur ne permet d'y toucher. Le `QrCode` est donc relâché
//! le plus tôt possible — dès la recopie faite — pour raccourcir la fenêtre,
//! ce qui est tout ce qu'un appelant peut faire.

use data_encoding::BASE32_NOPAD;
use qrcodegen::{QrCode, QrCodeEcc};
use zeroize::Zeroizing;

use crate::errors::CliError;

/// Niveau de correction d'erreur : 25 % du symbole peut être perdu.
///
/// Choisi pour du papier rangé des années dans une enveloppe — pliure, tache,
/// coin corné. Le coût est un symbole légèrement plus grand, ce qui n'est pas
/// une contrainte sur une feuille A4 dédiée.
const CORRECTION: QrCodeEcc = QrCodeEcc::Quartile;

/// Matrice de modules d'un code QR, `1` pour un module sombre.
///
/// Effacée à sa destruction : cette matrice est le fichier-clé sous forme
/// graphique, elle est aussi sensible que ses octets.
pub struct QrMatrix {
    cote: usize,
    modules: Zeroizing<Vec<u8>>,
}

impl QrMatrix {
    /// Nombre de modules d'un côté du symbole (toujours carré).
    pub fn cote(&self) -> usize {
        self.cote
    }

    /// Le module `(x, y)` est-il sombre ? Hors des bornes : clair, jamais une
    /// panique — ce code est appelé depuis un `WNDPROC` où `panic = "abort"`
    /// arrêterait le processus (`docs/design.md` §8).
    pub fn est_sombre(&self, x: usize, y: usize) -> bool {
        if x >= self.cote || y >= self.cote {
            return false;
        }
        self.modules.get(y * self.cote + x).is_some_and(|m| *m != 0)
    }
}

/// Texte porté par le code QR : le fichier-clé en Base32 sans remplissage.
fn texte_du_fichier_cle(octets: &[u8]) -> Zeroizing<String> {
    Zeroizing::new(BASE32_NOPAD.encode(octets))
}

/// Encode le fichier-clé en code QR.
///
/// Échoue seulement si l'encodeur refuse la charge, ce qui ne peut pas
/// arriver pour 52 caractères alphanumériques — mais le cas est rendu comme
/// une erreur plutôt que par un `unwrap`, parce qu'un `init` doit échouer en
/// disant pourquoi, jamais s'interrompre sur une panique.
pub fn encoder_fichier_cle(octets: &[u8]) -> Result<QrMatrix, CliError> {
    let texte = texte_du_fichier_cle(octets);
    let matrice = encoder_texte(&texte)?;
    drop(texte);
    Ok(matrice)
}

/// Encode un texte arbitraire en code QR — le cœur générique dont
/// [`encoder_fichier_cle`] n'est qu'un habillage Base32.
///
/// Extrait pour le kit d'export TOTP proposé dans `docs/totp-export-spec.md`
/// (fenêtre pas encore livrée), dont le contenu — une URI `otpauth://`, de
/// longueur variable et hors de l'alphabet restreint du fichier-clé — n'a
/// pas de forme Base32 à encoder au préalable : c'est déjà le texte final.
/// `qrcodegen::QrCode::encode_text` choisit lui-même le mode le plus compact
/// selon le contenu (numérique, alphanumérique ou octet), donc aucune
/// branche supplémentaire n'est nécessaire ici pour accueillir un texte qui
/// sort de l'alphabet Base32 — vérifié par
/// [`tests::encoder_texte_accepte_une_uri_otpauth_realiste`] ci-dessous, qui
/// contient bien des minuscules, absentes de l'alphabet alphanumérique QR.
pub fn encoder_texte(texte: &str) -> Result<QrMatrix, CliError> {
    let code =
        QrCode::encode_text(texte, CORRECTION).map_err(|_| CliError::RecoveryKitUnbuildable)?;

    let cote = usize::try_from(code.size()).map_err(|_| CliError::RecoveryKitUnbuildable)?;
    let mut modules = Zeroizing::new(vec![0u8; cote * cote]);
    for y in 0..cote {
        for x in 0..cote {
            // `get_module` prend des `i32` ; `cote` vient de `code.size()`,
            // donc les deux conversions sont exactes par construction.
            if code.get_module(x as i32, y as i32) {
                modules[y * cote + x] = 1;
            }
        }
    }
    // Relâché tout de suite : voir la note d'effacement de l'en-tête de
    // module — c'est la seule prise que l'appelant ait sur les tampons
    // internes de l'encodeur.
    drop(code);

    Ok(QrMatrix { cote, modules })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cle_de_test() -> [u8; 32] {
        let mut octets = [0u8; 32];
        for (i, o) in octets.iter_mut().enumerate() {
            *o = (i as u8).wrapping_mul(7).wrapping_add(3);
        }
        octets
    }

    #[test]
    fn le_texte_encode_fait_52_caracteres_de_l_alphabet_base32() {
        let texte = texte_du_fichier_cle(&cle_de_test());
        assert_eq!(texte.len(), 52, "obtenu : {}", texte.len());
        for c in texte.chars() {
            assert!(
                c.is_ascii_uppercase() || ('2'..='7').contains(&c),
                "caractère hors alphabet : {c}"
            );
        }
    }

    #[test]
    fn le_texte_encode_se_redecode_en_les_memes_octets() {
        let cle = cle_de_test();
        let texte = texte_du_fichier_cle(&cle);
        assert_eq!(BASE32_NOPAD.decode(texte.as_bytes()).unwrap(), cle.to_vec());
    }

    #[test]
    fn la_matrice_est_carree_et_porte_des_modules_des_deux_couleurs() {
        let qr = encoder_fichier_cle(&cle_de_test()).unwrap();
        assert!(qr.cote() >= 21, "côté trop petit : {}", qr.cote());
        assert_eq!(qr.modules.len(), qr.cote() * qr.cote());
        assert!(qr.modules.contains(&1));
        assert!(qr.modules.contains(&0));
    }

    #[test]
    fn les_trois_motifs_de_reperage_sont_a_leur_place() {
        // Un code QR valide porte un carré 7x7 avec anneau clair dans trois
        // de ses coins. Ce test ne réimplémente pas l'encodeur : il vérifie
        // une propriété structurelle que toute matrice QR possède.
        let qr = encoder_fichier_cle(&cle_de_test()).unwrap();
        let n = qr.cote();
        for (ox, oy) in [(0, 0), (n - 7, 0), (0, n - 7)] {
            assert!(qr.est_sombre(ox, oy), "coin ({ox},{oy}) : bord manquant");
            assert!(
                qr.est_sombre(ox + 3, oy + 3),
                "coin ({ox},{oy}) : centre manquant"
            );
            assert!(
                !qr.est_sombre(ox + 1, oy + 2),
                "coin ({ox},{oy}) : anneau clair manquant"
            );
        }
    }

    #[test]
    fn hors_bornes_est_clair_sans_paniquer() {
        let qr = encoder_fichier_cle(&cle_de_test()).unwrap();
        let n = qr.cote();
        assert!(!qr.est_sombre(n, 0));
        assert!(!qr.est_sombre(0, n));
        assert!(!qr.est_sombre(usize::MAX, usize::MAX));
    }

    #[test]
    fn deux_fichiers_cles_donnent_deux_matrices_differentes() {
        let a = encoder_fichier_cle(&cle_de_test()).unwrap();
        let mut autre = cle_de_test();
        autre[0] ^= 0xFF;
        let b = encoder_fichier_cle(&autre).unwrap();
        assert_ne!(*a.modules, *b.modules);
    }

    #[test]
    fn encoder_texte_accepte_une_uri_otpauth_realiste() {
        // Volontairement pleine de minuscules et de symboles hors de
        // l'alphabet alphanumérique QR (`otpauth`, `://`, `?`, `&`, `=`) :
        // c'est exactement le genre de texte que le fichier-clé, encodé en
        // Base32 majuscule, ne produit jamais.
        let uri = "otpauth://totp/Exemple?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&algorithm=SHA1&digits=6&period=30";
        let qr = encoder_texte(uri).unwrap();
        assert!(qr.cote() >= 21, "côté trop petit : {}", qr.cote());
        assert!(qr.modules.contains(&1));
        assert!(qr.modules.contains(&0));
    }

    #[test]
    fn encoder_texte_et_encoder_fichier_cle_produisent_la_meme_matrice() {
        // `encoder_fichier_cle` doit rester un pur habillage Base32 autour
        // de `encoder_texte`, jamais un second chemin de code divergent.
        let octets = cle_de_test();
        let via_fichier_cle = encoder_fichier_cle(&octets).unwrap();
        let texte = BASE32_NOPAD.encode(&octets);
        let via_texte = encoder_texte(&texte).unwrap();
        assert_eq!(via_fichier_cle.cote(), via_texte.cote());
        assert_eq!(*via_fichier_cle.modules, *via_texte.modules);
    }
}
