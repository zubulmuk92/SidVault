//! Codes TOTP (RFC 6238).
//!
//! L'heure est un paramètre, jamais lue depuis le système : les vecteurs
//! de la RFC sont donc rejouables tels quels.

use data_encoding::BASE32_NOPAD;
use hmac::{Hmac, Mac};
use sha1::Sha1;
use sha2::{Sha256, Sha512};
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::model::{TotpAlgorithm, TotpConfig};

/// Vérifie que les paramètres du générateur sont dans les bornes admises.
fn valider(config: &TotpConfig) -> Result<()> {
    if config.secret.is_empty() || !(6..=8).contains(&config.digits) || config.period_secs == 0 {
        return Err(Error::InvalidGeneratorParams);
    }
    Ok(())
}

/// Calcule le HMAC du message avec la clé, selon l'algorithme choisi.
///
/// Trois branches écrites à la main plutôt qu'une fonction générique : `hmac`
/// réexporte `digest` (`hmac::digest`), donc la borne générique aurait pu
/// être nommée par ce chemin sans ajouter de dépendance. La forme explicite
/// est un choix délibéré : elle évite de dépendre de détails de chemins de
/// traits qui varient d'une version de `digest` à l'autre, et se lit plus
/// simplement à seulement trois algorithmes.
fn hmac_de(algorithme: TotpAlgorithm, cle: &[u8], message: &[u8]) -> Vec<u8> {
    match algorithme {
        TotpAlgorithm::Sha1 => {
            let mut mac = Hmac::<Sha1>::new_from_slice(cle).expect("HMAC accepte toute longueur");
            mac.update(message);
            mac.finalize().into_bytes().to_vec()
        }
        TotpAlgorithm::Sha256 => {
            let mut mac = Hmac::<Sha256>::new_from_slice(cle).expect("HMAC accepte toute longueur");
            mac.update(message);
            mac.finalize().into_bytes().to_vec()
        }
        TotpAlgorithm::Sha512 => {
            let mut mac = Hmac::<Sha512>::new_from_slice(cle).expect("HMAC accepte toute longueur");
            mac.update(message);
            mac.finalize().into_bytes().to_vec()
        }
    }
}

/// Calcule le code TOTP pour l'instant donné, exprimé en secondes Unix.
///
/// `unix_seconds` est un paramètre fourni par l'appelant : cette fonction ne
/// lit jamais l'horloge, ce qui permet de rejouer les vecteurs de la RFC
/// 6238 tels quels.
pub fn totp_code(config: &TotpConfig, unix_seconds: i64) -> Result<String> {
    valider(config)?;
    if unix_seconds < 0 {
        return Err(Error::InvalidGeneratorParams);
    }

    let compteur = (unix_seconds as u64) / config.period_secs as u64;
    let condense = hmac_de(config.algorithm, &config.secret, &compteur.to_be_bytes());

    // Troncature dynamique, RFC 4226 §5.3.
    let decalage = (condense[condense.len() - 1] & 0x0F) as usize;
    let binaire = u32::from_be_bytes(
        condense[decalage..decalage + 4]
            .try_into()
            .expect("4 octets"),
    ) & 0x7FFF_FFFF;

    let modulo = 10u32.pow(config.digits as u32);
    Ok(format!(
        "{:0width$}",
        binaire % modulo,
        width = config.digits as usize
    ))
}

/// Nombre de secondes restant avant l'expiration du code courant.
///
/// `unix_seconds` est un paramètre fourni par l'appelant, jamais lu depuis
/// l'horloge système.
pub fn seconds_remaining(config: &TotpConfig, unix_seconds: i64) -> Result<u32> {
    valider(config)?;
    if unix_seconds < 0 {
        return Err(Error::InvalidGeneratorParams);
    }
    let periode = config.period_secs as u64;
    Ok((periode - (unix_seconds as u64) % periode) as u32)
}

/// Décode un secret TOTP saisi en Base32.
///
/// Tolère les minuscules, les espaces, les tirets `-` et le remplissage
/// `=`, que les émetteurs présentent de façon très variable.
pub fn decode_base32_secret(saisie: &str) -> Result<Zeroizing<Vec<u8>>> {
    // Forme Base32 du même secret que la sortie : à effacer au même titre.
    let normalise: Zeroizing<String> = Zeroizing::new(
        saisie
            .chars()
            .filter(|c| !c.is_whitespace() && *c != '=' && *c != '-')
            .map(|c| c.to_ascii_uppercase())
            .collect(),
    );

    if normalise.is_empty() {
        return Err(Error::InvalidGeneratorParams);
    }
    BASE32_NOPAD
        .decode(normalise.as_bytes())
        .map(Zeroizing::new)
        .map_err(|_| Error::InvalidGeneratorParams)
}

/// Analyse une URI `otpauth://totp/...`.
///
/// Renvoie l'étiquette affichée et la configuration. Les paramètres absents
/// prennent les valeurs par défaut de la RFC : 6 chiffres, 30 secondes,
/// SHA-1. Les paramètres inconnus (`issuer`, `image`…) sont ignorés plutôt
/// que de faire échouer l'analyse. Si un paramètre est répété, c'est sa
/// dernière valeur qui est retenue.
pub fn parse_otpauth_uri(uri: &str) -> Result<(String, TotpConfig)> {
    let reste = uri
        .strip_prefix("otpauth://totp/")
        .ok_or(Error::InvalidGeneratorParams)?;

    let (etiquette_brute, requete) = reste.split_once('?').ok_or(Error::InvalidGeneratorParams)?;

    let mut secret = None;
    let mut digits = 6u8;
    let mut period_secs = 30u32;
    let mut algorithm = TotpAlgorithm::Sha1;

    for paire in requete.split('&') {
        let (cle, valeur) = paire.split_once('=').ok_or(Error::InvalidGeneratorParams)?;
        match cle.to_ascii_lowercase().as_str() {
            "secret" => {
                // `TotpConfig.secret` est un `Vec<u8>` ordinaire (déjà
                // `ZeroizeOnDrop` via `TotpConfig`) : on sort le contenu du
                // tampon `Zeroizing` sans le copier, par échange avec un
                // vecteur vide, pour ne pas laisser traîner de doublon en clair.
                let mut decode = decode_base32_secret(valeur)?;
                secret = Some(std::mem::take(&mut *decode));
            }
            "digits" => {
                digits = valeur.parse().map_err(|_| Error::InvalidGeneratorParams)?;
            }
            "period" => {
                period_secs = valeur.parse().map_err(|_| Error::InvalidGeneratorParams)?;
            }
            "algorithm" => {
                algorithm = match valeur.to_ascii_uppercase().as_str() {
                    "SHA1" => TotpAlgorithm::Sha1,
                    "SHA256" => TotpAlgorithm::Sha256,
                    "SHA512" => TotpAlgorithm::Sha512,
                    _ => return Err(Error::InvalidGeneratorParams),
                };
            }
            // Les paramètres inconnus (issuer, image…) sont ignorés.
            _ => {}
        }
    }

    let config = TotpConfig {
        secret: secret.ok_or(Error::InvalidGeneratorParams)?,
        digits,
        period_secs,
        algorithm,
    };
    valider(&config)?;

    Ok((etiquette_brute.to_owned(), config))
}

/// Vrai si `octet` peut figurer sans encodage dans un segment de chemin
/// d'URI (RFC 3986 §2.3, l'ensemble des caractères non réservés) : jamais
/// `/`, `?`, `&`, `#`, ni aucun octet hors ASCII imprimable.
fn octet_libre_dans_un_segment(octet: u8) -> bool {
    octet.is_ascii_alphanumeric() || matches!(octet, b'-' | b'.' | b'_' | b'~')
}

/// Encode `texte` pour un segment de chemin d'URI (RFC 3986 §2.1) : chaque
/// octet UTF-8 hors de l'ensemble non réservé devient `%XX`, en majuscules
/// comme la RFC l'exige.
fn encoder_segment_uri(texte: &str) -> String {
    let mut sortie = String::with_capacity(texte.len());
    for octet in texte.as_bytes() {
        if octet_libre_dans_un_segment(*octet) {
            sortie.push(*octet as char);
        } else {
            sortie.push_str(&format!("%{octet:02X}"));
        }
    }
    sortie
}

/// Construit une URI `otpauth://totp/<label>?...` à partir d'une
/// configuration déjà en mémoire — l'inverse de [`parse_otpauth_uri`], pour
/// l'export d'un générateur vers une application tierce (kit d'export TOTP).
///
/// `label` est encodé en pourcentage : un titre d'entrée peut porter
/// n'importe quel caractère — espace, `/`, `&`, un emoji — qu'une URI ne
/// peut pas porter tel quel dans son segment de chemin.
pub fn build_otpauth_uri(label: &str, config: &TotpConfig) -> String {
    let algorithme = match config.algorithm {
        TotpAlgorithm::Sha1 => "SHA1",
        TotpAlgorithm::Sha256 => "SHA256",
        TotpAlgorithm::Sha512 => "SHA512",
    };
    format!(
        "otpauth://totp/{}?secret={}&algorithm={}&digits={}&period={}",
        encoder_segment_uri(label),
        BASE32_NOPAD.encode(&config.secret),
        algorithme,
        config.digits,
        config.period_secs,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config_rfc(digits: u8) -> TotpConfig {
        TotpConfig {
            // La RFC 6238 utilise la chaîne ASCII "12345678901234567890".
            secret: b"12345678901234567890".to_vec(),
            digits,
            period_secs: 30,
            algorithm: TotpAlgorithm::Sha1,
        }
    }

    /// RFC 6238, appendice B — vecteurs SHA-1 sur 8 chiffres.
    ///
    /// NE JAMAIS ajuster ces constantes pour faire passer le test : c'est
    /// le code qui doit changer.
    #[test]
    fn rfc6238_vecteurs_sha1() {
        let c = config_rfc(8);
        for (temps, attendu) in [
            (59i64, "94287082"),
            (1_111_111_109, "07081804"),
            (1_111_111_111, "14050471"),
            (1_234_567_890, "89005924"),
            (2_000_000_000, "69279037"),
            (20_000_000_000, "65353130"),
        ] {
            assert_eq!(totp_code(&c, temps).unwrap(), attendu, "à t = {temps}");
        }
    }

    #[test]
    fn six_chiffres_sont_les_six_derniers_des_huit() {
        let huit = config_rfc(8);
        let six = config_rfc(6);
        for temps in [59i64, 1_111_111_109, 1_234_567_890] {
            let a = totp_code(&huit, temps).unwrap();
            let b = totp_code(&six, temps).unwrap();
            assert_eq!(b, &a[2..], "à t = {temps}");
            assert_eq!(b.len(), 6);
        }
    }

    #[test]
    fn le_code_est_stable_dans_son_pas_et_change_au_suivant() {
        let c = config_rfc(6);
        assert_eq!(totp_code(&c, 60).unwrap(), totp_code(&c, 89).unwrap());
        assert_ne!(totp_code(&c, 89).unwrap(), totp_code(&c, 90).unwrap());
    }

    #[test]
    fn temps_restant() {
        let c = config_rfc(6);
        assert_eq!(seconds_remaining(&c, 60).unwrap(), 30);
        assert_eq!(seconds_remaining(&c, 75).unwrap(), 15);
        assert_eq!(seconds_remaining(&c, 89).unwrap(), 1);
        assert_eq!(seconds_remaining(&c, 90).unwrap(), 30);
    }

    #[test]
    fn les_autres_algorithmes_produisent_des_codes_valides_et_differents() {
        let base = config_rfc(6);
        for algo in [TotpAlgorithm::Sha256, TotpAlgorithm::Sha512] {
            // `secret` est nommé explicitement : `TotpConfig` implémente
            // `Drop` (via `ZeroizeOnDrop`), et Rust interdit de déplacer un
            // champ non-`Copy` hors d'un type `Drop` par syntaxe de mise à
            // jour fonctionnelle.
            let c = TotpConfig {
                algorithm: algo,
                secret: base.secret.clone(),
                ..base.clone()
            };
            let code = totp_code(&c, 59).unwrap();
            assert_eq!(code.len(), 6);
            assert!(code.chars().all(|c| c.is_ascii_digit()), "code : {code}");
            assert_ne!(
                code,
                totp_code(&base, 59).unwrap(),
                "{algo:?} coïncide avec SHA-1"
            );
        }
    }

    #[test]
    fn configurations_invalides_rejetees() {
        // `secret` est nommé explicitement dans les trois premiers cas : voir
        // la remarque de `les_autres_algorithmes_produisent_des_codes_valides_et_differents`.
        let base = config_rfc(6);
        for mauvaise in [
            TotpConfig {
                digits: 5,
                secret: base.secret.clone(),
                ..base.clone()
            },
            TotpConfig {
                digits: 9,
                secret: base.secret.clone(),
                ..base.clone()
            },
            TotpConfig {
                period_secs: 0,
                secret: base.secret.clone(),
                ..base.clone()
            },
            TotpConfig {
                secret: vec![],
                ..base.clone()
            },
        ] {
            assert!(
                totp_code(&mauvaise, 59).is_err(),
                "acceptée à tort : {mauvaise:?}"
            );
        }
    }

    #[test]
    fn temps_negatif_rejete() {
        assert!(totp_code(&config_rfc(6), -1).is_err());
    }

    #[test]
    fn decodage_base32_du_secret() {
        // "12345678901234567890" en Base32.
        assert_eq!(
            *decode_base32_secret("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ").unwrap(),
            b"12345678901234567890".to_vec()
        );
        // Tolérance : minuscules, espaces, remplissage.
        assert_eq!(
            *decode_base32_secret("gezd gnbv gy3t qojq gezd gnbv gy3t qojq").unwrap(),
            b"12345678901234567890".to_vec()
        );
        assert!(decode_base32_secret("").is_err());
        assert!(decode_base32_secret("1!8@").is_err());
    }

    #[test]
    fn analyse_d_uri_otpauth() {
        let (etiquette, c) = parse_otpauth_uri(
            "otpauth://totp/Exemple:chris@exemple.test\
             ?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Exemple&digits=8&period=60&algorithm=SHA256",
        ).unwrap();

        assert_eq!(etiquette, "Exemple:chris@exemple.test");
        assert_eq!(c.secret, b"12345678901234567890".to_vec());
        assert_eq!(c.digits, 8);
        assert_eq!(c.period_secs, 60);
        assert_eq!(c.algorithm, TotpAlgorithm::Sha256);
    }

    #[test]
    fn analyse_d_uri_avec_valeurs_par_defaut() {
        let (_, c) =
            parse_otpauth_uri("otpauth://totp/Site?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")
                .unwrap();
        assert_eq!(c.digits, 6);
        assert_eq!(c.period_secs, 30);
        assert_eq!(c.algorithm, TotpAlgorithm::Sha1);
    }

    #[test]
    fn uris_invalides_rejetees() {
        for mauvaise in [
            "",
            "https://exemple.test",
            "otpauth://hotp/Site?secret=GEZDGNBVGY3TQOJQ",
            "otpauth://totp/Site",
            "otpauth://totp/Site?secret=!!!!",
            "otpauth://totp/Site?secret=GEZDGNBVGY3TQOJQ&digits=99",
        ] {
            assert!(
                parse_otpauth_uri(mauvaise).is_err(),
                "acceptée à tort : {mauvaise}"
            );
        }
    }

    #[test]
    fn build_otpauth_uri_fait_un_aller_retour_par_parse() {
        for (algorithme, digits, period) in [
            (TotpAlgorithm::Sha1, 6u8, 30u32),
            (TotpAlgorithm::Sha256, 8, 60),
            (TotpAlgorithm::Sha512, 6, 45),
        ] {
            let config = TotpConfig {
                secret: b"12345678901234567890".to_vec(),
                digits,
                period_secs: period,
                algorithm: algorithme,
            };
            let uri = build_otpauth_uri("Exemple", &config);
            let (etiquette, relue) = parse_otpauth_uri(&uri).unwrap();
            assert_eq!(etiquette, "Exemple");
            assert_eq!(relue, config, "algorithme={algorithme:?}");
        }
    }

    #[test]
    fn build_otpauth_uri_encode_les_caracteres_speciaux_du_label() {
        let config = config_rfc(6);
        let uri = build_otpauth_uri("Espace & Slash/Question?", &config);
        // Aucun des caractères spéciaux du titre ne doit survivre tel quel
        // dans le segment de chemin : ils casseraient l'analyse de l'URI par
        // n'importe quel lecteur, y compris la nôtre.
        let segment = uri
            .strip_prefix("otpauth://totp/")
            .unwrap()
            .split('?')
            .next()
            .unwrap();
        assert!(!segment.contains(' '), "espace non encodé : {segment}");
        assert!(!segment.contains('&'), "& non encodé : {segment}");
        assert!(!segment.contains('/'), "/ non encodé : {segment}");
        // Mais l'aller-retour doit rendre le titre exact.
        let (etiquette, relue) = parse_otpauth_uri(&uri).unwrap();
        assert_eq!(etiquette, "Espace%20%26%20Slash%2FQuestion%3F");
        assert_eq!(relue, config);
    }

    #[test]
    fn build_otpauth_uri_conserve_le_secret_exact() {
        let config = TotpConfig {
            secret: b"un secret totp quelconque, de longueur arbitraire".to_vec(),
            digits: 8,
            period_secs: 30,
            algorithm: TotpAlgorithm::Sha1,
        };
        let uri = build_otpauth_uri("Titre", &config);
        let (_, relue) = parse_otpauth_uri(&uri).unwrap();
        assert_eq!(relue.secret, config.secret);
    }
}
