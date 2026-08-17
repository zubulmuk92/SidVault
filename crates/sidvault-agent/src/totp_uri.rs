//! Sérialisation d'un générateur TOTP en URI `otpauth://totp/…`.
//!
//! # Pourquoi cette forme, et pourquoi ici
//!
//! `RevealTotpConfig` doit rendre quatre valeurs — graine, nombre de chiffres,
//! pas et fonction de condensation — dans une réponse qui n'en accepte qu'une
//! (`sidvault_proto::response::SecretField::TotpConfig` en explique la raison :
//! quatre crates font une correspondance exhaustive sur `Response` et ne peuvent
//! pas être modifiées depuis ce jalon). L'URI `otpauth://` est le seul format
//! textuel qui ne soit pas un pis-aller : c'est celui d'où l'entrée est venue en
//! cas d'import, celui que `sidvault_core::totp::parse_otpauth_uri` relit déjà,
//! et celui que comprennent les autres gestionnaires.
//!
//! **Aucune analyse ici, seulement de l'écriture.** La lecture reste dans
//! `sidvault-core`, seul endroit du dépôt qui connaisse la forme de ces URI ;
//! ce module est son symétrique exact, et le test
//! `un_aller_retour_conserve_les_quatre_valeurs` le prouve en rejouant chaque
//! construction à travers l'analyseur du noyau.
//!
//! # Traitement de la graine
//!
//! L'URI produite **est un secret** : elle porte la graine en Base32. Deux
//! précautions, toutes deux visibles dans [`otpauth_uri`] :
//!
//! - la forme Base32 intermédiaire vit dans un tampon `Zeroizing`, effacé à la
//!   sortie de la fonction ;
//! - la chaîne finale est allouée **une seule fois**, à sa taille exacte, pour
//!   qu'aucune réallocation ne laisse derrière elle une copie de la graine dans
//!   un bloc libéré que rien n'efface.

use data_encoding::BASE32_NOPAD;
use sidvault_core::model::{TotpAlgorithm, TotpConfig};
use zeroize::Zeroizing;

/// Préfixe fixe des URI produites. `totp` et non `hotp` : ce dépôt ne connaît
/// pas de générateur à compteur.
const PREFIXE: &str = "otpauth://totp/";

/// Étiquette de repli quand l'entrée n'a pas de titre exploitable.
///
/// Une URI sans étiquette du tout (`otpauth://totp/?secret=…`) est relue sans
/// broncher par `sidvault-core`, mais plusieurs gestionnaires tiers la refusent,
/// et le propriétaire d'un coffre ne doit pas se heurter à cela au moment
/// précis où il essaie de sortir ses données.
const ETIQUETTE_DE_REPLI: &str = "SidVault";

/// Nom normalisé de la fonction de condensation, tel que l'attend le paramètre
/// `algorithm` d'une URI `otpauth://`.
fn nom_algorithme(algorithme: TotpAlgorithm) -> &'static str {
    match algorithme {
        TotpAlgorithm::Sha1 => "SHA1",
        TotpAlgorithm::Sha256 => "SHA256",
        TotpAlgorithm::Sha512 => "SHA512",
    }
}

/// Chiffres hexadécimaux majuscules d'un octet encodé en pourcent.
const HEX: [u8; 16] = *b"0123456789ABCDEF";

/// Encode une chaîne pour qu'elle puisse figurer dans l'étiquette d'une URI.
///
/// **Liste blanche, jamais liste noire** : seuls les caractères non réservés de
/// la RFC 3986 (`A-Z a-z 0-9 - . _ ~`) passent tels quels, tout le reste est
/// encodé octet par octet. Un titre d'entrée est une chaîne libre : il peut
/// contenir un `?`, un `&`, un `#`, un espace ou de l'UTF-8, et aucun de ces
/// caractères ne doit pouvoir sortir de l'étiquette pour aller se faire prendre
/// pour un paramètre de l'URI.
fn pourcent_encoder(brut: &str) -> String {
    // Trois octets par octet source dans le pire cas ; une seule allocation.
    let mut sortie = String::with_capacity(brut.len() * 3);
    for octet in brut.as_bytes() {
        let caractere = *octet as char;
        if caractere.is_ascii_alphanumeric() || matches!(caractere, '-' | '.' | '_' | '~') {
            sortie.push(caractere);
        } else {
            sortie.push('%');
            sortie.push(HEX[(octet >> 4) as usize] as char);
            sortie.push(HEX[(octet & 0x0F) as usize] as char);
        }
    }
    sortie
}

/// Construit l'étiquette d'une URI depuis les métadonnées de l'entrée.
///
/// Forme `Titre:utilisateur` quand un nom d'utilisateur existe, `Titre` sinon —
/// la convention des autres gestionnaires. Les deux moitiés sont encodées
/// **séparément**, pour que le `:` séparateur reste le seul `:` littéral de
/// l'étiquette.
///
/// Ni le titre ni le nom d'utilisateur ne sont des secrets : ils voyagent déjà
/// en clair dans `EntrySummary`, que `ListEntries` sert à toutes les classes de
/// confiance.
pub fn etiquette(titre: &str, nom_utilisateur: Option<&str>) -> String {
    let titre = titre.trim();
    let mut sortie = if titre.is_empty() {
        ETIQUETTE_DE_REPLI.to_owned()
    } else {
        pourcent_encoder(titre)
    };
    if let Some(nom) = nom_utilisateur {
        let nom = nom.trim();
        if !nom.is_empty() {
            sortie.push(':');
            sortie.push_str(&pourcent_encoder(nom));
        }
    }
    sortie
}

/// Écrit un générateur sous forme d'URI `otpauth://totp/…`.
///
/// **Les quatre paramètres sont toujours écrits**, y compris quand trois
/// d'entre eux valent la valeur par défaut de la RFC 6238 (six chiffres, trente
/// secondes, SHA-1). C'est délibéré : un client qui relit cette URI n'a alors
/// aucune valeur par défaut à connaître, et une réécriture de l'entrée à partir
/// de cette chaîne ne peut pas se tromper — ce qui est la raison d'être de tout
/// ce chemin.
///
/// La chaîne rendue porte la graine : l'appelant la confie immédiatement à un
/// [`sidvault_proto::SecretText`], qui l'effacera.
pub fn otpauth_uri(etiquette: &str, config: &TotpConfig) -> String {
    // Forme Base32 de la graine : un secret, dans un tampon qui s'efface à la
    // fin de cette fonction.
    let graine = Zeroizing::new(BASE32_NOPAD.encode(&config.secret));

    // Les paramètres ne contiennent aucun secret : les mettre en forme à part
    // permet de connaître la taille exacte de la chaîne finale avant d'y écrire
    // la graine, donc de ne jamais la réallouer.
    let parametres = format!(
        "&digits={}&period={}&algorithm={}",
        config.digits,
        config.period_secs,
        nom_algorithme(config.algorithm)
    );

    const SEPARATEUR: &str = "?secret=";
    let mut uri = String::with_capacity(
        PREFIXE.len() + etiquette.len() + SEPARATEUR.len() + graine.len() + parametres.len(),
    );
    uri.push_str(PREFIXE);
    uri.push_str(etiquette);
    uri.push_str(SEPARATEUR);
    uri.push_str(&graine);
    uri.push_str(&parametres);
    debug_assert_eq!(
        uri.len(),
        uri.capacity(),
        "la capacité calculée doit être exacte, sinon la graine a été réallouée"
    );
    uri
}

#[cfg(test)]
mod tests {
    use super::*;
    use sidvault_core::totp::parse_otpauth_uri;

    fn config(digits: u8, period_secs: u32, algorithm: TotpAlgorithm) -> TotpConfig {
        TotpConfig {
            // « 1234567890 » vaut `GEZDGNBVGY3TQOJQ` en Base32 : la graine de
            // test publique que ce dépôt emploie partout.
            secret: b"1234567890".to_vec(),
            digits,
            period_secs,
            algorithm,
        }
    }

    /// La forme exacte attendue, pour le cas qui motive tout ce chemin : un
    /// générateur importé d'une URI à huit chiffres, en SHA-256, sur soixante
    /// secondes. Les trois valeurs non standard doivent reparaître telles
    /// quelles.
    #[test]
    fn les_trois_valeurs_non_standard_reparaissent_telles_quelles() {
        let uri = otpauth_uri(
            &etiquette("Banque", Some("moi")),
            &config(8, 60, TotpAlgorithm::Sha256),
        );
        assert_eq!(
            uri,
            "otpauth://totp/Banque:moi?secret=GEZDGNBVGY3TQOJQ&digits=8&period=60&algorithm=SHA256"
        );
    }

    /// Aucune valeur par défaut n'est omise : un client qui relit l'URI n'a pas
    /// à connaître la RFC pour reconstruire le générateur.
    #[test]
    fn les_valeurs_par_defaut_sont_ecrites_explicitement() {
        let uri = otpauth_uri(
            &etiquette("Site", None),
            &config(6, 30, TotpAlgorithm::Sha1),
        );
        assert_eq!(
            uri,
            "otpauth://totp/Site?secret=GEZDGNBVGY3TQOJQ&digits=6&period=30&algorithm=SHA1"
        );
    }

    /// La propriété qui compte : ce module et l'analyseur de `sidvault-core`
    /// sont exactement symétriques. Chaque combinaison est écrite puis relue, et
    /// les quatre valeurs doivent survivre au voyage — c'est précisément ce
    /// qu'une réécriture aux valeurs standard cassait.
    #[test]
    fn un_aller_retour_conserve_les_quatre_valeurs() {
        for digits in [6u8, 7, 8] {
            for periode in [15u32, 30, 60, 90] {
                for algo in [
                    TotpAlgorithm::Sha1,
                    TotpAlgorithm::Sha256,
                    TotpAlgorithm::Sha512,
                ] {
                    let attendue = config(digits, periode, algo);
                    let uri = otpauth_uri(&etiquette("Compte", Some("chris")), &attendue);
                    let (etiquette_relue, relue) = parse_otpauth_uri(&uri)
                        .unwrap_or_else(|e| panic!("URI refusée par le noyau : {uri} ({e:?})"));
                    assert_eq!(etiquette_relue, "Compte:chris");
                    assert_eq!(relue.secret, attendue.secret, "{uri}");
                    assert_eq!(relue.digits, digits, "{uri}");
                    assert_eq!(relue.period_secs, periode, "{uri}");
                    assert_eq!(relue.algorithm, algo, "{uri}");
                }
            }
        }
    }

    /// Un titre hostile ne doit pas pouvoir sortir de l'étiquette : ni ajouter
    /// un paramètre, ni en remplacer un, ni couper l'URI. Le générateur relu
    /// doit rester celui qui a été écrit.
    #[test]
    fn un_titre_hostile_ne_peut_pas_fabriquer_de_parametre() {
        let attendue = config(8, 60, TotpAlgorithm::Sha512);
        let uri = otpauth_uri(
            &etiquette("X?digits=6&period=30", Some("a&algorithm=SHA1")),
            &attendue,
        );
        assert!(
            !uri["otpauth://totp/".len()..uri.find("?secret=").unwrap()].contains('?'),
            "un ? littéral a survécu dans l'étiquette : {uri}"
        );
        let (_, relue) = parse_otpauth_uri(&uri).unwrap();
        assert_eq!(relue.digits, 8, "{uri}");
        assert_eq!(relue.period_secs, 60, "{uri}");
        assert_eq!(relue.algorithm, TotpAlgorithm::Sha512, "{uri}");
    }

    /// Les caractères non réservés passent tels quels, tout le reste est encodé
    /// — y compris l'UTF-8, octet par octet.
    #[test]
    fn l_encodage_de_l_etiquette_est_une_liste_blanche() {
        assert_eq!(pourcent_encoder("aZ09-._~"), "aZ09-._~");
        assert_eq!(pourcent_encoder("a b"), "a%20b");
        assert_eq!(pourcent_encoder(":/?#&="), "%3A%2F%3F%23%26%3D");
        // « é » vaut deux octets en UTF-8 : deux séquences encodées.
        assert_eq!(pourcent_encoder("é"), "%C3%A9");
    }

    #[test]
    fn une_entree_sans_titre_recoit_une_etiquette_de_repli() {
        assert_eq!(etiquette("   ", None), "SidVault");
        assert_eq!(etiquette("", Some("moi")), "SidVault:moi");
        // Un nom d'utilisateur vide n'ajoute pas de séparateur pendant.
        assert_eq!(etiquette("Site", Some("  ")), "Site");
    }

    /// Une graine vide produirait une URI que le noyau refuse : ce module ne
    /// tente pas de la corriger, il rend une chaîne que l'appelant verra
    /// refuser. Épinglé pour qu'aucune valeur par défaut ne soit inventée ici.
    #[test]
    fn une_graine_vide_produit_une_uri_que_le_noyau_refuse() {
        let vide = TotpConfig {
            secret: Vec::new(),
            digits: 6,
            period_secs: 30,
            algorithm: TotpAlgorithm::Sha1,
        };
        let uri = otpauth_uri("Site", &vide);
        assert!(parse_otpauth_uri(&uri).is_err(), "{uri}");
    }
}
