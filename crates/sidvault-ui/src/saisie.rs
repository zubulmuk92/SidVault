//! Validation des saisies du formulaire, avant qu'elles atteignent le pipe.
//!
//! # Pourquoi valider ici alors que l'agent décide
//!
//! L'agent reste le seul à décider (`docs/design.md` §5.1) : rien de ce module
//! n'autorise quoi que ce soit, et une saisie qui passe ces contrôles peut
//! parfaitement être refusée ensuite. Ce qui se gagne ici est la **qualité du
//! refus** : un générateur sans aucune classe de caractères revient de l'agent
//! en « paramètres de génération invalides », ce qui ne dit pas à un
//! propriétaire quelle case il a décochée. Les contrôles ci-dessous reproduisent
//! donc les bornes de `sidvault-core` — sans en dépendre — pour pouvoir nommer
//! la cause.
//!
//! Ces bornes sont **duplication d'une constante d'un autre crate**, et c'est un
//! risque de dérive assumé : si `sidvault-core` élargit un jour ses limites,
//! cette fenêtre restera plus stricte que nécessaire jusqu'à ce que ces valeurs
//! soient reprises. Le sens de l'erreur reste correct dans l'intervalle, jamais
//! l'inverse : ce module ne laisse jamais passer ce que le noyau refuserait.

use serde::Deserialize;
use sidvault_proto::message::{
    EntryDraft, EntrySecretDraft, GeneratePassphraseArgs, GeneratePasswordArgs, TotpDraft,
};
use sidvault_proto::SecretText;

use crate::errors::UiError;
use crate::vue::EntryKindUi;

/// Longueur maximale d'un mot de passe généré
/// (`sidvault_core::generator::password::LONGUEUR_MAX`).
pub const LONGUEUR_MAX: u32 = 1024;

/// Nombre maximal de mots d'une phrase de passe
/// (`sidvault_core::generator::passphrase::MOTS_MAX`).
pub const MOTS_MAX: u32 = 128;

/// Alphabet Base32 de la RFC 4648, sans le remplissage.
const BASE32: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// Réglages du générateur de mots de passe, tels que le formulaire les envoie.
#[derive(Debug, Clone, Copy, Deserialize)]
pub struct PasswordFormOptions {
    /// Longueur demandée.
    pub length: u32,
    /// Inclure les minuscules.
    pub lowercase: bool,
    /// Inclure les majuscules.
    pub uppercase: bool,
    /// Inclure les chiffres.
    pub digits: bool,
    /// Inclure les symboles.
    pub symbols: bool,
    /// Exclure les caractères visuellement confondables.
    pub exclude_ambiguous: bool,
}

/// Réglages du générateur de phrases de passe.
#[derive(Debug, Clone, Deserialize)]
pub struct PassphraseFormOptions {
    /// Nombre de mots.
    pub word_count: u32,
    /// Séparateur, tel que saisi. Un seul caractère est retenu.
    pub separator: String,
    /// Mettre chaque mot en capitale initiale.
    pub capitalize: bool,
    /// Ajouter un chiffre final.
    pub append_digit: bool,
}

/// Contenu du formulaire d'entrée.
///
/// **`password` et `note` valent `None` pour « conserver la valeur actuelle ».**
/// C'est ce qui permet de modifier le dossier ou le titre d'une entrée sans que
/// son mot de passe ait jamais eu à entrer dans la page : à l'enregistrement,
/// c'est l'arrière-plan de cette fenêtre qui le redemande nommément à l'agent et
/// le replace dans le brouillon (voir `crate::commands`). `UpdateEntry` remplace
/// tout le corps secret de l'entrée (`crates/sidvault-agent/src/actor.rs`,
/// `handle_upsert`) : sans ce mécanisme, modifier un titre effacerait le mot de
/// passe.
#[derive(Debug, Clone, Deserialize)]
pub struct EntryForm {
    /// Identifiant, absent pour une création.
    pub id: Option<String>,
    /// Nature de l'entrée, reprise du résumé pour qu'une modification ne la
    /// change pas par accident.
    pub kind: EntryKindUi,
    /// Titre.
    pub title: String,
    /// Nom d'utilisateur.
    pub username: String,
    /// URLs, une par ligne.
    pub urls: String,
    /// Dossier.
    pub folder: String,
    /// Étiquettes séparées par des virgules.
    pub tags: String,
    /// Mot de passe, ou `None` pour conserver l'existant.
    pub password: Option<String>,
    /// Note, ou `None` pour conserver l'existante.
    pub note: Option<String>,
    /// Générateur TOTP : graine Base32 ou URI `otpauth://`. Vide pour aucun.
    pub totp: String,
}

/// Le texte, débarrassé de ses espaces de bord, s'il reste quelque chose.
fn non_vide(texte: &str) -> Option<String> {
    let coupe = texte.trim();
    if coupe.is_empty() {
        None
    } else {
        Some(coupe.to_owned())
    }
}

/// Découpe une liste saisie sur un séparateur, en écartant les vides.
fn liste(texte: &str, separateur: char) -> Vec<String> {
    texte.split(separateur).filter_map(non_vide).collect()
}

/// Convertit les réglages du générateur de mots de passe, en refusant ce que
/// `sidvault-core` refuserait.
pub fn password_args(options: PasswordFormOptions) -> Result<GeneratePasswordArgs, UiError> {
    let classes = u32::from(options.lowercase)
        + u32::from(options.uppercase)
        + u32::from(options.digits)
        + u32::from(options.symbols);
    if classes == 0 {
        return Err(UiError::SaisieInvalide(
            "Choisissez au moins une classe de caractères : minuscules, majuscules, chiffres ou \
             symboles.",
        ));
    }
    if options.length == 0 || options.length > LONGUEUR_MAX {
        return Err(UiError::SaisieInvalide(
            "La longueur doit être comprise entre 1 et 1024 caractères.",
        ));
    }
    // Le noyau garantit au moins un caractère de chaque classe activée : un mot
    // de passe plus court que le nombre de classes est impossible, et le dire
    // ainsi vaut mieux que « paramètres invalides ».
    if options.length < classes {
        return Err(UiError::SaisieInvalide(
            "Le mot de passe est plus court que le nombre de classes demandées : chaque classe \
             cochée doit pouvoir y placer au moins un caractère.",
        ));
    }
    Ok(GeneratePasswordArgs {
        length: options.length,
        lowercase: options.lowercase,
        uppercase: options.uppercase,
        digits: options.digits,
        symbols: options.symbols,
        exclude_ambiguous: options.exclude_ambiguous,
    })
}

/// Convertit les réglages du générateur de phrases de passe.
pub fn passphrase_args(options: PassphraseFormOptions) -> Result<GeneratePassphraseArgs, UiError> {
    if options.word_count == 0 || options.word_count > MOTS_MAX {
        return Err(UiError::SaisieInvalide(
            "Le nombre de mots doit être compris entre 1 et 128.",
        ));
    }
    // Le protocole transporte un `char`, pas une chaîne : un séparateur de
    // plusieurs caractères n'a pas de représentation, et le tronquer
    // silencieusement produirait une phrase qui n'est pas celle demandée.
    let mut caracteres = options.separator.chars();
    let separator = match (caracteres.next(), caracteres.next()) {
        (Some(c), None) => c,
        _ => {
            return Err(UiError::SaisieInvalide(
                "Le séparateur doit être un caractère unique.",
            ))
        }
    };
    Ok(GeneratePassphraseArgs {
        word_count: options.word_count,
        separator,
        capitalize: options.capitalize,
        append_digit: options.append_digit,
    })
}

/// Normalise une graine Base32 comme `sidvault-core` le fait avant de la
/// décoder : espaces, remplissage et traits d'union retirés, tout en capitales.
fn normaliser_base32(saisie: &str) -> String {
    saisie
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '=' && *c != '-')
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

/// Analyse le champ TOTP : soit une graine Base32, soit une URI `otpauth://`.
///
/// **Aucune cryptographie ici, et pas même un décodage Base32.** Le protocole
/// transporte la graine *telle que saisie en Base32* et c'est l'agent qui la
/// décode (`TotpDraft::secret_base32`). Ce module se limite donc à extraire les
/// paramètres de l'URI et à vérifier que l'alphabet de la graine est
/// plausible — un contrôle qui permet de dire « ceci n'est pas du Base32 »
/// plutôt que de laisser revenir « paramètres invalides ». Une graine dont
/// l'alphabet est correct mais la longueur invalide est acceptée ici et refusée
/// par l'agent : la validation qui compte est la sienne.
pub fn parse_totp_input(saisie: &str) -> Result<TotpDraft, UiError> {
    let coupe = saisie.trim();
    if coupe.to_ascii_lowercase().starts_with("otpauth://") {
        return parse_otpauth(coupe);
    }
    Ok(TotpDraft {
        secret_base32: SecretText::new(graine_valide(coupe)?),
        digits: 6,
        period_secs: 30,
        algorithm: "sha1".to_owned(),
    })
}

fn graine_valide(saisie: &str) -> Result<String, UiError> {
    let normalisee = normaliser_base32(saisie);
    if normalisee.is_empty() {
        return Err(UiError::SaisieInvalide(
            "La graine TOTP est vide : collez la clé fournie par le site, ou son URI otpauth://.",
        ));
    }
    if !normalisee.chars().all(|c| BASE32.contains(c)) {
        return Err(UiError::SaisieInvalide(
            "La graine TOTP n'est pas du Base32 : seules les lettres A à Z et les chiffres 2 à 7 \
             sont attendus.",
        ));
    }
    Ok(normalisee)
}

/// Analyse une URI `otpauth://totp/...`.
///
/// Les paramètres absents prennent les valeurs par défaut de la RFC (6 chiffres,
/// 30 secondes, SHA-1) ; les paramètres inconnus (`issuer`, `image`…) sont
/// ignorés ; un paramètre répété garde sa dernière valeur. Ce sont exactement
/// les règles de `sidvault_core::totp::parse_otpauth_uri`, pour qu'une même URI
/// donne la même entrée selon qu'elle est collée ici ou dans un terminal.
fn parse_otpauth(uri: &str) -> Result<TotpDraft, UiError> {
    const MAL_FORMEE: UiError = UiError::SaisieInvalide(
        "Cette URI otpauth:// n'est pas exploitable : elle doit être de la forme \
         otpauth://totp/Étiquette?secret=… .",
    );

    // Le préfixe est comparé sans tenir compte de la casse du schéma, mais
    // `strip_prefix` opère sur les octets : le début est donc isolé d'abord.
    let sans_schema = uri.get(..15).and_then(|debut| {
        if debut.eq_ignore_ascii_case("otpauth://totp/") {
            uri.get(15..)
        } else {
            None
        }
    });
    let reste = sans_schema.ok_or(MAL_FORMEE)?;

    let requete = reste.split_once('?').map(|(_, q)| q).unwrap_or("");
    let mut secret: Option<String> = None;
    let mut digits: u8 = 6;
    let mut period_secs: u32 = 30;
    let mut algorithm = "sha1".to_owned();

    for paire in requete.split('&').filter(|p| !p.is_empty()) {
        let Some((cle, valeur)) = paire.split_once('=') else {
            continue;
        };
        match cle.to_ascii_lowercase().as_str() {
            "secret" => secret = Some(graine_valide(valeur)?),
            "digits" => {
                digits = valeur.parse().map_err(|_| {
                    UiError::SaisieInvalide(
                        "Le nombre de chiffres de l'URI otpauth:// est illisible.",
                    )
                })?;
            }
            "period" => {
                period_secs = valeur.parse().map_err(|_| {
                    UiError::SaisieInvalide("La période de l'URI otpauth:// est illisible.")
                })?;
            }
            "algorithm" => {
                algorithm =
                    match valeur.to_ascii_uppercase().as_str() {
                        "SHA1" => "sha1",
                        "SHA256" => "sha256",
                        "SHA512" => "sha512",
                        _ => return Err(UiError::SaisieInvalide(
                            "L'algorithme de l'URI otpauth:// n'est pas reconnu : SHA1, SHA256 ou \
                             SHA512.",
                        )),
                    }
                    .to_owned();
            }
            _ => {}
        }
    }

    let secret = secret.ok_or(UiError::SaisieInvalide(
        "Cette URI otpauth:// ne porte pas de paramètre « secret ».",
    ))?;
    Ok(TotpDraft {
        secret_base32: SecretText::new(secret),
        digits,
        period_secs,
        algorithm,
    })
}

/// Construit le brouillon d'entrée envoyé à l'agent.
///
/// `password` et `note` doivent déjà avoir été résolus par l'appelant : ce sont
/// les valeurs finales, pas le « conserver l'existant » du formulaire (voir
/// [`EntryForm`]).
pub fn entry_draft(
    form: &EntryForm,
    password: Option<String>,
    note: Option<String>,
) -> Result<EntryDraft, UiError> {
    let title = non_vide(&form.title).ok_or(UiError::SaisieInvalide(
        "Le titre est obligatoire : c'est la seule chose qui identifie une entrée dans la liste.",
    ))?;

    let totp = match non_vide(&form.totp) {
        None => None,
        Some(brut) => Some(parse_totp_input(&brut)?),
    };

    Ok(EntryDraft {
        id: form.id.clone(),
        kind: form.kind.to_wire(),
        title,
        username: non_vide(&form.username),
        urls: liste(&form.urls, '\n'),
        folder: non_vide(&form.folder),
        tags: liste(&form.tags, ','),
        secret: EntrySecretDraft {
            // Un mot de passe n'est pas rogné : une espace de bord peut en
            // faire partie, et la retirer produirait un mot de passe qui ne
            // fonctionne pas sans que rien ne l'explique. La note non plus, sa
            // mise en page est celle que le propriétaire a voulue.
            password: password.map(SecretText::new),
            note: note.map(SecretText::new),
            totp,
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn options_par_defaut() -> PasswordFormOptions {
        PasswordFormOptions {
            length: 20,
            lowercase: true,
            uppercase: true,
            digits: true,
            symbols: true,
            exclude_ambiguous: false,
        }
    }

    fn formulaire() -> EntryForm {
        EntryForm {
            id: None,
            kind: EntryKindUi::Login,
            title: "  Banque  ".to_owned(),
            username: " chris ".to_owned(),
            urls: "https://banque.example\n\nhttps://m.banque.example\n".to_owned(),
            folder: " Finance ".to_owned(),
            tags: "important, , banque".to_owned(),
            password: Some("correct cheval ".to_owned()),
            note: None,
            totp: String::new(),
        }
    }

    // --- Générateur de mots de passe ---

    #[test]
    fn les_reglages_par_defaut_sont_acceptes() {
        let args = password_args(options_par_defaut()).unwrap();
        assert_eq!(args.length, 20);
        assert!(args.symbols);
    }

    #[test]
    fn aucune_classe_est_refuse_en_le_disant() {
        let mut options = options_par_defaut();
        options.lowercase = false;
        options.uppercase = false;
        options.digits = false;
        options.symbols = false;
        let erreur = password_args(options).unwrap_err();
        assert!(erreur.message().contains("classe de caractères"));
    }

    #[test]
    fn une_longueur_hors_bornes_est_refusee() {
        let mut options = options_par_defaut();
        options.length = 0;
        assert!(password_args(options).is_err());
        options.length = LONGUEUR_MAX + 1;
        assert!(password_args(options).is_err());
        options.length = LONGUEUR_MAX;
        assert!(password_args(options).is_ok());
    }

    #[test]
    fn une_longueur_inferieure_au_nombre_de_classes_est_refusee() {
        // Quatre classes cochées, trois caractères : le noyau refuserait, et
        // le message doit expliquer laquelle des deux valeurs corriger.
        let mut options = options_par_defaut();
        options.length = 3;
        let erreur = password_args(options).unwrap_err();
        assert!(erreur.message().contains("plus court"));

        // Une seule classe : trois caractères redeviennent acceptables.
        options.uppercase = false;
        options.digits = false;
        options.symbols = false;
        assert!(password_args(options).is_ok());
    }

    // --- Générateur de phrases de passe ---

    #[test]
    fn une_phrase_de_passe_ordinaire_est_acceptee() {
        let args = passphrase_args(PassphraseFormOptions {
            word_count: 6,
            separator: ".".to_owned(),
            capitalize: false,
            append_digit: false,
        })
        .unwrap();
        assert_eq!(args.word_count, 6);
        assert_eq!(args.separator, '.');
    }

    #[test]
    fn un_separateur_qui_n_est_pas_un_caractere_unique_est_refuse() {
        for separateur in ["", "--", "a b"] {
            let resultat = passphrase_args(PassphraseFormOptions {
                word_count: 6,
                separator: separateur.to_owned(),
                capitalize: false,
                append_digit: false,
            });
            assert!(
                resultat.is_err(),
                "séparateur accepté à tort : {separateur:?}"
            );
        }
        // Un séparateur non ASCII reste un caractère unique et doit passer.
        assert!(passphrase_args(PassphraseFormOptions {
            word_count: 6,
            separator: "·".to_owned(),
            capitalize: false,
            append_digit: false,
        })
        .is_ok());
    }

    #[test]
    fn un_nombre_de_mots_hors_bornes_est_refuse() {
        for mots in [0, MOTS_MAX + 1] {
            assert!(passphrase_args(PassphraseFormOptions {
                word_count: mots,
                separator: ".".to_owned(),
                capitalize: false,
                append_digit: false,
            })
            .is_err());
        }
    }

    // --- Champ TOTP ---

    #[test]
    fn une_graine_base32_prend_les_valeurs_de_la_rfc() {
        let draft = parse_totp_input("jbsw y3dp ehpk 3pxp").unwrap();
        assert_eq!(draft.secret_base32.expose(), "JBSWY3DPEHPK3PXP");
        assert_eq!(draft.digits, 6);
        assert_eq!(draft.period_secs, 30);
        assert_eq!(draft.algorithm, "sha1");
    }

    #[test]
    fn une_uri_otpauth_conserve_ses_parametres() {
        let draft = parse_totp_input(
            "otpauth://totp/Exemple:moi?secret=GEZDGNBVGY3TQOJQ&digits=8&period=60&algorithm=SHA256\
             &issuer=Exemple",
        )
        .unwrap();
        assert_eq!(draft.secret_base32.expose(), "GEZDGNBVGY3TQOJQ");
        assert_eq!(draft.digits, 8);
        assert_eq!(draft.period_secs, 60);
        assert_eq!(draft.algorithm, "sha256");
    }

    #[test]
    fn un_parametre_repete_garde_sa_derniere_valeur() {
        let draft =
            parse_totp_input("otpauth://totp/X?secret=GEZDGNBVGY3TQOJQ&digits=6&digits=8").unwrap();
        assert_eq!(draft.digits, 8);
    }

    #[test]
    fn une_graine_qui_n_est_pas_du_base32_est_refusee_avant_le_pipe() {
        for saisie in ["!!! pas du base32 !!!", "0189", "   ", "abc€"] {
            let erreur = parse_totp_input(saisie).unwrap_err();
            assert_eq!(erreur.code(), "saisie-invalide", "saisie : {saisie:?}");
        }
    }

    #[test]
    fn une_uri_sans_secret_ou_mal_formee_est_refusee() {
        for uri in [
            "otpauth://totp/X?digits=6",
            "otpauth://hotp/X?secret=GEZDGNBVGY3TQOJQ",
            "otpauth://",
        ] {
            assert!(parse_totp_input(uri).is_err(), "acceptée à tort : {uri}");
        }
    }

    #[test]
    fn une_uri_tronquee_ne_panique_pas_sur_une_frontiere_de_caractere() {
        // Le préfixe est isolé par index d'octets : une saisie multi-octets
        // plus courte que le préfixe ne doit pas paniquer.
        for uri in ["otpauth://é", "é", "otpauth:/", "ééééééééé"] {
            let _ = parse_totp_input(uri);
        }
    }

    // --- Brouillon d'entrée ---

    #[test]
    fn le_brouillon_reprend_les_champs_en_supprimant_les_espaces_des_metadonnees() {
        let form = formulaire();
        let draft = entry_draft(&form, form.password.clone(), None).unwrap();
        assert_eq!(draft.title, "Banque");
        assert_eq!(draft.username.as_deref(), Some("chris"));
        assert_eq!(draft.folder.as_deref(), Some("Finance"));
        assert_eq!(
            draft.tags,
            vec!["important".to_owned(), "banque".to_owned()]
        );
        assert_eq!(
            draft.urls,
            vec![
                "https://banque.example".to_owned(),
                "https://m.banque.example".to_owned()
            ]
        );
        assert!(draft.id.is_none(), "l'agent tire l'identifiant");
    }

    #[test]
    fn un_mot_de_passe_garde_ses_espaces_de_bord() {
        // Une espace finale peut faire partie du mot de passe ; la retirer
        // produirait un secret qui ne fonctionne pas, sans explication.
        let form = formulaire();
        let draft = entry_draft(&form, Some("  deux espaces  ".to_owned()), None).unwrap();
        assert_eq!(
            draft.secret.password.as_ref().map(SecretText::expose),
            Some("  deux espaces  ")
        );
    }

    #[test]
    fn un_titre_vide_est_refuse_avant_le_pipe() {
        let mut form = formulaire();
        form.title = "   ".to_owned();
        let erreur = entry_draft(&form, None, None).unwrap_err();
        assert!(erreur.message().contains("titre"));
    }

    #[test]
    fn conserver_un_champ_se_traduit_par_l_absence_dans_le_brouillon() {
        // `None` ne veut pas dire « chaîne vide » : c'est l'appelant qui a
        // résolu la valeur, et un brouillon sans mot de passe est ce que
        // l'agent doit recevoir pour une note sans secret.
        let form = formulaire();
        let draft = entry_draft(&form, None, None).unwrap();
        assert!(draft.secret.password.is_none());
        assert!(draft.secret.note.is_none());
    }

    #[test]
    fn la_nature_de_l_entree_est_reprise_telle_quelle() {
        let mut form = formulaire();
        form.kind = EntryKindUi::SecureNote;
        let draft = entry_draft(&form, None, Some("texte".to_owned())).unwrap();
        assert_eq!(
            draft.kind,
            sidvault_proto::response::EntryKindWire::SecureNote
        );
    }
}
