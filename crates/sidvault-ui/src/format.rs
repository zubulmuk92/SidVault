//! Mises en forme destinées à l'affichage, sans dépendance de calendrier.
//!
//! Rien ici ne touche à un secret sauf [`group_totp`], qui découpe un code TOTP
//! déjà calculé par l'agent — un code à six chiffres valable une trentaine de
//! secondes, que la fenêtre est précisément là pour montrer.

/// Découpe un code TOTP en deux moitiés séparées d'une espace fine.
///
/// Un code de six ou huit chiffres se recopie à la main sous la pression d'une
/// horloge : le découper en deux groupes réduit les erreurs de saisie. Un code
/// de longueur impaire ou inattendue est rendu tel quel plutôt que coupé
/// arbitrairement — le protocole n'annonce que six ou huit chiffres, mais un
/// générateur importé pourrait en porter d'autres, et un affichage bancal reste
/// préférable à un code faux.
pub fn group_totp(code: &str) -> String {
    if !code.chars().all(|c| c.is_ascii_digit()) || !code.len().is_multiple_of(2) || code.len() < 4
    {
        return code.to_owned();
    }
    let milieu = code.len() / 2;
    format!("{} {}", &code[..milieu], &code[milieu..])
}

/// Fraction restante d'un pas TOTP, en pourcentage entier de 0 à 100.
///
/// Alimente l'anneau de progression qui accompagne le code. Le calcul est fait
/// ici et non dans la page pour une raison précise : c'est la seule façon de le
/// tester, et une erreur de bornes y produirait un anneau qui déborde ou qui
/// disparaît.
///
/// `period` nul — impossible pour un générateur valide, mais rien n'empêche une
/// réponse malformée d'arriver — rend 0 plutôt que de diviser par zéro. Un
/// `remaining` supérieur à la période est ramené à la période : la fenêtre
/// n'invente pas une durée que l'agent n'a pas annoncée.
pub fn totp_progress(remaining: u32, period: u32) -> u32 {
    if period == 0 {
        return 0;
    }
    let restant = remaining.min(period);
    // Arrondi au plus proche : sans le demi-pas, 29 s sur 30 afficherait 96 %
    // et l'anneau semblerait sauter d'un cran dès son affichage.
    ((u64::from(restant) * 100 + u64::from(period) / 2) / u64::from(period)) as u32
}

/// Décompose un instant Unix (en millisecondes) en date civile UTC.
///
/// Algorithme de Howard Hinnant (`civil_from_days`, domaine public), déplaçant
/// l'origine au 1er mars pour que l'année bissextile tombe en fin de calcul. Le
/// même calcul vit dans `sidvault-cli` (`src/time_fmt.rs`) et dans l'agent ; il
/// est reproduit ici plutôt que d'ajouter une dépendance de calendrier — ou,
/// pire, une dépendance de cette fenêtre vers le client terminal — pour afficher
/// deux dates.
fn civil_from_unix_ms(unix_ms: i64) -> (i64, u32, u32, u32, u32) {
    // Arithmétique en `i128` : `unix_ms` aux bornes de `i64` ferait déborder
    // les calculs intermédiaires. Le résultat n'a de sens que pour des dates
    // plausibles ; les extrêmes ne doivent produire aucune panique, pas une
    // date exacte.
    let unix_ms = i128::from(unix_ms);
    let secondes = unix_ms.div_euclid(1000);
    let jours = secondes.div_euclid(86_400);
    let reste = secondes.rem_euclid(86_400);

    let heure = (reste / 3_600) as u32;
    let minute = ((reste % 3_600) / 60) as u32;

    let z = jours + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 }.div_euclid(146_097);
    let doe = (z - era * 146_097) as u128; // [0, 146096]
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let annee = yoe as i128 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let jour = (doy - (153 * mp + 2) / 5 + 1) as u32; // [1, 31]
    let mois = if mp < 10 { mp + 3 } else { mp - 9 } as u32; // [1, 12]

    (
        (annee + i128::from(mois <= 2)).clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64,
        mois,
        jour,
        heure,
        minute,
    )
}

/// Formate un instant Unix (en millisecondes) en `JJ/MM/AAAA hh:mm UTC`.
///
/// **UTC, et dit comme tel.** Windows sait convertir vers le fuseau local,
/// mais le faire exigerait de lire la base de fuseaux et ses règles d'heure
/// d'été ; afficher une heure locale sans en être certain serait plus trompeur
/// qu'une heure UTC étiquetée. La date de dernière modification d'une entrée
/// sert à se repérer, pas à minuter quoi que ce soit.
pub fn format_datetime_utc(unix_ms: i64) -> String {
    let (a, m, j, h, mi) = civil_from_unix_ms(unix_ms);
    format!("{j:02}/{m:02}/{a:04} {h:02}:{mi:02} UTC")
}

/// Nombre de secondes en une phrase, pour l'annonce d'effacement du
/// presse-papiers.
pub fn format_delay(seconds: u64) -> String {
    match seconds {
        1 => "une seconde".to_owned(),
        n => format!("{n} secondes"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn un_code_a_six_chiffres_se_coupe_en_deux_groupes_de_trois() {
        assert_eq!(group_totp("123456"), "123 456");
    }

    #[test]
    fn un_code_a_huit_chiffres_se_coupe_en_deux_groupes_de_quatre() {
        assert_eq!(group_totp("12345678"), "1234 5678");
    }

    #[test]
    fn un_code_inattendu_est_rendu_tel_quel_plutot_que_mal_coupe() {
        assert_eq!(group_totp("12345"), "12345", "longueur impaire");
        assert_eq!(group_totp(""), "");
        assert_eq!(group_totp("12"), "12", "trop court pour être coupé");
        assert_eq!(group_totp("12ab"), "12ab", "pas uniquement des chiffres");
        // Un code non ASCII ne doit pas être découpé au milieu d'un caractère
        // multi-octets : ce serait une panique sur un index hors frontière.
        assert_eq!(group_totp("éé"), "éé");
    }

    #[test]
    fn la_progression_totp_couvre_ses_bornes() {
        assert_eq!(totp_progress(30, 30), 100);
        assert_eq!(totp_progress(15, 30), 50);
        assert_eq!(totp_progress(0, 30), 0);
    }

    #[test]
    fn la_progression_totp_ne_deborde_ni_ne_divise_par_zero() {
        assert_eq!(totp_progress(45, 30), 100, "plus que la période");
        assert_eq!(totp_progress(1, 0), 0, "période nulle");
        assert_eq!(totp_progress(u32::MAX, u32::MAX), 100);
        // Ce que la boucle d'affichage produit réellement : chaque valeur
        // possible d'un pas de 30 s reste dans les bornes et décroît.
        let mut precedent = 101;
        for restant in (0..=30).rev() {
            let p = totp_progress(restant, 30);
            assert!(p <= 100, "restant={restant} donne {p}");
            assert!(p <= precedent, "la progression doit décroître");
            precedent = p;
        }
    }

    #[test]
    fn l_epoque_est_formatee_correctement() {
        assert_eq!(format_datetime_utc(0), "01/01/1970 00:00 UTC");
    }

    #[test]
    fn un_instant_connu_est_formate_correctement() {
        // 1 787 048 130 s Unix = 2026-08-18T10:15:30Z. La même valeur épingle
        // le test jumeau de `sidvault-cli` (`src/time_fmt.rs`), pour que les
        // deux affichages ne puissent pas dériver l'un de l'autre.
        assert_eq!(
            format_datetime_utc(1_787_048_130_000),
            "18/08/2026 10:15 UTC"
        );
    }

    #[test]
    fn une_annee_bissextile_ne_decale_pas_la_date() {
        // 2024-02-29T12:00:00Z = 1 709 208 000 s Unix.
        assert_eq!(
            format_datetime_utc(1_709_208_000_000),
            "29/02/2024 12:00 UTC"
        );
    }

    #[test]
    fn les_extremes_ne_paniquent_pas() {
        let _ = format_datetime_utc(i64::MIN);
        let _ = format_datetime_utc(i64::MAX);
        let _ = format_datetime_utc(-1);
    }

    #[test]
    fn le_delai_s_accorde_en_nombre() {
        assert_eq!(format_delay(1), "une seconde");
        assert_eq!(format_delay(20), "20 secondes");
    }
}
