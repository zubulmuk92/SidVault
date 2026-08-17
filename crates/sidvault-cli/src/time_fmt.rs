//! Horloge et formatage de date, sans dépendance externe.
//!
//! `sidvault-core` ne lit jamais l'horloge (spec `docs/design.md` §3) : c'est
//! au binaire qui l'entoure de le faire. Ce module fournit les deux seules
//! choses dont le CLI a besoin — l'instant courant en millisecondes Unix, et
//! un horodatage UTC compact pour nommer les sauvegardes — sans tirer de
//! dépendance de calendrier pour si peu.

use std::time::{SystemTime, UNIX_EPOCH};

/// Instant courant, en millisecondes Unix.
///
/// Sature à zéro si l'horloge système est réglée avant 1970 : ce cas ne
/// correspond à aucune machine réelle, mais ne doit pas paniquer.
pub fn now_unix_ms() -> i64 {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_millis() as i64,
        Err(_) => 0,
    }
}

/// Instant courant, en secondes Unix (pour les codes TOTP).
pub fn now_unix_secs() -> i64 {
    now_unix_ms() / 1000
}

/// Décompose un instant Unix (en millisecondes) en date civile UTC.
///
/// Algorithme de Howard Hinnant (`civil_from_days`, domaine public),
/// déplaçant l'origine au 1er mars pour que l'année bissextile tombe en fin
/// de calcul. Utilisé tel quel dans `docs/j2a-implementation-plan.md`
/// (tâche 6) pour le même besoin côté agent ; reproduit ici pour éviter à ce
/// crate terminal de dépendre de `sidvault-agent`, qui n'existe pas encore.
fn civil_from_unix_ms(unix_ms: i64) -> (i64, u32, u32, u32, u32, u32) {
    // Arithmétique en `i128` : `unix_ms` aux bornes de `i64` (les valeurs de
    // test `i64::MIN`/`i64::MAX` en particulier) ferait déborder les calculs
    // intermédiaires en `i64`. Le résultat n'a de sens que pour des dates
    // plausibles ; les extrêmes ne doivent produire aucune panique, pas une
    // date exacte.
    let unix_ms = unix_ms as i128;
    let secondes = unix_ms.div_euclid(1000);
    let jours = secondes.div_euclid(86_400);
    let reste = secondes.rem_euclid(86_400);

    let heure = (reste / 3_600) as u32;
    let minute = ((reste % 3_600) / 60) as u32;
    let seconde = (reste % 60) as u32;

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
        seconde,
    )
}

/// Formate un instant Unix (en millisecondes) en `AAAAMMJJThhmmssZ`.
///
/// Forme UTC ISO 8601 compacte, qui trie lexicographiquement dans l'ordre
/// chronologique — utile pour que les noms de sauvegarde se trient
/// naturellement (`docs/j2a-spec.md` §2.3).
pub fn format_compact_utc(unix_ms: i64) -> String {
    let (a, m, j, h, mi, s) = civil_from_unix_ms(unix_ms);
    format!("{a:04}{m:02}{j:02}T{h:02}{mi:02}{s:02}Z")
}

/// Formate un instant Unix (en millisecondes) en `AAAA-MM-JJ (UTC)`.
///
/// Destiné à être **lu par un humain** sur le kit de récupération imprimé, là
/// où `format_compact_utc` est fait pour trier des noms de fichiers. UTC plutôt
/// que l'heure locale : ce module ne connaît aucun fuseau, et une date fausse
/// d'une heure sur un papier d'archive n'a aucune conséquence, tandis qu'une
/// dépendance de calendrier pour si peu en aurait une.
pub fn format_day_utc(unix_ms: i64) -> String {
    let (a, m, j, _, _, _) = civil_from_unix_ms(unix_ms);
    format!("{a:04}-{m:02}-{j:02} (UTC)")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn la_date_lisible_est_celle_du_jour_utc() {
        assert_eq!(format_day_utc(0), "1970-01-01 (UTC)");
        assert_eq!(format_day_utc(1_787_048_130_000), "2026-08-18 (UTC)");
    }

    #[test]
    fn la_date_lisible_ne_panique_pas_sur_les_extremes() {
        let _ = format_day_utc(i64::MIN);
        let _ = format_day_utc(i64::MAX);
    }

    #[test]
    fn epoque_formatee_correctement() {
        assert_eq!(format_compact_utc(0), "19700101T000000Z");
    }

    #[test]
    fn instant_connu_formate_correctement() {
        // 1_787_048_130 secondes Unix = 2026-08-18T10:15:30Z (vérifié
        // indépendamment : `date -u -d @1787048130`). L'exemple correspondant
        // de `docs/j2a-implementation-plan.md` (tâche 6) affiche à tort
        // « 20260817… » pour cette même valeur — décalage d'un jour dans ce
        // commentaire de la documentation, pas dans l'algorithme qu'il
        // illustre : ce test fixe la valeur correcte plutôt que de
        // reproduire l'erreur.
        assert_eq!(format_compact_utc(1_787_048_130_000), "20260818T101530Z");
    }

    #[test]
    fn deux_instants_distincts_different() {
        let a = format_compact_utc(1_787_048_130_000);
        let b = format_compact_utc(1_787_048_131_000);
        assert_ne!(a, b);
    }

    #[test]
    fn tri_lexicographique_suit_l_ordre_chronologique() {
        let mut horodatages: Vec<String> = (0..50)
            .map(|i| format_compact_utc(1_787_048_130_000 + i * 3_700_000))
            .collect();
        let triees_chrono = horodatages.clone();
        horodatages.sort();
        assert_eq!(horodatages, triees_chrono);
    }

    #[test]
    fn extremes_ne_paniquent_pas() {
        let _ = format_compact_utc(i64::MIN);
        let _ = format_compact_utc(i64::MAX);
    }
}
