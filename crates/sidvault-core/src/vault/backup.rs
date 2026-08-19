//! Rotation **bornée** des sauvegardes du fichier coffre — une seule fois,
//! pour les deux écrivains.
//!
//! # Pourquoi ce module vit ici, et à quel prix
//!
//! `sidvault-cli` et `sidvault-agent` écrivent tous les deux le coffre, et
//! tous les deux en copiaient l'ancienne version dans `backups\` — avec deux
//! implémentations quasi identiques, dont l'en-tête de
//! `sidvault-agent/src/store.rs` disait déjà qu'un jalon d'unification
//! devrait « faire vivre cette logique dans `sidvault-core` ou dans un crate
//! neutre que les deux clients partagent ». Le crate neutre n'est pas une
//! option ici (il faudrait toucher au manifeste de l'espace de travail), et
//! aucun des deux clients ne peut dépendre de l'autre : le CLI est un client
//! de l'agent, l'inverser tirerait `tokio` et le serveur de pipe dans un
//! processus éphémère. `sidvault-core` est donc le seul point commun.
//!
//! **Ce que cela coûte, énoncé plutôt que masqué.** Ce crate est pur : aucune
//! I/O, aucune lecture de l'horloge, aucune source de non-déterminisme
//! implicite (`docs/design.md` §3). Deux décisions préservent cette
//! propriété :
//!
//! 1. **La décision est séparée de son exécution.** Tout ce qui choisit *quel
//!    fichier peut être détruit* — l'analyse du nom, le tri, la politique de
//!    rétention — est du calcul pur sur des chaînes, ici, sans le moindre
//!    accès disque et avec l'instant courant **injecté** par l'appelant. C'est
//!    la partie dangereuse, et c'est celle qui est testable sans système de
//!    fichiers.
//! 2. **L'exécution est derrière la fonctionnalité `fs`**, absente par
//!    défaut. `cargo build -p sidvault-core` ne compile donc pas une seule
//!    ligne de `std::fs`, et la pureté du noyau reste une propriété qu'on
//!    vérifie plutôt qu'une promesse. Les deux binaires, eux, activent la
//!    fonctionnalité : ils partagent alors littéralement le même code, pas
//!    deux copies qui divergeront.
//!
//! # La borne est une propriété de sécurité, pas du ménage
//!
//! Une sauvegarde reste ouvrable avec les facteurs qui étaient valides quand
//! elle a été écrite. Si son propriétaire change de mot de passe maître
//! **parce que l'ancien a fui**, chaque sauvegarde antérieure au changement
//! est encore une copie complète et lisible de son coffre derrière le mot de
//! passe qui a fui. Une rotation non bornée laisse donc cette exposition
//! ouverte indéfiniment ; la borner la referme au bout d'un nombre d'écritures
//! et d'une durée connus. C'est la vraie raison de ce module — la croissance
//! du disque n'en est que la moitié la moins grave.
//!
//! # Ce que la purge ne fait jamais
//!
//! - Elle ne supprime **jamais** la sauvegarde la plus récente, quel que soit
//!   son âge : c'est le dernier état antérieur connu du coffre.
//! - Elle ne supprime **rien** si le fichier coffre courant est absent ou
//!   illisible — c'est très exactement le moment où les sauvegardes sont tout
//!   ce qui reste.
//! - Elle ne supprime **que** les noms qu'elle sait avoir produits, analysés
//!   caractère par caractère : un fichier étranger déposé dans ce répertoire
//!   n'est jamais touché, et l'ordre du répertoire comme les horodatages du
//!   système de fichiers ne sont jamais crus.
//! - Elle ne fait **jamais** échouer une écriture : un coffre qui refuserait
//!   de s'enregistrer parce qu'il n'a pas pu faire le ménage serait pire
//!   qu'un répertoire mal rangé.
//! - Elle passe **après** que le fichier neuf est en place, jamais avant
//!   (`docs/j2a-spec.md` §2.3).

/// Préfixe d'un nom de fichier de sauvegarde (`docs/j2a-spec.md` §2.3).
pub const BACKUP_PREFIX: &str = "vault-";

/// Suffixe d'un nom de fichier de sauvegarde.
pub const BACKUP_SUFFIX: &str = ".svault";

/// Nombre de sauvegardes conservées par défaut.
///
/// **Dix, et voici pourquoi ce nombre.** Une écriture du coffre correspond à
/// une décision de son propriétaire — ajouter, modifier ou supprimer une
/// entrée, faire tourner un facteur. Dix copies couvrent donc les dix
/// dernières décisions : assez pour revenir sur une erreur remarquée quelques
/// actions plus tard, ce qui est le cas réel (« je viens d'écraser le mot de
/// passe de ma banque »). Beaucoup moins, et une corruption découverte en
/// différé n'aurait plus de porte de sortie ; beaucoup plus, et la fenêtre
/// d'exposition décrite en tête de ce module resterait ouverte des mois après
/// un changement de mot de passe. C'est aussi la valeur déjà annoncée par
/// `docs/design.md` §4.6 et le défaut de `backup_count` (`docs/j2a-spec.md`
/// §2.6), dont les bornes sont `[3, 50]`.
pub const DEFAULT_MAX_COUNT: usize = 10;

/// Âge maximal d'une sauvegarde conservée, en millisecondes — 90 jours.
///
/// **Pourquoi une seconde borne, et pas seulement un compte.** Le compte seul
/// borne le nombre de copies, pas la durée pendant laquelle la plus ancienne
/// survit : un coffre écrit une fois par trimestre garderait dix copies
/// couvrant deux ans et demi, donc deux ans et demi d'exposition derrière un
/// mot de passe éventuellement remplacé depuis. Quatre-vingt-dix jours ferment
/// ce cas sans rogner le précédent : c'est plus long qu'un cycle de
/// vérification de sauvegardes ou qu'une réinstallation, et bien plus court
/// que l'oubli. Les deux bornes s'appliquent ensemble ; la première qui mord
/// décide.
pub const DEFAULT_MAX_AGE_MS: i64 = 90 * 24 * 60 * 60 * 1_000;

/// Politique de rétention des sauvegardes.
///
/// Ne porte aucun secret : deux bornes numériques.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetentionPolicy {
    /// Nombre maximal de sauvegardes conservées. Une valeur de zéro est
    /// traitée comme un, la sauvegarde la plus récente n'étant jamais
    /// supprimable.
    pub max_count: usize,
    /// Âge maximal d'une sauvegarde conservée, en millisecondes. `None`
    /// désactive la borne d'âge ; une valeur nulle ou négative la désactive
    /// aussi, plutôt que de tout effacer sur un réglage absurde.
    pub max_age_ms: Option<i64>,
}

impl RetentionPolicy {
    /// Politique retenue par le produit : dix copies, quatre-vingt-dix jours.
    pub const DEFAULT: Self = Self {
        max_count: DEFAULT_MAX_COUNT,
        max_age_ms: Some(DEFAULT_MAX_AGE_MS),
    };

    /// Politique bornée par le seul nombre de copies — utile aux tests, qui
    /// n'ont pas à dépendre de l'horloge pour vérifier la borne de comptage.
    pub fn by_count(max_count: usize) -> Self {
        Self {
            max_count,
            max_age_ms: None,
        }
    }
}

impl Default for RetentionPolicy {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Nom de fichier de sauvegarde reconnu, décomposé.
///
/// Forme exacte : `vault-<AAAAMMJJThhmmssZ>-g<génération>.svault`, éventuellement
/// suivie d'un rang `-<n>` quand deux sauvegardes tombent à la même seconde et
/// à la même génération (`docs/j2a-spec.md` §2.3).
///
/// Le suffixe de génération est un confort de lecture, **jamais une source de
/// vérité** : la génération réelle se relit dans l'en-tête du fichier. Ce type
/// ne s'en sert que pour ordonner deux noms de la même seconde.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupName {
    timestamp: String,
    generation: u32,
    rank: u32,
}

impl BackupName {
    /// Nom d'une sauvegarde écrite à `unix_ms`, pour un coffre de génération
    /// `generation`.
    ///
    /// L'instant est **injecté** : ce crate ne lit pas l'horloge.
    pub fn for_instant(unix_ms: i64, generation: u32) -> Self {
        Self {
            timestamp: compact_utc(unix_ms),
            generation,
            rank: 0,
        }
    }

    /// Le même nom, avec un rang de désambiguïsation.
    pub fn with_rank(&self, rank: u32) -> Self {
        Self {
            timestamp: self.timestamp.clone(),
            generation: self.generation,
            rank,
        }
    }

    /// Analyse un nom de fichier. `None` dès qu'un seul caractère ne
    /// correspond pas.
    ///
    /// **C'est la garde qui protège les fichiers étrangers** : tout ce que
    /// cette fonction refuse est, par construction, hors d'atteinte de la
    /// purge. Elle est donc volontairement stricte — chiffres décimaux sans
    /// zéro de tête, positions fixes du `T` et du `Z`, rien d'autre entre le
    /// préfixe et le suffixe — et ne reconnaît exactement que ce que
    /// [`BackupName::file_name`] produit.
    pub fn parse(file_name: &str) -> Option<Self> {
        let milieu = file_name
            .strip_prefix(BACKUP_PREFIX)?
            .strip_suffix(BACKUP_SUFFIX)?;
        let (timestamp, reste) = milieu.split_once('-')?;
        if !is_compact_utc(timestamp) {
            return None;
        }
        let reste = reste.strip_prefix('g')?;
        let (generation, rank) = match reste.split_once('-') {
            // Un rang de zéro ne s'écrit jamais : le refuser garantit qu'un
            // nom analysé se réécrit à l'identique, donc qu'aucun nom n'a deux
            // représentations.
            Some((g, r)) => (parse_u32_strict(g)?, non_zero_rank(r)?),
            None => (parse_u32_strict(reste)?, 0),
        };
        Some(Self {
            timestamp: timestamp.to_owned(),
            generation,
            rank,
        })
    }

    /// Le nom de fichier correspondant.
    pub fn file_name(&self) -> String {
        let Self {
            timestamp,
            generation,
            rank,
        } = self;
        if *rank == 0 {
            format!("{BACKUP_PREFIX}{timestamp}-g{generation}{BACKUP_SUFFIX}")
        } else {
            format!("{BACKUP_PREFIX}{timestamp}-g{generation}-{rank}{BACKUP_SUFFIX}")
        }
    }

    /// Horodatage compact porté par le nom, `AAAAMMJJThhmmssZ`.
    pub fn timestamp(&self) -> &str {
        &self.timestamp
    }

    /// Génération inscrite dans le nom — un indice, jamais une garantie.
    pub fn generation(&self) -> u32 {
        self.generation
    }

    /// Rang de désambiguïsation ; zéro quand le nom n'en porte pas.
    pub fn rank(&self) -> u32 {
        self.rank
    }

    /// Clé de tri chronologique.
    ///
    /// L'horodatage compact trie lexicographiquement dans l'ordre
    /// chronologique ; la génération puis le rang départagent deux
    /// sauvegardes de la même seconde. La génération est comparée
    /// **numériquement**, ce que le nom de fichier ne permet pas (`g10`
    /// précède `g9` en lexicographique) : c'est une des raisons pour
    /// lesquelles la purge analyse les noms au lieu de trier le répertoire.
    fn sort_key(&self) -> (&str, u32, u32) {
        (&self.timestamp, self.generation, self.rank)
    }
}

/// Choisit les sauvegardes à supprimer parmi `file_names`.
///
/// Fonction **pure** : l'instant courant est injecté, rien n'est lu du disque,
/// et le résultat ne contient que des noms figurant à l'identique dans
/// l'entrée — jamais un nom reconstruit, pour qu'aucune suppression ne puisse
/// viser un fichier que l'appelant ne lui a pas montré.
///
/// Garanties, dans cet ordre :
///
/// 1. un nom que [`BackupName::parse`] refuse n'est jamais rendu ;
/// 2. la sauvegarde la plus récente n'est jamais rendue ;
/// 3. au-delà, une sauvegarde est rendue si elle est au-delà du quota de
///    comptage **ou** plus vieille que la borne d'âge.
pub fn plan_pruning<S: AsRef<str>>(
    file_names: &[S],
    now_ms: i64,
    policy: RetentionPolicy,
) -> Vec<String> {
    let mut reconnues: Vec<(BackupName, &str)> = file_names
        .iter()
        .filter_map(|nom| {
            let nom = nom.as_ref();
            BackupName::parse(nom).map(|analyse| (analyse, nom))
        })
        .collect();
    // Zéro ou une seule sauvegarde : rien n'est supprimable, la plus récente
    // étant intouchable.
    if reconnues.len() <= 1 {
        return Vec::new();
    }
    reconnues.sort_by(|a, b| a.0.sort_key().cmp(&b.0.sort_key()));

    let plafond = policy.max_count.max(1);
    let seuil = policy
        .max_age_ms
        .and_then(|age| cutoff_timestamp(now_ms, age));
    let total = reconnues.len();

    let mut a_supprimer = Vec::new();
    for (rang_depuis_la_fin, (analyse, nom)) in reconnues.iter().rev().enumerate() {
        // Rang 0 = la plus récente : jamais supprimée, quel que soit son âge.
        if rang_depuis_la_fin == 0 {
            continue;
        }
        let trop_nombreuse = rang_depuis_la_fin >= plafond;
        let trop_ancienne = seuil
            .as_deref()
            .is_some_and(|limite| analyse.timestamp.as_str() < limite);
        if trop_nombreuse || trop_ancienne {
            a_supprimer.push((*nom).to_owned());
        }
    }
    debug_assert!(a_supprimer.len() < total);
    a_supprimer
}

/// Horodatage compact en dessous duquel une sauvegarde est trop vieille.
///
/// Rendu sous forme de chaîne pour être comparé lexicographiquement aux
/// horodatages portés par les noms : c'est exact, puisque cette forme trie
/// dans l'ordre chronologique, et cela évite d'avoir à reconstruire un instant
/// depuis un nom de fichier.
///
/// `None` — donc aucune suppression par âge — dans tous les cas douteux : âge
/// nul ou négatif (réglage absurde, qui effacerait tout), soustraction qui
/// déborde, ou instant si extrême que sa forme compacte n'a pas la longueur
/// canonique (horloge système déréglée à des millénaires).
fn cutoff_timestamp(now_ms: i64, max_age_ms: i64) -> Option<String> {
    if max_age_ms <= 0 {
        return None;
    }
    let limite = compact_utc(now_ms.checked_sub(max_age_ms)?);
    if is_compact_utc(&limite) {
        Some(limite)
    } else {
        None
    }
}

/// `true` si `s` a exactement la forme `AAAAMMJJThhmmssZ`.
fn is_compact_utc(s: &str) -> bool {
    let o = s.as_bytes();
    o.len() == 16
        && o[8] == b'T'
        && o[15] == b'Z'
        && o[..8].iter().all(u8::is_ascii_digit)
        && o[9..15].iter().all(u8::is_ascii_digit)
}

/// Analyse un entier décimal sans signe, sans zéro de tête, sans signe.
fn parse_u32_strict(s: &str) -> Option<u32> {
    if s.is_empty() || !s.bytes().all(|o| o.is_ascii_digit()) {
        return None;
    }
    if s.len() > 1 && s.starts_with('0') {
        return None;
    }
    s.parse().ok()
}

/// Comme [`parse_u32_strict`], mais refuse zéro : voir [`BackupName::parse`].
fn non_zero_rank(s: &str) -> Option<u32> {
    match parse_u32_strict(s)? {
        0 => None,
        n => Some(n),
    }
}

/// Formate un instant Unix (en millisecondes) en `AAAAMMJJThhmmssZ`.
///
/// Algorithme civil de Howard Hinnant (domaine public), arithmétique en `i128`
/// pour qu'aucune valeur de `i64` ne fasse déborder les calculs
/// intermédiaires : les extrêmes ne doivent produire aucune panique, pas une
/// date exacte. Ce module ne lit jamais l'horloge — `unix_ms` vient toujours
/// de l'appelant.
fn compact_utc(unix_ms: i64) -> String {
    let unix_ms = i128::from(unix_ms);
    let secondes = unix_ms.div_euclid(1000);
    let jours = secondes.div_euclid(86_400);
    let reste = secondes.rem_euclid(86_400);

    let heure = reste / 3_600;
    let minute = (reste % 3_600) / 60;
    let seconde = reste % 60;

    let z = jours + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 }.div_euclid(146_097);
    let doe = (z - era * 146_097) as u128; // [0, 146096]
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let annee = yoe as i128 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let jour = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let mois = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    let annee = (annee + i128::from(mois <= 2)).clamp(i128::from(i64::MIN), i128::from(i64::MAX));

    format!("{annee:04}{mois:02}{jour:02}T{heure:02}{minute:02}{seconde:02}Z")
}

// ---------------------------------------------------------------------------
// Exécution sur le système de fichiers — fonctionnalité `fs` uniquement
//
// Tout ce qui précède est du calcul pur. Ce qui suit est la seule partie de
// `sidvault-core` qui touche un fichier, et elle est absente du crate par
// défaut : voir l'en-tête de ce module.
// ---------------------------------------------------------------------------

#[cfg(feature = "fs")]
use std::io::Write;
#[cfg(feature = "fs")]
use std::path::{Path, PathBuf};

#[cfg(feature = "fs")]
use crate::vault::header::Header;
#[cfg(feature = "fs")]
use crate::vault::LockedVault;

/// Ce qu'une purge a fait. Ne porte aucun secret : trois compteurs et un
/// indicateur.
#[cfg(feature = "fs")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PruneOutcome {
    /// Nombre de fichiers vus dans le répertoire, motif reconnu ou non.
    pub examined: usize,
    /// Sauvegardes effectivement supprimées.
    pub deleted: usize,
    /// Suppressions tentées et refusées par le système — un fichier
    /// verrouillé par un antivirus, par exemple. Jamais une erreur pour
    /// l'appelant.
    pub failed: usize,
    /// La purge a refusé d'agir parce que le coffre courant est absent ou
    /// illisible.
    pub refused_vault_unreadable: bool,
}

/// Copie le coffre courant dans `backups_dir`, sous un nom horodaté.
///
/// À appeler **avant** que le fichier neuf ne prenne la place de l'ancien : une
/// coupure entre la copie et le remplacement ne laisse qu'une copie redondante,
/// l'ordre inverse laisserait une fenêtre sans aucune sauvegarde de l'état
/// précédent (`docs/j2a-spec.md` §2.3).
///
/// Rend le chemin écrit. Meilleur effort du point de vue de l'appelant : c'est
/// à lui de ne jamais faire échouer une écriture de coffre sur cette erreur.
#[cfg(feature = "fs")]
pub fn write_backup(
    vault_path: &Path,
    backups_dir: &Path,
    now_ms: i64,
) -> std::io::Result<PathBuf> {
    std::fs::create_dir_all(backups_dir)?;
    let ancien = std::fs::read(vault_path)?;

    // La génération n'est qu'un confort de lecture : un en-tête illisible ne
    // doit pas empêcher la sauvegarde, seulement priver son nom de cet indice.
    let generation = Header::decode(&ancien).map(|h| h.generation).unwrap_or(0);
    let base = BackupName::for_instant(now_ms, generation);

    // Ne jamais écraser une sauvegarde déjà présente à la même seconde et à la
    // même génération : très improbable en usage interactif, mais un nom de
    // sauvegarde ne doit jamais faire disparaître un autre en silence.
    let mut dest = backups_dir.join(base.file_name());
    let mut rang = 1u32;
    while dest.exists() {
        dest = backups_dir.join(base.with_rank(rang).file_name());
        rang = rang.checked_add(1).ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                "trop de sauvegardes homonymes dans ce répertoire",
            )
        })?;
    }

    // Écriture atomique, par cohérence avec la garantie générale du projet
    // (fichier temporaire → fsync → renommage, `docs/design.md` §4.6) :
    // une coupure pendant l'écriture ne doit jamais laisser une sauvegarde
    // tronquée sous son nom final. Le nom temporaire porte le même suffixe
    // que `dest`, dans le même répertoire, pour que le renommage reste sur
    // le même volume — condition requise pour qu'il soit atomique.
    let tmp = backups_dir.join(format!(
        "{}.tmp",
        dest.file_name().unwrap().to_string_lossy()
    ));
    let ecriture = (|| -> std::io::Result<()> {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)?;
        f.write_all(&ancien)?;
        f.sync_all()
    })();
    if let Err(e) = ecriture {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    std::fs::rename(&tmp, &dest)?;
    Ok(dest)
}

/// Supprime les sauvegardes que `policy` ne retient plus.
///
/// À appeler **après** que le fichier neuf est en place, jamais avant. Ne rend
/// jamais d'erreur : un échec de ménage ne doit pas remonter comme un échec
/// d'enregistrement.
///
/// Deux refus d'agir, tous deux délibérés :
///
/// - le coffre courant est absent, illisible, ou n'est pas un coffre
///   structurellement complet ([`LockedVault::parse`], qui n'exige aucun
///   facteur de déverrouillage) : les sauvegardes sont alors tout ce qui
///   reste, et rien n'est supprimé ;
/// - le répertoire des sauvegardes n'est pas lisible : rien n'est supprimé.
#[cfg(feature = "fs")]
pub fn prune_backups(
    vault_path: &Path,
    backups_dir: &Path,
    now_ms: i64,
    policy: RetentionPolicy,
) -> PruneOutcome {
    let mut issue = PruneOutcome::default();

    // Garde-fou : ne rien détruire tant que le coffre courant n'est pas lui-même
    // lisible. C'est le cas où les sauvegardes sont la seule copie intacte.
    let Ok(octets) = std::fs::read(vault_path) else {
        issue.refused_vault_unreadable = true;
        return issue;
    };
    if LockedVault::parse(&octets).is_err() {
        issue.refused_vault_unreadable = true;
        return issue;
    }
    drop(octets);

    let Ok(entrees) = std::fs::read_dir(backups_dir) else {
        return issue;
    };
    let mut noms: Vec<String> = Vec::new();
    for entree in entrees.flatten() {
        // Un répertoire dont le nom imiterait le motif ne doit pas même être
        // tenté : la purge ne supprime que des fichiers ordinaires.
        if entree.file_type().is_ok_and(|t| t.is_file()) {
            if let Some(nom) = entree.file_name().to_str() {
                noms.push(nom.to_owned());
            }
        }
    }
    issue.examined = noms.len();

    for nom in plan_pruning(&noms, now_ms, policy) {
        match std::fs::remove_file(backups_dir.join(&nom)) {
            Ok(()) => issue.deleted += 1,
            // Meilleur effort : un échec est compté, jamais propagé.
            Err(_) => issue.failed += 1,
        }
    }
    issue
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 2026-08-18T10:15:30Z, vérifié indépendamment.
    const T0: i64 = 1_787_048_130_000;
    const JOUR_MS: i64 = 86_400_000;

    fn nom(unix_ms: i64, generation: u32) -> String {
        BackupName::for_instant(unix_ms, generation).file_name()
    }

    #[test]
    fn un_nom_se_construit_puis_se_reanalyse_a_l_identique() {
        let n = BackupName::for_instant(T0, 42);
        assert_eq!(n.file_name(), "vault-20260818T101530Z-g42.svault");
        let relu = BackupName::parse(&n.file_name()).expect("le nom doit se réanalyser");
        assert_eq!(relu, n);
        assert_eq!(relu.timestamp(), "20260818T101530Z");
        assert_eq!(relu.generation(), 42);
        assert_eq!(relu.rank(), 0);

        let avec_rang = n.with_rank(3);
        assert_eq!(avec_rang.file_name(), "vault-20260818T101530Z-g42-3.svault");
        assert_eq!(BackupName::parse(&avec_rang.file_name()), Some(avec_rang));
    }

    #[test]
    fn seuls_les_noms_du_motif_exact_sont_reconnus() {
        for etranger in [
            "notes.txt",
            "vault.svault",
            "vault-20260818T101530Z-g1.svault.bak",
            "vault-20260818T101530Z.svault",
            "vault-20260818T101530Z-1.svault",
            "vault-20260818T101530Z-g.svault",
            "vault-20260818T101530Z-gx.svault",
            "vault-20260818T101530Z-g-1.svault",
            "vault-20260818T101530Z-g01.svault",
            "vault-20260818T101530Z-g1-0.svault",
            "vault-20260818T101530Z-g1-.svault",
            "vault-20260818t101530Z-g1.svault",
            "vault-20260818T101530-g1.svault",
            "vault-2026081T101530Z-g1.svault",
            "vault-20260818T10153Z-g1.svault",
            "vault--g1.svault",
            "vault-20260818T101530Z-g4294967296.svault",
            "VAULT-20260818T101530Z-g1.svault",
            "vault-20260818T101530Z-g1.SVAULT",
            "sauvegarde-importante.svault",
            "vault.svault.conflict-20260818T101530Z",
            "vault.svault.tmp.aabbccdd",
        ] {
            assert!(
                BackupName::parse(etranger).is_none(),
                "nom accepté à tort : {etranger}"
            );
        }
    }

    #[test]
    fn le_tri_est_chronologique_et_numerique_sur_la_generation() {
        let mut noms: Vec<BackupName> = ["9", "10", "2"]
            .iter()
            .map(|g| BackupName::parse(&format!("vault-20260818T101530Z-g{g}.svault")).unwrap())
            .collect();
        noms.sort_by(|a, b| a.sort_key().cmp(&b.sort_key()));
        let generations: Vec<u32> = noms.iter().map(BackupName::generation).collect();
        assert_eq!(generations, vec![2, 9, 10], "g10 doit suivre g9");
    }

    #[test]
    fn la_borne_de_comptage_ne_garde_que_les_plus_recentes() {
        let noms: Vec<String> = (0..25).map(|i| nom(T0 + i * 1_000, i as u32)).collect();
        let a_supprimer = plan_pruning(&noms, T0 + 25_000, RetentionPolicy::by_count(10));
        assert_eq!(a_supprimer.len(), 15);
        // Les quinze plus anciennes, et exactement elles.
        for ancien in &noms[..15] {
            assert!(a_supprimer.contains(ancien), "{ancien} devait partir");
        }
        for recent in &noms[15..] {
            assert!(!a_supprimer.contains(recent), "{recent} devait rester");
        }
    }

    #[test]
    fn la_plus_recente_survit_a_toutes_les_politiques() {
        let noms: Vec<String> = (0..5).map(|i| nom(T0 + i * 1_000, i as u32)).collect();
        let derniere = noms.last().unwrap();

        for politique in [
            RetentionPolicy::by_count(0),
            RetentionPolicy::by_count(1),
            RetentionPolicy {
                max_count: 0,
                max_age_ms: Some(1),
            },
            RetentionPolicy::DEFAULT,
        ] {
            let a_supprimer = plan_pruning(&noms, T0 + 10 * 365 * JOUR_MS, politique);
            assert!(
                !a_supprimer.contains(derniere),
                "la plus récente a été condamnée par {politique:?}"
            );
        }
    }

    #[test]
    fn une_seule_sauvegarde_n_est_jamais_supprimee() {
        let noms = vec![nom(T0 - 10 * 365 * JOUR_MS, 1)];
        assert!(plan_pruning(&noms, T0, RetentionPolicy::DEFAULT).is_empty());
    }

    #[test]
    fn la_borne_d_age_ferme_la_fenetre_qu_un_compte_seul_laisse_ouverte() {
        // Cinq sauvegardes espacées d'un an : la borne de comptage (dix) ne
        // mord pas, l'exposition durerait cinq ans sans borne d'âge.
        let an = 365 * JOUR_MS;
        let noms: Vec<String> = (0..5).map(|i| nom(T0 - (4 - i) * an, i as u32)).collect();
        let a_supprimer = plan_pruning(&noms, T0, RetentionPolicy::DEFAULT);
        assert_eq!(a_supprimer.len(), 4, "seule la plus récente devait rester");
        assert!(!a_supprimer.contains(noms.last().unwrap()));
    }

    #[test]
    fn une_borne_d_age_absurde_ne_declenche_aucune_suppression_par_age() {
        let noms: Vec<String> = (0..4).map(|i| nom(T0 + i * 1_000, i as u32)).collect();
        for age in [Some(0), Some(-1), None] {
            let politique = RetentionPolicy {
                max_count: 100,
                max_age_ms: age,
            };
            assert!(
                plan_pruning(&noms, T0 + 10_000, politique).is_empty(),
                "âge {age:?} a supprimé quelque chose"
            );
        }
    }

    #[test]
    fn une_sauvegarde_datee_du_futur_n_est_pas_supprimee_par_age() {
        // Horloge reculée entre deux écritures : l'âge calculé est négatif,
        // ce qui ne doit jamais valoir « trop vieille ».
        let noms = vec![nom(T0 + 10 * 365 * JOUR_MS, 2), nom(T0, 1)];
        let a_supprimer = plan_pruning(&noms, T0, RetentionPolicy::DEFAULT);
        assert!(a_supprimer.is_empty(), "supprimé : {a_supprimer:?}");
    }

    #[test]
    fn les_fichiers_etrangers_ne_sont_jamais_condamnes() {
        let mut noms: Vec<String> = (0..20).map(|i| nom(T0 + i * 1_000, i as u32)).collect();
        noms.push("mes-notes-de-recuperation.txt".to_owned());
        noms.push("vault-de-secours.svault".to_owned());
        noms.push("vault.svault".to_owned());

        let a_supprimer = plan_pruning(&noms, T0 + 30_000, RetentionPolicy::by_count(5));
        assert_eq!(a_supprimer.len(), 15);
        for etranger in [
            "mes-notes-de-recuperation.txt",
            "vault-de-secours.svault",
            "vault.svault",
        ] {
            assert!(
                !a_supprimer.contains(&etranger.to_owned()),
                "{etranger} a été condamné"
            );
        }
    }

    #[test]
    fn le_plan_ne_rend_que_des_noms_recus_a_l_identique() {
        let noms: Vec<String> = (0..15).map(|i| nom(T0 + i * 1_000, i as u32)).collect();
        for condamne in plan_pruning(&noms, T0, RetentionPolicy::by_count(3)) {
            assert!(noms.contains(&condamne), "nom inventé : {condamne}");
        }
    }

    #[test]
    fn l_horodatage_compact_est_celui_attendu_et_ne_panique_jamais() {
        assert_eq!(compact_utc(0), "19700101T000000Z");
        assert_eq!(compact_utc(T0), "20260818T101530Z");
        // Aucune panique aux extrêmes, et aucune forme canonique non plus :
        // la borne d'âge s'y désactive au lieu de comparer n'importe quoi.
        for extreme in [i64::MIN, i64::MAX] {
            let s = compact_utc(extreme);
            assert!(!is_compact_utc(&s), "forme canonique inattendue : {s}");
        }
        assert_eq!(cutoff_timestamp(i64::MIN, DEFAULT_MAX_AGE_MS), None);
    }

    #[test]
    fn le_tri_lexicographique_des_horodatages_suit_le_temps() {
        let mut horodatages: Vec<String> =
            (0..50).map(|i| compact_utc(T0 + i * 3_700_000)).collect();
        let chronologiques = horodatages.clone();
        horodatages.sort();
        assert_eq!(horodatages, chronologiques);
    }

    #[test]
    fn la_politique_par_defaut_est_celle_annoncee() {
        assert_eq!(RetentionPolicy::default(), RetentionPolicy::DEFAULT);
        assert_eq!(RetentionPolicy::DEFAULT.max_count, 10);
        assert_eq!(RetentionPolicy::DEFAULT.max_age_ms, Some(90 * JOUR_MS));
    }
}
