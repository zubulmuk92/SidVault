//! `sidvault import --format <format> <fichier>` — migration depuis un autre
//! gestionnaire de mots de passe.
//!
//! Sans cette commande, migrer signifie recopier chaque entrée à la main —
//! en pratique, personne ne va au bout, et l'ancien gestionnaire reste
//! celui qui fait autorité (`docs/design.md` §10). Cette commande est donc
//! découpée comme le reste du CLI : tout ce qui compte — analyse du
//! fichier, détection des doublons, décision d'appliquer ou non — vit ici,
//! testable sans terminal ; seule la lecture du fichier et l'affichage
//! restent dans `src/bin/sidvault.rs`.
//!
//! ## Sécurité du fichier source
//!
//! Le fichier importé est un export en clair : mots de passe, secrets TOTP,
//! notes, tout y est lisible sans déverrouiller quoi que ce soit. Cette
//! commande ne l'écrit jamais dans un journal ni ne l'affiche en écho ; elle
//! ne fait que le lire. La suppression de ce fichier après import reste la
//! responsabilité de l'utilisateur (voir `src/bin/sidvault.rs`), qui reste
//! aussi seul à savoir s'il en existe une copie ailleurs (téléchargements,
//! synchronisation cloud).

use std::collections::HashMap;

use serde::Deserialize;
use sidvault_core::model::{EntryId, EntryKind, EntryMeta, EntrySecret, TotpConfig};
use sidvault_core::rng::Rng;
use sidvault_core::UnlockedVault;

use crate::entry_input::parse_totp_field;
use crate::errors::CliError;

/// Format d'export reconnu par `import`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportFormat {
    /// Export JSON non chiffré de Bitwarden (`items[]`, `folders[]`).
    Bitwarden,
    /// Export CSV de 1Password (colonnes `Title,Url,Username,Password,OTPAuth,Notes`).
    OnePassword,
    /// Export CSV tel qu'écrit par KeePassXC
    /// (`Group,Title,Username,Password,URL,Notes`, `TOTP` toléré en plus).
    KeePass,
    /// Export CSV des mots de passe de Chrome ou Edge
    /// (`name,url,username,password`).
    Chrome,
    /// CSV quelconque, colonnes fournies par `--colonnes`.
    Generic,
}

/// Mapping de colonnes pour [`ImportFormat::Generic`].
///
/// `titre` et `mot-de-passe` sont obligatoires ; les autres champs sont
/// facultatifs et absents s'ils ne sont pas mappés.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenericColumns {
    /// Nom de la colonne source pour le titre.
    pub title: String,
    /// Nom de la colonne source pour le nom d'utilisateur.
    pub username: Option<String>,
    /// Nom de la colonne source pour le mot de passe.
    pub password: String,
    /// Nom de la colonne source pour l'URL.
    pub url: Option<String>,
    /// Nom de la colonne source pour la note.
    pub note: Option<String>,
    /// Nom de la colonne source pour le secret TOTP (Base32 ou `otpauth://`).
    pub totp: Option<String>,
    /// Nom de la colonne source pour le dossier.
    pub folder: Option<String>,
}

/// Analyse la valeur de `--colonnes`, de la forme
/// `titre=Title,mot-de-passe=Password,url=Url,...`.
///
/// Clés reconnues : `titre`, `mot-de-passe` (toutes deux obligatoires),
/// `utilisateur`, `url`, `note`, `totp`, `dossier`. Une clé répétée retient
/// sa dernière valeur ; une clé inconnue est une erreur immédiate, pour
/// attraper une faute de frappe plutôt que l'ignorer en silence.
pub fn parse_column_mapping(spec: &str) -> Result<GenericColumns, CliError> {
    let mut title = None;
    let mut username = None;
    let mut password = None;
    let mut url = None;
    let mut note = None;
    let mut totp = None;
    let mut folder = None;

    for paire in spec.split(',') {
        let paire = paire.trim();
        if paire.is_empty() {
            continue;
        }
        let (cle, valeur) = paire.split_once('=').ok_or_else(|| {
            CliError::InvalidColumnMapping(format!(
                "« {paire} » n'est pas de la forme champ=NomDeColonne"
            ))
        })?;
        let valeur = valeur.trim();
        if valeur.is_empty() {
            return Err(CliError::InvalidColumnMapping(format!(
                "la colonne associée à « {cle} » est vide"
            )));
        }
        match cle.trim() {
            "titre" => title = Some(valeur.to_owned()),
            "utilisateur" => username = Some(valeur.to_owned()),
            "mot-de-passe" => password = Some(valeur.to_owned()),
            "url" => url = Some(valeur.to_owned()),
            "note" => note = Some(valeur.to_owned()),
            "totp" => totp = Some(valeur.to_owned()),
            "dossier" => folder = Some(valeur.to_owned()),
            autre => {
                return Err(CliError::InvalidColumnMapping(format!(
                    "champ inconnu « {autre} » (attendus : titre, mot-de-passe, utilisateur, \
                     url, note, totp, dossier)"
                )))
            }
        }
    }

    Ok(GenericColumns {
        title: title.ok_or_else(|| {
            CliError::InvalidColumnMapping("le champ « titre » est obligatoire".to_owned())
        })?,
        username,
        password: password.ok_or_else(|| {
            CliError::InvalidColumnMapping("le champ « mot-de-passe » est obligatoire".to_owned())
        })?,
        url,
        note,
        totp,
        folder,
    })
}

/// Une ligne rejetée à l'analyse, avec de quoi la retrouver et comprendre
/// pourquoi.
///
/// Ne jamais faire disparaître une ligne en silence : c'est ce qui, sinon,
/// ferait croire à l'utilisateur qu'une migration est complète alors qu'elle
/// a perdu des entrées en route.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DroppedRow {
    /// Où se trouve la ligne dans le fichier source (`"ligne 4"` pour un
    /// CSV, `"élément nº 4"` pour le JSON Bitwarden).
    pub location: String,
    /// Raison du rejet, en français, compréhensible sans connaître le
    /// format source.
    pub reason: String,
}

/// Une entrée déjà validée, prête à devenir une entrée de coffre.
///
/// Jamais affichée ni journalée telle quelle par la couche interactive :
/// elle porte un mot de passe en clair.
#[derive(Debug, Clone)]
pub struct ImportRecord {
    /// Titre affiché.
    pub title: String,
    /// Nom d'utilisateur, absent si non renseigné dans la source.
    pub username: Option<String>,
    /// Mot de passe en clair. Toujours présent : une ligne sans mot de
    /// passe est rejetée avant de devenir un `ImportRecord`.
    pub password: String,
    /// URLs associées (au plus une, la plupart des formats sources n'en
    /// portant qu'une par entrée).
    pub urls: Vec<String>,
    /// Note libre.
    pub note: Option<String>,
    /// Dossier de rangement.
    pub folder: Option<String>,
    /// Générateur TOTP déjà décodé, s'il y en avait un et qu'il était
    /// valide.
    pub totp: Option<TotpConfig>,
}

/// Résultat de l'analyse d'un fichier source : ce qui est importable, et ce
/// qui a été rejeté et pourquoi.
#[derive(Debug, Clone)]
pub struct ParsedImport {
    /// Lignes valides, prêtes à être planifiées.
    pub records: Vec<ImportRecord>,
    /// Lignes rejetées, dans l'ordre du fichier source.
    pub dropped: Vec<DroppedRow>,
}

/// Retire un BOM UTF-8 initial (`EF BB BF`), que Chrome et Excel écrivent
/// tous deux et qui, laissé en place, se colle au nom de la première colonne
/// et casse toute recherche de colonne par nom.
fn strip_bom(bytes: &[u8]) -> &[u8] {
    bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes)
}

/// Champs bruts d'une ligne source, avant validation — un simple
/// regroupement des paramètres de [`finalize_record`], pour rester sous la
/// limite d'arité que `clippy` impose aux fonctions.
#[derive(Debug, Clone, Copy, Default)]
struct RawFields<'a> {
    title: Option<&'a str>,
    username: Option<&'a str>,
    password: Option<&'a str>,
    url: Option<&'a str>,
    note: Option<&'a str>,
    folder: Option<&'a str>,
    totp_raw: Option<&'a str>,
}

/// Construit un `ImportRecord` à partir de champs déjà extraits, ou rejette
/// la ligne avec une raison précise.
///
/// Partagé par tous les formats : c'est la seule fonction qui décide « titre
/// manquant », « aucun mot de passe » ou « secret TOTP invalide », pour que
/// les cinq analyseurs ne puissent pas diverger sur ces trois messages.
fn finalize_record(location: &str, fields: RawFields<'_>) -> Result<ImportRecord, DroppedRow> {
    let rejet = |reason: &str| DroppedRow {
        location: location.to_owned(),
        reason: reason.to_owned(),
    };

    let title = fields
        .title
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| rejet("titre manquant"))?;

    let password = fields
        .password
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| rejet("aucun mot de passe"))?;

    let totp = match fields.totp_raw.map(str::trim).filter(|s| !s.is_empty()) {
        None => None,
        Some(raw) => Some(parse_totp_field(raw).map_err(|_| rejet("secret TOTP invalide"))?),
    };

    let clean = |s: Option<&str>| {
        s.map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
    };

    Ok(ImportRecord {
        title,
        username: clean(fields.username),
        password,
        urls: clean(fields.url).into_iter().collect(),
        note: clean(fields.note),
        folder: clean(fields.folder),
        totp,
    })
}

// --- CSV : infrastructure commune ------------------------------------------

/// Construit un lecteur CSV sur des octets déjà purgés de leur BOM éventuel.
fn csv_reader(bytes: &[u8]) -> csv::Reader<&[u8]> {
    csv::ReaderBuilder::new()
        .has_headers(true)
        .flexible(true)
        .from_reader(strip_bom(bytes))
}

/// Position d'une colonne dans l'en-tête, recherchée insensible à la casse
/// parmi plusieurs noms possibles (le premier trouvé l'emporte).
fn find_column(headers: &csv::StringRecord, names: &[&str]) -> Option<usize> {
    names.iter().find_map(|voulu| {
        headers
            .iter()
            .position(|h| h.trim().eq_ignore_ascii_case(voulu))
    })
}

/// Emplacement lisible d'un enregistrement CSV : sa ligne dans le fichier
/// source si `csv` a pu la déterminer (elle tient compte des sauts de ligne
/// à l'intérieur d'un champ entre guillemets), sinon son rang parmi les
/// lignes de données.
fn csv_location(record: &csv::StringRecord, rang: usize) -> String {
    match record.position() {
        Some(pos) => format!("ligne {}", pos.line()),
        None => format!("ligne de données nº {rang}"),
    }
}

fn get(record: &csv::StringRecord, idx: Option<usize>) -> Option<&str> {
    idx.and_then(|i| record.get(i))
}

/// Résout une colonne obligatoire du mapping `--colonnes` : une colonne
/// nommée par l'utilisateur mais absente de l'en-tête réel est une erreur
/// immédiate, pas une entrée qui manquerait silencieusement ce champ partout.
fn resolve_column(headers: &csv::StringRecord, name: &str) -> Result<usize, CliError> {
    headers
        .iter()
        .position(|h| h.trim().eq_ignore_ascii_case(name))
        .ok_or_else(|| {
            CliError::InvalidColumnMapping(format!(
                "colonne « {name} » introuvable dans l'en-tête du fichier"
            ))
        })
}

/// Comme [`resolve_column`], pour un champ facultatif du mapping : absent du
/// mapping, il reste absent du résultat ; présent dans le mapping mais
/// introuvable dans le fichier, c'est toujours une erreur.
fn resolve_optional_column(
    headers: &csv::StringRecord,
    name: &Option<String>,
) -> Result<Option<usize>, CliError> {
    name.as_deref()
        .map(|n| resolve_column(headers, n))
        .transpose()
}

// --- Bitwarden --------------------------------------------------------------

#[derive(Deserialize)]
struct BitwardenExport {
    #[serde(default)]
    folders: Vec<BitwardenFolder>,
    #[serde(default)]
    items: Vec<BitwardenItem>,
}

#[derive(Deserialize)]
struct BitwardenFolder {
    id: String,
    name: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BitwardenItem {
    #[serde(default)]
    folder_id: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    notes: Option<String>,
    #[serde(default)]
    login: Option<BitwardenLogin>,
}

#[derive(Deserialize)]
struct BitwardenLogin {
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    totp: Option<String>,
    #[serde(default)]
    uris: Vec<BitwardenUri>,
}

#[derive(Deserialize)]
struct BitwardenUri {
    #[serde(default)]
    uri: Option<String>,
}

/// Analyse un export JSON Bitwarden (non chiffré).
///
/// Seuls les éléments portant un bloc `login` sont considérés — les cartes,
/// identités et notes sécurisées de Bitwarden n'ont pas d'équivalent dans le
/// modèle d'entrée de SidVault (`docs/design.md` §10 ne demande que la
/// migration des identifiants) et sont rejetés avec une raison explicite
/// plutôt que d'être silencieusement ignorés.
pub fn parse_bitwarden(bytes: &[u8]) -> Result<ParsedImport, CliError> {
    let export: BitwardenExport = serde_json::from_slice(strip_bom(bytes))
        .map_err(|e| CliError::ImportUnreadable(format!("JSON Bitwarden illisible : {e}")))?;

    let noms_dossiers: HashMap<String, String> =
        export.folders.into_iter().map(|f| (f.id, f.name)).collect();

    let mut records = Vec::new();
    let mut dropped = Vec::new();

    for (idx, item) in export.items.into_iter().enumerate() {
        let location = format!("élément nº {}", idx + 1);
        let Some(login) = item.login else {
            dropped.push(DroppedRow {
                location,
                reason: "pas une entrée d'identifiant (aucun bloc « login »)".to_owned(),
            });
            continue;
        };

        let url = login.uris.into_iter().find_map(|u| u.uri);
        let folder = item
            .folder_id
            .and_then(|id| noms_dossiers.get(&id).cloned());

        match finalize_record(
            &location,
            RawFields {
                title: item.name.as_deref(),
                username: login.username.as_deref(),
                password: login.password.as_deref(),
                url: url.as_deref(),
                note: item.notes.as_deref(),
                folder: folder.as_deref(),
                totp_raw: login.totp.as_deref(),
            },
        ) {
            Ok(record) => records.push(record),
            Err(drop) => dropped.push(drop),
        }
    }

    Ok(ParsedImport { records, dropped })
}

// --- 1Password CSV -----------------------------------------------------------

/// Analyse un export CSV 1Password.
///
/// **Forme supposée, non vérifiée sur un export réel** (voir le rapport de
/// cette tâche) : colonnes `Title,Url,Username,Password,OTPAuth,Notes`,
/// insensibles à la casse, `Website` toléré comme alias de `Url` et `TOTP`
/// comme alias de `OTPAuth` — 1Password a fait évoluer ses formats
/// d'export plusieurs fois (1PIF, 1PUX, CSV) et documente peu ses noms de
/// colonnes CSV exacts.
pub fn parse_1password_csv(bytes: &[u8]) -> Result<ParsedImport, CliError> {
    let mut reader = csv_reader(bytes);
    let headers = reader
        .headers()
        .map_err(|e| CliError::ImportUnreadable(format!("en-tête CSV illisible : {e}")))?
        .clone();

    let i_title = find_column(&headers, &["Title"]);
    let i_url = find_column(&headers, &["Url", "Website"]);
    let i_user = find_column(&headers, &["Username"]);
    let i_pass = find_column(&headers, &["Password"]);
    let i_totp = find_column(&headers, &["OTPAuth", "TOTP"]);
    let i_notes = find_column(&headers, &["Notes"]);

    if i_title.is_none() || i_pass.is_none() {
        return Err(CliError::ImportUnreadable(
            "colonnes attendues absentes : Title et Password sont obligatoires".to_owned(),
        ));
    }

    let mut records = Vec::new();
    let mut dropped = Vec::new();
    for (rang, resultat) in reader.records().enumerate() {
        let record = match resultat {
            Ok(r) => r,
            Err(e) => {
                dropped.push(DroppedRow {
                    location: format!("ligne de données nº {}", rang + 1),
                    reason: format!("ligne CSV illisible : {e}"),
                });
                continue;
            }
        };
        let location = csv_location(&record, rang + 1);
        match finalize_record(
            &location,
            RawFields {
                title: get(&record, i_title),
                username: get(&record, i_user),
                password: get(&record, i_pass),
                url: get(&record, i_url),
                note: get(&record, i_notes),
                totp_raw: get(&record, i_totp),
                ..Default::default()
            },
        ) {
            Ok(rec) => records.push(rec),
            Err(drop) => dropped.push(drop),
        }
    }

    Ok(ParsedImport { records, dropped })
}

// --- KeePass (KeePassXC) CSV --------------------------------------------------

/// Analyse un export CSV tel qu'écrit par KeePassXC : colonnes
/// `Group,Title,Username,Password,URL,Notes`. Une colonne `TOTP`
/// supplémentaire, que les versions récentes de KeePassXC ajoutent quand au
/// moins une entrée porte un générateur, est reconnue si présente.
pub fn parse_keepass_csv(bytes: &[u8]) -> Result<ParsedImport, CliError> {
    let mut reader = csv_reader(bytes);
    let headers = reader
        .headers()
        .map_err(|e| CliError::ImportUnreadable(format!("en-tête CSV illisible : {e}")))?
        .clone();

    let i_group = find_column(&headers, &["Group"]);
    let i_title = find_column(&headers, &["Title"]);
    let i_user = find_column(&headers, &["Username"]);
    let i_pass = find_column(&headers, &["Password"]);
    let i_url = find_column(&headers, &["URL"]);
    let i_notes = find_column(&headers, &["Notes"]);
    let i_totp = find_column(&headers, &["TOTP"]);

    if i_title.is_none() || i_pass.is_none() {
        return Err(CliError::ImportUnreadable(
            "colonnes attendues absentes : Title et Password sont obligatoires".to_owned(),
        ));
    }

    let mut records = Vec::new();
    let mut dropped = Vec::new();
    for (rang, resultat) in reader.records().enumerate() {
        let record = match resultat {
            Ok(r) => r,
            Err(e) => {
                dropped.push(DroppedRow {
                    location: format!("ligne de données nº {}", rang + 1),
                    reason: format!("ligne CSV illisible : {e}"),
                });
                continue;
            }
        };
        let location = csv_location(&record, rang + 1);
        match finalize_record(
            &location,
            RawFields {
                title: get(&record, i_title),
                username: get(&record, i_user),
                password: get(&record, i_pass),
                url: get(&record, i_url),
                note: get(&record, i_notes),
                folder: get(&record, i_group),
                totp_raw: get(&record, i_totp),
            },
        ) {
            Ok(rec) => records.push(rec),
            Err(drop) => dropped.push(drop),
        }
    }

    Ok(ParsedImport { records, dropped })
}

// --- Chrome / Edge CSV --------------------------------------------------------

/// Analyse un export CSV de mots de passe Chrome ou Edge : colonnes
/// `name,url,username,password`. Chrome ne connaît pas les générateurs TOTP,
/// mais une colonne `totp` supplémentaire est reconnue si un outil tiers
/// l'a ajoutée au fichier avant l'import.
pub fn parse_chrome_csv(bytes: &[u8]) -> Result<ParsedImport, CliError> {
    let mut reader = csv_reader(bytes);
    let headers = reader
        .headers()
        .map_err(|e| CliError::ImportUnreadable(format!("en-tête CSV illisible : {e}")))?
        .clone();

    let i_name = find_column(&headers, &["name"]);
    let i_url = find_column(&headers, &["url"]);
    let i_user = find_column(&headers, &["username"]);
    let i_pass = find_column(&headers, &["password"]);
    let i_totp = find_column(&headers, &["totp"]);

    if i_name.is_none() || i_pass.is_none() {
        return Err(CliError::ImportUnreadable(
            "colonnes attendues absentes : name et password sont obligatoires".to_owned(),
        ));
    }

    let mut records = Vec::new();
    let mut dropped = Vec::new();
    for (rang, resultat) in reader.records().enumerate() {
        let record = match resultat {
            Ok(r) => r,
            Err(e) => {
                dropped.push(DroppedRow {
                    location: format!("ligne de données nº {}", rang + 1),
                    reason: format!("ligne CSV illisible : {e}"),
                });
                continue;
            }
        };
        let location = csv_location(&record, rang + 1);
        match finalize_record(
            &location,
            RawFields {
                title: get(&record, i_name),
                username: get(&record, i_user),
                password: get(&record, i_pass),
                url: get(&record, i_url),
                totp_raw: get(&record, i_totp),
                ..Default::default()
            },
        ) {
            Ok(rec) => records.push(rec),
            Err(drop) => dropped.push(drop),
        }
    }

    Ok(ParsedImport { records, dropped })
}

// --- CSV générique -------------------------------------------------------------

/// Analyse un CSV quelconque selon le mapping de colonnes fourni.
///
/// C'est la voie de secours pour tout gestionnaire non listé explicitement :
/// tant que son export peut être ouvert dans un tableur et que ses colonnes
/// ont un nom, il est importable.
pub fn parse_generic_csv(bytes: &[u8], columns: &GenericColumns) -> Result<ParsedImport, CliError> {
    let mut reader = csv_reader(bytes);
    let headers = reader
        .headers()
        .map_err(|e| CliError::ImportUnreadable(format!("en-tête CSV illisible : {e}")))?
        .clone();

    let i_title = resolve_column(&headers, &columns.title)?;
    let i_pass = resolve_column(&headers, &columns.password)?;
    let i_user = resolve_optional_column(&headers, &columns.username)?;
    let i_url = resolve_optional_column(&headers, &columns.url)?;
    let i_note = resolve_optional_column(&headers, &columns.note)?;
    let i_totp = resolve_optional_column(&headers, &columns.totp)?;
    let i_folder = resolve_optional_column(&headers, &columns.folder)?;

    let mut records = Vec::new();
    let mut dropped = Vec::new();
    for (rang, resultat) in reader.records().enumerate() {
        let record = match resultat {
            Ok(r) => r,
            Err(e) => {
                dropped.push(DroppedRow {
                    location: format!("ligne de données nº {}", rang + 1),
                    reason: format!("ligne CSV illisible : {e}"),
                });
                continue;
            }
        };
        let location = csv_location(&record, rang + 1);
        match finalize_record(
            &location,
            RawFields {
                title: get(&record, Some(i_title)),
                username: get(&record, i_user),
                password: get(&record, Some(i_pass)),
                url: get(&record, i_url),
                note: get(&record, i_note),
                folder: get(&record, i_folder),
                totp_raw: get(&record, i_totp),
            },
        ) {
            Ok(rec) => records.push(rec),
            Err(drop) => dropped.push(drop),
        }
    }

    Ok(ParsedImport { records, dropped })
}

/// Point d'entrée unique : choisit l'analyseur selon `format`.
///
/// `columns` n'est consulté (et obligatoire) que pour
/// [`ImportFormat::Generic`] ; il est ignoré pour tout autre format.
pub fn parse(
    format: ImportFormat,
    bytes: &[u8],
    columns: Option<&GenericColumns>,
) -> Result<ParsedImport, CliError> {
    match format {
        ImportFormat::Bitwarden => parse_bitwarden(bytes),
        ImportFormat::OnePassword => parse_1password_csv(bytes),
        ImportFormat::KeePass => parse_keepass_csv(bytes),
        ImportFormat::Chrome => parse_chrome_csv(bytes),
        ImportFormat::Generic => {
            let columns = columns.ok_or_else(|| {
                CliError::InvalidColumnMapping(
                    "--colonnes est obligatoire avec --format generique".to_owned(),
                )
            })?;
            parse_generic_csv(bytes, columns)
        }
    }
}

// --- Plan et application ------------------------------------------------------

/// Ce qu'importer ferait, avant toute écriture.
#[derive(Debug, Clone)]
pub struct ImportPlan {
    /// Entrées neuves à créer.
    pub to_add: Vec<ImportRecord>,
    /// Entrées qui existent déjà (même titre, même nom d'utilisateur) —
    /// ignorées par défaut, avec l'identifiant de l'entrée existante pour
    /// les remplacer si `--remplacer` est demandé.
    pub duplicates: Vec<(ImportRecord, EntryId)>,
}

/// Compare les enregistrements analysés au contenu actuel du coffre.
///
/// Une entrée du fichier source est un doublon d'une entrée existante quand
/// son titre et son nom d'utilisateur correspondent tous les deux
/// exactement (comparaison sensible à la casse : deux titres qui ne
/// diffèrent que par la casse restent, pour l'instant, deux entrées
/// distinctes plutôt que de risquer une fusion non voulue). Ni l'URL ni le
/// mot de passe n'entrent dans cette comparaison : ce sont précisément les
/// champs qu'une migration a le plus de chances d'avoir fait évoluer.
///
/// **Seules les entrées `Login` existantes peuvent être un doublon.**
/// `record_to_entry` construit toujours une entrée `Login` (un enregistrement
/// importé n'a ni graine ni format de portefeuille) ; sans cette restriction,
/// un titre et un nom d'utilisateur qui coïncideraient par hasard avec ceux
/// d'une entrée `SecureNote` ou `CryptoWallet` existante — l'adresse d'un
/// portefeuille vit dans le même champ `username` qu'un identifiant de
/// connexion — la ferait reclasser en `Login` par `--remplacer`, remplaçant
/// son contenu réel par des champs de connexion sans rapport.
pub fn plan_import(existing: &[EntryMeta], records: Vec<ImportRecord>) -> ImportPlan {
    let mut to_add = Vec::new();
    let mut duplicates = Vec::new();

    for record in records {
        let deja_present = existing.iter().find(|m| {
            m.kind == EntryKind::Login && m.title == record.title && m.username == record.username
        });
        match deja_present {
            Some(m) => duplicates.push((record, m.id)),
            None => to_add.push(record),
        }
    }

    ImportPlan { to_add, duplicates }
}

/// Décompte de ce que l'application d'un [`ImportPlan`] a réellement fait.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ImportSummary {
    /// Entrées neuves créées.
    pub added: usize,
    /// Entrées existantes mises à jour (seulement si `replace` était vrai).
    pub replaced: usize,
    /// Doublons laissés intacts (seulement si `replace` était faux).
    pub skipped_duplicates: usize,
}

fn record_to_entry(
    record: ImportRecord,
    id: EntryId,
    created_at: i64,
    updated_at: i64,
) -> (EntryMeta, EntrySecret) {
    let meta = EntryMeta {
        id,
        kind: EntryKind::Login,
        title: record.title,
        urls: record.urls,
        username: record.username,
        folder: record.folder,
        tags: vec![],
        created_at,
        updated_at,
    };
    let secret = EntrySecret {
        password: Some(record.password),
        note: record.note,
        totp: record.totp,
    };
    (meta, secret)
}

/// Applique un plan au coffre : jamais appelée pour un aperçu (voir
/// `--appliquer` dans `src/bin/sidvault.rs`).
///
/// Les doublons ne sont mis à jour que si `replace` est vrai ; sinon ils
/// sont laissés tels quels et comptés dans
/// [`ImportSummary::skipped_duplicates`] — jamais recréés en double.
pub fn apply_import(
    vault: &mut UnlockedVault,
    plan: ImportPlan,
    replace: bool,
    now_ms: i64,
    rng: &mut impl Rng,
) -> Result<ImportSummary, CliError> {
    let mut summary = ImportSummary::default();

    for record in plan.to_add {
        let id = EntryId::generate(rng);
        let (meta, secret) = record_to_entry(record, id, now_ms, now_ms);
        vault.upsert(meta, &secret, now_ms, rng)?;
        summary.added += 1;
    }

    if replace {
        for (record, id) in plan.duplicates {
            let created_at = vault
                .list()
                .iter()
                .find(|m| m.id == id)
                .map(|m| m.created_at)
                .unwrap_or(now_ms);
            let (meta, secret) = record_to_entry(record, id, created_at, now_ms);
            vault.upsert(meta, &secret, now_ms, rng)?;
            summary.replaced += 1;
        }
    } else {
        summary.skipped_duplicates = plan.duplicates.len();
    }

    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sidvault_core::crypto::kdf::Argon2Params;
    use sidvault_core::rng::TestRng;

    fn params() -> Argon2Params {
        Argon2Params {
            m_kib: 8192,
            t: 1,
            p: 1,
        }
    }

    fn vide(rng: &mut TestRng) -> UnlockedVault {
        UnlockedVault::create(b"mdp maitre de test", &[7u8; 32], params(), 0, rng)
            .unwrap()
            .0
    }

    // --- Bitwarden ---------------------------------------------------------

    const BITWARDEN: &[u8] = include_bytes!("../../tests/fixtures/bitwarden.json");
    const BITWARDEN_BOM: &[u8] = include_bytes!("../../tests/fixtures/bitwarden_bom.json");

    #[test]
    fn bitwarden_bien_forme_produit_les_entrees_attendues() {
        let parsed = parse_bitwarden(BITWARDEN).unwrap();
        assert_eq!(parsed.records.len(), 2, "dropped: {:?}", parsed.dropped);

        let banque = parsed
            .records
            .iter()
            .find(|r| r.title == "Banque Alpha")
            .expect("Banque Alpha attendue");
        assert_eq!(banque.username.as_deref(), Some("chris@exemple.test"));
        assert_eq!(banque.password, "correct-cheval-batterie-agrafe");
        assert_eq!(banque.folder.as_deref(), Some("Finances"));
        assert_eq!(banque.urls, vec!["https://banque-alpha.example".to_owned()]);
        assert!(banque.totp.is_some(), "TOTP otpauth attendu");

        let courriel = parsed
            .records
            .iter()
            .find(|r| r.title == "Courriel")
            .expect("Courriel attendue");
        assert!(courriel.folder.is_none());
        assert!(courriel.totp.is_some(), "TOTP Base32 attendu");
    }

    #[test]
    fn bitwarden_ligne_sans_mot_de_passe_est_rejetee() {
        let parsed = parse_bitwarden(BITWARDEN).unwrap();
        let raison = parsed
            .dropped
            .iter()
            .find(|d| d.reason.contains("mot de passe"))
            .expect("un rejet pour mot de passe manquant attendu");
        assert!(raison.location.starts_with("élément"));
    }

    #[test]
    fn bitwarden_totp_invalide_est_rejete() {
        let parsed = parse_bitwarden(BITWARDEN).unwrap();
        assert!(parsed.dropped.iter().any(|d| d.reason.contains("TOTP")));
    }

    #[test]
    fn bitwarden_avec_bom_est_lu_normalement() {
        let parsed = parse_bitwarden(BITWARDEN_BOM).unwrap();
        assert_eq!(parsed.records.len(), 1, "dropped: {:?}", parsed.dropped);
        assert_eq!(parsed.records[0].title, "Site simple");
    }

    // --- 1Password -----------------------------------------------------------

    const ONEPASSWORD: &[u8] = include_bytes!("../../tests/fixtures/onepassword.csv");
    const ONEPASSWORD_BOM: &[u8] = include_bytes!("../../tests/fixtures/onepassword_bom.csv");

    #[test]
    fn onepassword_bien_forme_et_champ_cite_avec_virgule_et_saut_de_ligne() {
        let parsed = parse_1password_csv(ONEPASSWORD).unwrap();
        let deux = parsed
            .records
            .iter()
            .find(|r| r.title == "Site Deux")
            .expect("Site Deux attendue");
        assert!(deux.note.as_deref().unwrap().contains("virgule"));
        assert!(deux.note.as_deref().unwrap().contains('\n'));
        assert!(deux.totp.is_some());
    }

    #[test]
    fn onepassword_champ_manquant_et_totp_invalide_sont_rejetes() {
        let parsed = parse_1password_csv(ONEPASSWORD).unwrap();
        assert!(parsed
            .dropped
            .iter()
            .any(|d| d.reason.contains("mot de passe")));
        assert!(parsed.dropped.iter().any(|d| d.reason.contains("TOTP")));
        for d in &parsed.dropped {
            assert!(d.location.starts_with("ligne"));
        }
    }

    #[test]
    fn onepassword_avec_bom_reconnait_l_en_tete() {
        let parsed = parse_1password_csv(ONEPASSWORD_BOM).unwrap();
        assert_eq!(parsed.records.len(), 1, "dropped: {:?}", parsed.dropped);
        assert_eq!(parsed.records[0].title, "Site simple");
    }

    // --- KeePass (KeePassXC) ---------------------------------------------------

    const KEEPASS: &[u8] = include_bytes!("../../tests/fixtures/keepass.csv");
    const KEEPASS_BOM: &[u8] = include_bytes!("../../tests/fixtures/keepass_bom.csv");

    #[test]
    fn keepass_bien_forme_recupere_le_groupe_et_le_champ_multiligne() {
        let parsed = parse_keepass_csv(KEEPASS).unwrap();
        let un = parsed
            .records
            .iter()
            .find(|r| r.title == "Site Un")
            .expect("Site Un attendue");
        assert_eq!(un.folder.as_deref(), Some("Personnel"));
        assert!(un.totp.is_some());

        let deux = parsed
            .records
            .iter()
            .find(|r| r.title == "Site Deux")
            .expect("Site Deux attendue");
        assert_eq!(deux.folder.as_deref(), Some("Personnel/Sous-dossier"));
        assert!(deux.note.as_deref().unwrap().contains('\n'));
    }

    #[test]
    fn keepass_champ_manquant_et_totp_invalide_sont_rejetes() {
        let parsed = parse_keepass_csv(KEEPASS).unwrap();
        assert!(parsed
            .dropped
            .iter()
            .any(|d| d.reason.contains("mot de passe")));
        assert!(parsed.dropped.iter().any(|d| d.reason.contains("TOTP")));
    }

    #[test]
    fn keepass_avec_bom_reconnait_l_en_tete() {
        let parsed = parse_keepass_csv(KEEPASS_BOM).unwrap();
        assert_eq!(parsed.records.len(), 1, "dropped: {:?}", parsed.dropped);
    }

    // --- Chrome / Edge -----------------------------------------------------

    const CHROME: &[u8] = include_bytes!("../../tests/fixtures/chrome.csv");
    const CHROME_BOM: &[u8] = include_bytes!("../../tests/fixtures/chrome_bom.csv");

    #[test]
    fn chrome_bien_forme_et_titre_cite_avec_virgule_et_saut_de_ligne() {
        let parsed = parse_chrome_csv(CHROME).unwrap();
        assert!(parsed
            .records
            .iter()
            .any(|r| r.title.contains("virgule") && r.title.contains('\n')));
        assert!(parsed.records.iter().any(|r| r.totp.is_some()));
    }

    #[test]
    fn chrome_champ_manquant_et_totp_invalide_sont_rejetes() {
        let parsed = parse_chrome_csv(CHROME).unwrap();
        assert!(parsed
            .dropped
            .iter()
            .any(|d| d.reason.contains("mot de passe")));
        assert!(parsed.dropped.iter().any(|d| d.reason.contains("TOTP")));
    }

    #[test]
    fn chrome_avec_bom_reconnait_l_en_tete() {
        let parsed = parse_chrome_csv(CHROME_BOM).unwrap();
        assert_eq!(parsed.records.len(), 1, "dropped: {:?}", parsed.dropped);
        assert_eq!(parsed.records[0].title, "Site simple");
    }

    // --- CSV générique -------------------------------------------------------

    const GENERIC: &[u8] = include_bytes!("../../tests/fixtures/generic.csv");
    const GENERIC_BOM: &[u8] = include_bytes!("../../tests/fixtures/generic_bom.csv");

    fn colonnes_generiques() -> GenericColumns {
        parse_column_mapping(
            "titre=Nom,utilisateur=Identifiant,mot-de-passe=SecretMDP,url=Site,note=Commentaire,\
             totp=CodeOTP,dossier=Classeur",
        )
        .unwrap()
    }

    #[test]
    fn mapping_generique_invalide_est_detecte() {
        assert!(
            parse_column_mapping("titre=Nom").is_err(),
            "mot-de-passe manquant"
        );
        assert!(
            parse_column_mapping("mot-de-passe=X").is_err(),
            "titre manquant"
        );
        assert!(parse_column_mapping("titre=Nom,mot-de-passe=X,inconnu=Y").is_err());
        assert!(parse_column_mapping("sans-egal").is_err());
    }

    #[test]
    fn generique_bien_forme_et_champ_cite_avec_virgule_et_saut_de_ligne() {
        let colonnes = colonnes_generiques();
        let parsed = parse_generic_csv(GENERIC, &colonnes).unwrap();
        let deux = parsed
            .records
            .iter()
            .find(|r| r.title == "Service Deux")
            .expect("Service Deux attendu");
        assert!(deux.note.as_deref().unwrap().contains("virgule"));
        assert!(deux.note.as_deref().unwrap().contains('\n'));
        assert_eq!(deux.folder.as_deref(), Some("Perso"));
    }

    #[test]
    fn generique_champ_manquant_et_totp_invalide_sont_rejetes() {
        let colonnes = colonnes_generiques();
        let parsed = parse_generic_csv(GENERIC, &colonnes).unwrap();
        assert!(parsed
            .dropped
            .iter()
            .any(|d| d.reason.contains("mot de passe")));
        assert!(parsed.dropped.iter().any(|d| d.reason.contains("TOTP")));
    }

    #[test]
    fn generique_avec_bom_reconnait_l_en_tete() {
        let colonnes = colonnes_generiques();
        let parsed = parse_generic_csv(GENERIC_BOM, &colonnes).unwrap();
        assert_eq!(parsed.records.len(), 1, "dropped: {:?}", parsed.dropped);
    }

    #[test]
    fn generique_colonne_absente_du_fichier_est_signalee() {
        let colonnes = parse_column_mapping("titre=NomInexistant,mot-de-passe=SecretMDP").unwrap();
        assert!(parse_generic_csv(GENERIC, &colonnes).is_err());
    }

    // --- Plan / application ---------------------------------------------------

    fn enregistrement(titre: &str, utilisateur: &str) -> ImportRecord {
        ImportRecord {
            title: titre.to_owned(),
            username: Some(utilisateur.to_owned()),
            password: "mot-de-passe-importe".to_owned(),
            urls: vec![],
            note: None,
            folder: None,
            totp: None,
        }
    }

    #[test]
    fn une_entree_de_meme_titre_et_utilisateur_est_un_doublon() {
        let mut rng = TestRng::new(1);
        let mut coffre = vide(&mut rng);
        let id = crate::commands::add::add(
            &mut coffre,
            crate::entry_input::EntryFields {
                title: "Banque".to_owned(),
                username: "chris".to_owned(),
                password: "ancien".to_owned(),
                ..Default::default()
            },
            0,
            &mut rng,
        )
        .unwrap();

        let plan = plan_import(coffre.list(), vec![enregistrement("Banque", "chris")]);
        assert!(plan.to_add.is_empty());
        assert_eq!(plan.duplicates.len(), 1);
        assert_eq!(plan.duplicates[0].1, id);
    }

    /// Régression : sans le filtre sur `kind`, un titre et une adresse de
    /// portefeuille qui coïncident avec le titre et le nom d'utilisateur
    /// d'un enregistrement importé auraient été traités comme un doublon —
    /// `--remplacer` aurait alors reclassé le portefeuille en `Login`,
    /// remplaçant son adresse et sa note par des champs de connexion sans
    /// rapport, sans jamais toucher (ni signaler) sa graine désormais
    /// orpheline dans `vault.walletseeds`.
    #[test]
    fn un_portefeuille_de_meme_titre_et_adresse_n_est_pas_un_doublon() {
        let mut rng = TestRng::new(20);
        let mut coffre = vide(&mut rng);
        crate::commands::wallet::add_wallet(
            &mut coffre,
            crate::entry_input::WalletFields {
                title: "Banque".to_owned(),
                address: "chris".to_owned(),
                note: String::new(),
            },
            0,
            &mut rng,
        )
        .unwrap();

        let plan = plan_import(coffre.list(), vec![enregistrement("Banque", "chris")]);
        assert_eq!(
            plan.to_add.len(),
            1,
            "le portefeuille n'aurait jamais dû être considéré comme un doublon"
        );
        assert!(plan.duplicates.is_empty());
    }

    #[test]
    fn titre_seul_different_n_est_pas_un_doublon() {
        let mut rng = TestRng::new(2);
        let coffre = vide(&mut rng);
        let plan = plan_import(coffre.list(), vec![enregistrement("Neuf", "chris")]);
        assert_eq!(plan.to_add.len(), 1);
        assert!(plan.duplicates.is_empty());
    }

    #[test]
    fn appliquer_sans_remplacer_ignore_les_doublons_et_les_compte() {
        let mut rng = TestRng::new(3);
        let mut coffre = vide(&mut rng);
        let id = crate::commands::add::add(
            &mut coffre,
            crate::entry_input::EntryFields {
                title: "Banque".to_owned(),
                username: "chris".to_owned(),
                password: "ancien".to_owned(),
                ..Default::default()
            },
            0,
            &mut rng,
        )
        .unwrap();

        let plan = plan_import(
            coffre.list(),
            vec![
                enregistrement("Banque", "chris"),
                enregistrement("Neuf", "x"),
            ],
        );
        let resume = apply_import(&mut coffre, plan, false, 1_000, &mut rng).unwrap();

        assert_eq!(resume.added, 1);
        assert_eq!(resume.replaced, 0);
        assert_eq!(resume.skipped_duplicates, 1);
        assert_eq!(
            coffre.list().len(),
            2,
            "le doublon n'aurait pas dû être recréé"
        );
        assert_eq!(
            coffre.reveal(&id).unwrap().password.as_deref(),
            Some("ancien"),
            "sans --remplacer, l'ancien mot de passe doit rester"
        );
    }

    #[test]
    fn appliquer_avec_remplacer_met_a_jour_le_doublon_sans_le_dupliquer() {
        let mut rng = TestRng::new(4);
        let mut coffre = vide(&mut rng);
        let id = crate::commands::add::add(
            &mut coffre,
            crate::entry_input::EntryFields {
                title: "Banque".to_owned(),
                username: "chris".to_owned(),
                password: "ancien".to_owned(),
                ..Default::default()
            },
            0,
            &mut rng,
        )
        .unwrap();

        let plan = plan_import(coffre.list(), vec![enregistrement("Banque", "chris")]);
        let resume = apply_import(&mut coffre, plan, true, 1_000, &mut rng).unwrap();

        assert_eq!(resume.added, 0);
        assert_eq!(resume.replaced, 1);
        assert_eq!(resume.skipped_duplicates, 0);
        assert_eq!(coffre.list().len(), 1, "un doublon a été créé");
        assert_eq!(
            coffre.reveal(&id).unwrap().password.as_deref(),
            Some("mot-de-passe-importe")
        );
    }
}
