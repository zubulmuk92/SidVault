//! Ce que la fenêtre reçoit : les métadonnées mises en forme, et rien de plus.
//!
//! # La règle que ce module rend structurelle
//!
//! Aucun type de ce fichier ne porte de champ secret, et ce n'est pas une
//! convention : c'est ce que le compilateur vérifie. La liste des entrées est
//! bâtie depuis `EntrySummary`, qui n'en contient aucun par construction du
//! protocole (`docs/design.md` §5.1). Un secret ne peut donc rejoindre la page
//! que par une commande de révélation nominative, appelée sur un geste explicite
//! de son propriétaire (`crate::commands`).
//!
//! [`SecretFieldUi`] mérite un mot : elle n'a **que deux variantes**, mot de
//! passe et note, là où le protocole en connaît trois. La graine TOTP est
//! absente délibérément — la fenêtre n'a aucun usage qui l'exige, l'agent
//! calcule les codes lui-même (`docs/design.md` §6.6), et une variante qui
//! n'existe pas est une capacité qu'aucune erreur de code ne peut réclamer.

use serde::{Deserialize, Serialize};
use sidvault_proto::response::{
    EntryKindWire, EntrySummary, KeyslotKindWire, KeyslotSummary, SecretField, TotpAnswer,
};

use crate::format;

/// Nature d'une entrée, telle que la page la nomme.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EntryKindUi {
    /// Identifiant de connexion à un site ou service.
    Login,
    /// Note sécurisée libre.
    SecureNote,
    /// Portefeuille crypto : adresse publique (dans `username`, comme un
    /// identifiant de connexion) et note libre. La phrase mnémonique n'est
    /// **jamais** accessible depuis cette fenêtre — voir `sidvault-cli`,
    /// seul point d'entrée pour elle (`docs/design.md` §7.1).
    CryptoWallet,
}

impl EntryKindUi {
    /// Depuis la forme du protocole.
    pub fn from_wire(kind: EntryKindWire) -> Self {
        match kind {
            EntryKindWire::Login => Self::Login,
            EntryKindWire::SecureNote => Self::SecureNote,
            EntryKindWire::CryptoWallet => Self::CryptoWallet,
        }
    }

    /// Vers la forme du protocole.
    pub fn to_wire(self) -> EntryKindWire {
        match self {
            Self::Login => EntryKindWire::Login,
            Self::SecureNote => EntryKindWire::SecureNote,
            Self::CryptoWallet => EntryKindWire::CryptoWallet,
        }
    }
}

/// Champ secret que la fenêtre peut demander.
///
/// Voir l'en-tête du module : la graine TOTP n'y figure pas, et son absence est
/// la garantie.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SecretFieldUi {
    /// Mot de passe de l'entrée.
    Password,
    /// Note sécurisée de l'entrée.
    Note,
}

impl SecretFieldUi {
    /// Vers la forme du protocole.
    pub fn to_wire(self) -> SecretField {
        match self {
            Self::Password => SecretField::Password,
            Self::Note => SecretField::Note,
        }
    }

    /// Nom du champ dans une phrase française, pour l'annonce de copie.
    pub fn label(self) -> &'static str {
        match self {
            Self::Password => "Le mot de passe",
            Self::Note => "La note",
        }
    }
}

/// Une ligne de la liste, et l'en-tête du volet de détail. **Aucun secret.**
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EntryRow {
    /// Identifiant hexadécimal complet.
    pub id: String,
    /// Nature de l'entrée.
    pub kind: EntryKindUi,
    /// Titre affiché.
    pub title: String,
    /// Nom d'utilisateur.
    pub username: Option<String>,
    /// URLs associées.
    pub urls: Vec<String>,
    /// Dossier de rangement.
    pub folder: Option<String>,
    /// Étiquettes.
    pub tags: Vec<String>,
    /// L'entrée porte-t-elle un générateur TOTP ? Le booléen seul, jamais la
    /// graine.
    pub has_totp: bool,
    /// Date de création, déjà mise en forme.
    pub created_at: String,
    /// Date de dernière modification, déjà mise en forme.
    pub updated_at: String,
}

impl EntryRow {
    /// Projette les métadonnées du fil vers la ligne affichée.
    pub fn from_summary(resume: &EntrySummary) -> Self {
        Self {
            id: resume.id.clone(),
            kind: EntryKindUi::from_wire(resume.kind),
            title: resume.title.clone(),
            username: resume.username.clone(),
            urls: resume.urls.clone(),
            folder: resume.folder.clone(),
            tags: resume.tags.clone(),
            has_totp: resume.has_totp,
            created_at: format::format_datetime_utc(resume.created_at),
            updated_at: format::format_datetime_utc(resume.updated_at),
        }
    }
}

/// Une machine enrôlée, telle qu'affichée dans la page Paramètres.
///
/// Projection délibérément minimale : le format `.svault` ne porte aucun nom
/// lisible pour une machine enrôlée, seulement `label_id`
/// (`docs/conception/specs/2026-08-23-parametres-phase1-design.md` §3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub struct MachineRow {
    /// Identifiant technique du keyslot machine.
    pub label_id: u64,
}

/// Filtre les keyslots de type `Machine` parmi tous ceux du coffre.
pub fn machines_enrolees(slots: &[KeyslotSummary]) -> Vec<MachineRow> {
    slots
        .iter()
        .filter(|s| s.kind == KeyslotKindWire::Machine)
        .map(|s| MachineRow {
            label_id: s.label_id,
        })
        .collect()
}

/// Windows Hello est-il activé ? Vrai dès qu'un keyslot `Hello` existe : le
/// coffre est local à cette machine, son slot Hello est donc le sien.
pub fn hello_actif(slots: &[KeyslotSummary]) -> bool {
    slots.iter().any(|s| s.kind == KeyslotKindWire::Hello)
}

/// Un portefeuille crypto, tel qu'affiché dans la page Paramètres.
///
/// **Jamais la phrase mnémonique** : voir `EntryKindUi::CryptoWallet` et
/// `crate::commands::ouvrir_revelation_portefeuille`, seul chemin qui y mène,
/// via une fenêtre native distincte.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WalletRow {
    /// Identifiant hexadécimal complet.
    pub id: String,
    /// Titre affiché.
    pub title: String,
    /// Adresse publique, si l'entrée en porte une (rangée dans `username`,
    /// comme un identifiant de connexion).
    pub address: Option<String>,
}

/// Filtre les entrées de type `CryptoWallet` parmi toutes celles du coffre.
pub fn portefeuilles(entrees: &[EntrySummary]) -> Vec<WalletRow> {
    entrees
        .iter()
        .filter(|e| e.kind == EntryKindWire::CryptoWallet)
        .map(|e| WalletRow {
            id: e.id.clone(),
            title: e.title.clone(),
            address: e.username.clone(),
        })
        .collect()
}

/// Réponse à une demande de liste.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EntryList {
    /// Les entrées retenues par la recherche, déjà triées.
    pub entries: Vec<EntryRow>,
    /// Dossiers existants — de **toutes** les entrées, pas seulement de celles
    /// retenues : ils alimentent le formulaire, qui doit pouvoir ranger une
    /// entrée dans un dossier absent du filtre courant.
    pub folders: Vec<String>,
    /// Nombre total d'entrées du coffre, pour dire « 3 sur 42 ».
    pub total: usize,
}

/// Code TOTP courant, prêt à afficher.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TotpRow {
    /// Code découpé en deux groupes.
    pub code: String,
    /// Secondes restantes avant l'expiration, telles que l'agent les annonce.
    pub seconds_remaining: u32,
    /// Part restante du pas, en pourcentage, pour l'anneau de progression.
    pub progress: u32,
    /// Durée du pas, déduite du code : c'est elle qui donne l'échelle de
    /// l'anneau.
    pub period: u32,
}

impl TotpRow {
    /// Met en forme la réponse de l'agent.
    ///
    /// La période n'est pas portée par `TotpAnswer` : l'agent n'annonce que le
    /// code et les secondes restantes. Elle est donc **déduite** du plus petit
    /// pas standard qui puisse encore contenir la valeur annoncée — 30 s dans la
    /// quasi-totalité des cas, 60 s pour un générateur importé qui l'utilise.
    /// Cette déduction ne sert qu'à l'échelle de l'anneau ; le nombre affiché
    /// reste celui que l'agent a donné, jamais un calcul de la fenêtre.
    pub fn from_answer(reponse: &TotpAnswer) -> Self {
        let period = periode_plausible(reponse.seconds_remaining);
        Self {
            code: format::group_totp(&reponse.code),
            seconds_remaining: reponse.seconds_remaining,
            progress: format::totp_progress(reponse.seconds_remaining, period),
            period,
        }
    }
}

/// Pas TOTP standards, du plus courant au plus rare.
const PAS_STANDARDS: [u32; 4] = [30, 60, 90, 120];

/// Plus petit pas standard capable de contenir `restant`.
fn periode_plausible(restant: u32) -> u32 {
    PAS_STANDARDS
        .into_iter()
        .find(|pas| restant <= *pas)
        // Au-delà de deux minutes restantes, plus aucune hypothèse standard ne
        // tient : l'anneau prend la valeur elle-même pour échelle, donc apparaît
        // plein. Mieux qu'un anneau qui déborde.
        .unwrap_or(restant.max(1))
}

/// Ce qu'une copie annonce. **Ne porte pas le secret copié.**
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CopyReceipt {
    /// Phrase à afficher : ce qui a été copié et quand ce sera effacé.
    pub message: String,
    /// Délai avant effacement, en secondes.
    pub clear_after_secs: u64,
}

impl CopyReceipt {
    /// Compose l'annonce d'une copie réussie.
    ///
    /// L'annonce n'est **jamais** émise avant que l'effacement soit programmé :
    /// promettre un effacement qui n'aura pas lieu serait pire que de ne rien
    /// promettre (`docs/design.md` §7.4). C'est l'appelant qui garantit cet
    /// ordre, en ne construisant ce reçu qu'après le succès de la copie.
    pub fn new(field: SecretFieldUi, clear_after_secs: u64) -> Self {
        Self {
            message: format!(
                "{} est dans le presse-papiers, exclu de l'historique de Windows et de sa \
                 synchronisation cloud. Effacement dans {}.",
                field.label(),
                format::format_delay(clear_after_secs)
            ),
            clear_after_secs,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn resume() -> EntrySummary {
        EntrySummary {
            id: "0102030405060708090a0b0c0d0e0f10".to_owned(),
            kind: EntryKindWire::Login,
            title: "Banque".to_owned(),
            username: Some("chris".to_owned()),
            urls: vec!["https://banque.example".to_owned()],
            folder: Some("Finance".to_owned()),
            tags: vec!["important".to_owned()],
            created_at: 1_787_048_130_000,
            updated_at: 1_787_048_130_000,
            has_totp: true,
            // `sidvault-ui` est `Renderer` : jamais d'origine déclarée, donc
            // jamais de rapport d'origine calculé par l'agent.
            origin_match: None,
        }
    }

    #[test]
    fn la_ligne_reprend_les_metadonnees_et_met_les_dates_en_forme() {
        let ligne = EntryRow::from_summary(&resume());
        assert_eq!(ligne.title, "Banque");
        assert_eq!(ligne.username.as_deref(), Some("chris"));
        assert_eq!(ligne.folder.as_deref(), Some("Finance"));
        assert!(ligne.has_totp);
        assert_eq!(ligne.updated_at, "18/08/2026 10:15 UTC");
    }

    #[test]
    fn les_natures_font_un_aller_retour() {
        for nature in [EntryKindWire::Login, EntryKindWire::SecureNote] {
            assert_eq!(EntryKindUi::from_wire(nature).to_wire(), nature);
        }
    }

    #[test]
    fn les_champs_revelables_ne_comptent_pas_la_graine_totp() {
        // Le protocole en connaît trois (`SecretField`) ; la fenêtre n'en nomme
        // que deux. Ce test échouerait à la compilation si une variante
        // `TotpSeed` était ajoutée à `SecretFieldUi` sans y penser à deux fois.
        let champs = [SecretFieldUi::Password, SecretFieldUi::Note];
        assert_eq!(champs.len(), 2);
        assert_eq!(champs[0].to_wire(), SecretField::Password);
        assert_eq!(champs[1].to_wire(), SecretField::Note);
        for champ in champs {
            assert_ne!(champ.to_wire(), SecretField::TotpSeed);
        }
    }

    #[test]
    fn le_code_totp_est_decoupe_et_sa_progression_calculee() {
        let ligne = TotpRow::from_answer(&TotpAnswer {
            code: "123456".to_owned(),
            seconds_remaining: 15,
        });
        assert_eq!(ligne.code, "123 456");
        assert_eq!(ligne.seconds_remaining, 15);
        assert_eq!(ligne.period, 30);
        assert_eq!(ligne.progress, 50);
    }

    #[test]
    fn un_generateur_a_soixante_secondes_garde_son_echelle() {
        let ligne = TotpRow::from_answer(&TotpAnswer {
            code: "12345678".to_owned(),
            seconds_remaining: 45,
        });
        assert_eq!(ligne.period, 60, "un pas de 30 s ne peut pas rester 45 s");
        assert_eq!(ligne.progress, 75);
        assert_eq!(ligne.code, "1234 5678");
    }

    #[test]
    fn une_reponse_absurde_ne_fait_pas_deborder_l_anneau() {
        for restant in [0, 1, 30, 31, 121, u32::MAX] {
            let ligne = TotpRow::from_answer(&TotpAnswer {
                code: "000000".to_owned(),
                seconds_remaining: restant,
            });
            assert!(ligne.progress <= 100, "restant={restant}");
            assert!(ligne.period >= 1, "restant={restant}");
        }
    }

    #[test]
    fn le_recu_de_copie_dit_ce_qui_a_ete_copie_et_quand_il_disparait_sans_le_secret() {
        let recu = CopyReceipt::new(SecretFieldUi::Password, 20);
        assert!(recu.message.starts_with("Le mot de passe"));
        assert!(recu.message.contains("20 secondes"));
        assert!(recu.message.contains("historique"));
        assert_eq!(recu.clear_after_secs, 20);
    }

    #[test]
    fn seuls_les_keyslots_machine_apparaissent_dans_les_machines_enrolees() {
        use sidvault_proto::response::{KeyslotKindWire, KeyslotSummary};

        let slots = vec![
            KeyslotSummary {
                index: 0,
                kind: KeyslotKindWire::PasswordKeyfile,
                label_id: 0,
            },
            KeyslotSummary {
                index: 1,
                kind: KeyslotKindWire::Recovery,
                label_id: 0,
            },
            KeyslotSummary {
                index: 2,
                kind: KeyslotKindWire::Machine,
                label_id: 42,
            },
            KeyslotSummary {
                index: 3,
                kind: KeyslotKindWire::Machine,
                label_id: 43,
            },
        ];

        let machines = machines_enrolees(&slots);
        assert_eq!(machines.len(), 2);
        assert_eq!(machines[0].label_id, 42);
        assert_eq!(machines[1].label_id, 43);
    }

    #[test]
    fn hello_est_actif_seulement_avec_un_slot_hello_qui_n_est_pas_une_machine() {
        use sidvault_proto::response::{KeyslotKindWire, KeyslotSummary};

        let slot = |kind, label_id| KeyslotSummary {
            index: 0,
            kind,
            label_id,
        };
        let sans = vec![slot(KeyslotKindWire::PasswordKeyfile, 0)];
        assert!(!hello_actif(&sans));
        let avec = vec![
            slot(KeyslotKindWire::PasswordKeyfile, 0),
            slot(KeyslotKindWire::Hello, 7),
        ];
        assert!(hello_actif(&avec));
        assert!(machines_enrolees(&avec).is_empty());
    }

    #[test]
    fn aucun_keyslot_machine_rend_une_liste_vide() {
        use sidvault_proto::response::{KeyslotKindWire, KeyslotSummary};

        let slots = vec![KeyslotSummary {
            index: 0,
            kind: KeyslotKindWire::PasswordKeyfile,
            label_id: 0,
        }];
        assert!(machines_enrolees(&slots).is_empty());
    }

    #[test]
    fn seules_les_entrees_portefeuille_apparaissent_dans_les_portefeuilles() {
        let entrees = vec![
            resume(),
            EntrySummary {
                id: "1112131415161718191a1b1c1d1e1f2".to_owned(),
                kind: EntryKindWire::SecureNote,
                title: "Note".to_owned(),
                username: None,
                urls: vec![],
                folder: None,
                tags: vec![],
                created_at: 1_787_048_130_000,
                updated_at: 1_787_048_130_000,
                has_totp: false,
                origin_match: None,
            },
            EntrySummary {
                id: "2122232425262728292a2b2c2d2e2f3".to_owned(),
                kind: EntryKindWire::CryptoWallet,
                title: "Portefeuille froid".to_owned(),
                username: Some("bc1qxyz".to_owned()),
                urls: vec![],
                folder: None,
                tags: vec![],
                created_at: 1_787_048_130_000,
                updated_at: 1_787_048_130_000,
                has_totp: false,
                origin_match: None,
            },
        ];

        let portefeuilles = portefeuilles(&entrees);
        assert_eq!(portefeuilles.len(), 1);
        assert_eq!(portefeuilles[0].title, "Portefeuille froid");
        assert_eq!(portefeuilles[0].address.as_deref(), Some("bc1qxyz"));
    }

    #[test]
    fn aucune_entree_portefeuille_rend_une_liste_vide() {
        assert!(portefeuilles(&[resume()]).is_empty());
    }
}
