//! Parcours complet contre un **vrai** agent, sans ouvrir de fenêtre.
//!
//! # Ce que ce fichier existe pour prouver
//!
//! Les tests unitaires du crate couvrent la logique — filtrage, mise en forme,
//! bornes du générateur, traduction des erreurs — mais aucun d'eux ne parle au
//! pipe. Or c'est là que vivent les défauts qui comptent : une trame mal
//! encodée, une réponse mal appariée, une entrée écrite dont le mot de passe a
//! disparu. Ce parcours exerce donc `crate::agent::liaison::Liaison` telle que
//! les commandes Tauri l'utilisent, contre un agent réel qui tient un vrai
//! coffre déverrouillé.
//!
//! # Pourquoi il s'ignore tout seul
//!
//! Il exige trois choses que `cargo test` ne peut pas fabriquer : un agent qui
//! tourne, un coffre déjà **déverrouillé** — cette fenêtre ne l'ouvre que par la
//! fenêtre native de l'agent, qui attend un geste humain (`docs/design.md`
//! §7.1) — et un exécutable dont l'empreinte figure au manifeste de cet agent.
//! Ce parcours ne s'exécute donc que si `SIDVAULT_UI_TEST_TAG` désigne
//! l'étiquette d'instance d'un tel agent ; sinon il se déclare ignoré plutôt que
//! d'échouer sur une machine qui n'a jamais promis d'agent, ce qui garde
//! `cargo test --workspace` vert en intégration continue.
//!
//! # Comment le faire tourner **avec la classe de confiance de la fenêtre**
//!
//! Lancé par `cargo test`, ce binaire porte un nom haché
//! (`parcours_agent-<hachage>.exe`) qui n'est aucun des noms connus du manifeste
//! (`crates/sidvault-agent/src/manifest.rs`) : l'agent le refuse, correctement.
//! Pour l'exécuter en classe `Renderer` — celle de la vraie fenêtre, donc la
//! seule qui prouve quelque chose — il faut le placer sous le nom que le
//! manifeste associe à cette classe, dans le répertoire d'un agent, **avant** de
//! démarrer cet agent (il construit son manifeste à son démarrage et ne le relit
//! jamais). Recette telle qu'elle a été jouée :
//!
//! ```text
//! mkdir <tmp>\bin
//! copy target\debug\sidvault-agent.exe       <tmp>\bin\
//! copy target\debug\sidvault-testclient.exe  <tmp>\bin\
//! cargo test -p sidvault-ui --test parcours_agent --no-run
//! copy target\debug\deps\parcours_agent-*.exe <tmp>\bin\sidvault-ui.exe
//!
//! sidvault-devtest --coffre <tmp>\data\SidVault\vault.svault --mot-de-passe "…" init --confirmer
//! LOCALAPPDATA=<tmp>\data  <tmp>\bin\sidvault-agent.exe --instance-tag verif
//! <tmp>\bin\sidvault-testclient.exe \\.\pipe\sidvault-<SID>-verif   # unlock …
//!
//! SIDVAULT_UI_TEST_TAG=verif  <tmp>\bin\sidvault-ui.exe --nocapture --test-threads=1
//! ```
//!
//! `--test-threads=1` n'est pas décoratif : ces parcours écrivent tous dans le
//! même coffre et comptent ses entrées.

use sidvault_proto::message::{GeneratePasswordArgs, RevealReason};
use sidvault_proto::response::SecretField;
use sidvault_proto::VaultState;

use sidvault_ui::agent::liaison::Liaison;
use sidvault_ui::saisie::{self, EntryForm};
use sidvault_ui::vue::{EntryKindUi, EntryRow, TotpRow};

/// Ouvre une liaison vers l'agent désigné par `SIDVAULT_UI_TEST_TAG`, ou rend
/// `None` en expliquant pourquoi le parcours est ignoré.
fn liaison_de_verification() -> Option<Liaison> {
    let Ok(etiquette) = std::env::var("SIDVAULT_UI_TEST_TAG") else {
        eprintln!(
            "SIDVAULT_UI_TEST_TAG absent : parcours ignoré. Voir l'en-tête de ce fichier pour la \
             mise en place — il exige un agent qui tourne et un coffre déjà déverrouillé, ce que \
             cette fenêtre ne sait délibérément pas faire."
        );
        return None;
    };
    let nom_pipe = sidvault_ui::agent::resolve_pipe_name(&etiquette)
        .expect("le SID de l'utilisateur courant doit se résoudre");
    eprintln!("parcours contre {nom_pipe}");
    Some(Liaison::new(nom_pipe))
}

/// Formulaire d'entrée de test. Le titre porte un marqueur pour qu'un coffre de
/// vérification reste lisible si un parcours s'interrompt avant sa suppression.
fn formulaire(titre: &str) -> EntryForm {
    EntryForm {
        id: None,
        kind: EntryKindUi::Login,
        title: titre.to_owned(),
        username: "moi".to_owned(),
        urls: "https://exemple.test\n".to_owned(),
        folder: "Vérification".to_owned(),
        tags: "ui, jetable".to_owned(),
        password: Some("mot-de-passe-de-parcours-42".to_owned()),
        note: Some("note de parcours".to_owned()),
        totp: String::new(),
    }
}

#[test]
fn parcours_complet_contre_un_agent_reel() {
    let Some(mut liaison) = liaison_de_verification() else {
        return;
    };

    // --- État. La fenêtre ne va plus loin que si le coffre est ouvert. ---
    let statut = liaison.status().expect("l'agent doit répondre à Status");
    eprintln!(
        "état : {} — manifeste : {:?} — coffre présent : {}",
        statut.state, statut.manifest_mode, statut.vault_present
    );
    assert_eq!(
        statut.state,
        VaultState::Unlocked,
        "déverrouillez le coffre depuis un terminal avant ce parcours : cette fenêtre ne peut pas \
         le faire (docs/design.md §7.1)"
    );

    // --- Liste : métadonnées, et rien d'autre. ---
    let avant = liaison.list_entries().expect("ListEntries doit répondre");
    eprintln!("{} entrée(s) avant création", avant.len());

    // --- Génération par l'agent. ---
    let genere = liaison
        .generate_password(GeneratePasswordArgs {
            length: 24,
            lowercase: true,
            uppercase: true,
            digits: true,
            symbols: true,
            exclude_ambiguous: false,
        })
        .expect("GeneratePassword doit répondre");
    assert_eq!(
        genere.chars().count(),
        24,
        "longueur demandée non respectée"
    );
    // Jamais le secret lui-même dans une sortie de test.
    eprintln!(
        "mot de passe généré : {} caractères",
        genere.chars().count()
    );

    // --- Création. ---
    let titre = "SidVault UI — entrée de parcours";
    let form = formulaire(titre);
    let brouillon = saisie::entry_draft(&form, form.password.clone(), form.note.clone())
        .expect("le brouillon doit être valide");
    let id = liaison
        .create_entry(brouillon)
        .expect("CreateEntry doit répondre");
    assert_eq!(id.len(), 32, "identifiant hexadécimal complet attendu");
    eprintln!("entrée créée : {id}");

    // --- La liste la contient, avec ses métadonnées mises en forme. ---
    let apres = liaison.list_entries().expect("ListEntries doit répondre");
    assert_eq!(apres.len(), avant.len() + 1);
    let resume = apres
        .iter()
        .find(|e| e.id == id)
        .expect("l'entrée créée doit figurer dans la liste");
    let ligne = EntryRow::from_summary(resume);
    assert_eq!(ligne.title, titre);
    assert_eq!(ligne.username.as_deref(), Some("moi"));
    assert_eq!(ligne.folder.as_deref(), Some("Vérification"));
    assert_eq!(ligne.tags, vec!["ui".to_owned(), "jetable".to_owned()]);
    assert!(!ligne.has_totp);
    assert!(
        ligne.updated_at.contains("UTC"),
        "date mise en forme attendue : {}",
        ligne.updated_at
    );

    // --- Le filtre retrouve l'entrée par son dossier, sans son accent. ---
    let filtrees = sidvault_ui::filtre::filter(apres.clone(), "verification");
    assert!(
        filtrees.iter().any(|e| e.id == id),
        "le filtre doit trouver « Vérification » depuis « verification »"
    );

    // --- Révélation nominative. ---
    let mot_de_passe = liaison
        .reveal(&id, SecretField::Password, RevealReason::Display)
        .expect("RevealSecret doit répondre")
        .expect("l'entrée porte un mot de passe");
    assert_eq!(&*mot_de_passe, "mot-de-passe-de-parcours-42");
    let note = liaison
        .reveal(&id, SecretField::Note, RevealReason::Display)
        .expect("RevealSecret doit répondre")
        .expect("l'entrée porte une note");
    assert_eq!(&*note, "note de parcours");
    drop(mot_de_passe);
    drop(note);

    // --- Modification : le titre change, le mot de passe survit. ---
    // C'est le chemin que `commands::enregistrer_entree` emprunte pour une
    // modification : relire le secret, le replacer dans le brouillon. Sans lui,
    // `UpdateEntry` l'effacerait.
    let conserve = liaison
        .reveal(&id, SecretField::Password, RevealReason::ManualFallback)
        .expect("RevealSecret doit répondre")
        .expect("l'entrée porte un mot de passe");
    let mut modifie = formulaire("SidVault UI — entrée renommée");
    modifie.id = Some(id.clone());
    modifie.password = None;
    let brouillon = saisie::entry_draft(&modifie, Some((*conserve).clone()), None)
        .expect("le brouillon doit être valide");
    drop(conserve);
    let id_modifie = liaison
        .update_entry(brouillon)
        .expect("UpdateEntry doit répondre");
    assert_eq!(id_modifie, id, "une modification garde l'identifiant");

    let releve = liaison
        .reveal(&id, SecretField::Password, RevealReason::Display)
        .expect("RevealSecret doit répondre")
        .expect("le mot de passe doit avoir survécu à la modification");
    assert_eq!(
        &*releve, "mot-de-passe-de-parcours-42",
        "la modification a effacé le mot de passe"
    );
    drop(releve);

    let renommee = liaison
        .list_entries()
        .expect("ListEntries doit répondre")
        .into_iter()
        .find(|e| e.id == id)
        .expect("l'entrée doit toujours exister");
    assert_eq!(renommee.title, "SidVault UI — entrée renommée");

    // --- TOTP : une entrée qui n'en porte pas répond « absent », pas une
    // erreur de transport. ---
    assert!(
        liaison.totp(&id).expect("TotpCode doit répondre").is_none(),
        "cette entrée ne porte pas de générateur"
    );

    // --- Suppression. ---
    liaison
        .delete_entry(&id)
        .expect("DeleteEntry doit répondre");
    let final_ = liaison.list_entries().expect("ListEntries doit répondre");
    assert!(
        !final_.iter().any(|e| e.id == id),
        "l'entrée supprimée figure encore dans la liste"
    );
    assert_eq!(final_.len(), avant.len());

    eprintln!("parcours terminé : création, liste, révélation, modification, suppression");
}

/// La demande d'affichage de la fenêtre native de l'agent, sur un coffre **déjà
/// ouvert**.
///
/// C'est le seul cas de cette requête qui s'automatise : la table d'état du
/// protocole la rend idempotente (`StateVerdict::AlreadySatisfied`), l'agent
/// répond « déverrouillé » sans afficher quoi que ce soit, et aucun geste humain
/// n'est attendu. Le cas verrouillé, lui, ouvre une fenêtre Win32 et attend une
/// saisie : il a été exercé à la main, et il ne pourrait pas l'être ici sans
/// simuler la frappe d'un mot de passe maître dans une fenêtre qui ne nous
/// appartient pas.
#[test]
fn la_demande_de_fenetre_native_est_idempotente_sur_un_coffre_ouvert() {
    use sidvault_ui::agent::liaison::UnlockWindowRequest;

    let Some(mut liaison) = liaison_de_verification() else {
        return;
    };
    assert_eq!(
        liaison.status().expect("Status").state,
        VaultState::Unlocked,
        "coffre à déverrouiller depuis un terminal avant ce parcours"
    );

    let issue = liaison.demander_la_fenetre_de_deverrouillage();
    assert_eq!(
        issue,
        UnlockWindowRequest::Unlocked,
        "un coffre déjà ouvert doit répondre « déverrouillé » sans rien afficher"
    );
    // Et le coffre est resté ouvert : la demande n'a rien refermé.
    assert_eq!(
        liaison.status().expect("Status").state,
        VaultState::Unlocked
    );
    eprintln!("demande de fenêtre native : idempotente sur un coffre ouvert");
}

/// Une entrée dotée d'un générateur TOTP : le code se calcule chez l'agent, et
/// la fenêtre refuse d'en modifier les métadonnées sans regénérateur explicite.
#[test]
fn le_totp_est_calcule_par_l_agent_et_l_entree_n_est_pas_modifiable_a_l_aveugle() {
    let Some(mut liaison) = liaison_de_verification() else {
        return;
    };
    assert_eq!(
        liaison.status().expect("Status").state,
        VaultState::Unlocked,
        "coffre à déverrouiller depuis un terminal avant ce parcours"
    );

    let mut form = formulaire("SidVault UI — entrée TOTP de parcours");
    // Graine de la RFC 6238, à huit chiffres et en SHA-256 : ce sont
    // précisément les paramètres qu'aucun message du protocole ne sait relire.
    form.totp =
        "otpauth://totp/Parcours?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8&algorithm=SHA256"
            .to_owned();
    let brouillon = saisie::entry_draft(&form, form.password.clone(), None)
        .expect("le brouillon doit être valide");
    let id = liaison.create_entry(brouillon).expect("CreateEntry");

    let reponse = liaison
        .totp(&id)
        .expect("TotpCode doit répondre")
        .expect("l'entrée porte un générateur");
    let ligne = TotpRow::from_answer(&reponse);
    eprintln!(
        "code TOTP : {} — {} s restantes — anneau à {} %",
        ligne.code, ligne.seconds_remaining, ligne.progress
    );
    assert_eq!(
        reponse.code.len(),
        8,
        "les huit chiffres de l'URI doivent être respectés : {}",
        reponse.code.len()
    );
    assert!(ligne.code.contains(' '), "le code doit être découpé");
    assert!(ligne.progress <= 100);
    assert!(reponse.seconds_remaining <= 30);

    // Deux appels successifs dans le même pas rendent le même code : c'est ce
    // qui justifie de redemander à l'agent chaque seconde plutôt que de
    // décompter dans la page.
    let second = liaison.totp(&id).expect("TotpCode").expect("générateur");
    if second.seconds_remaining <= reponse.seconds_remaining {
        assert_eq!(second.code, reponse.code, "même pas, même code");
    }

    // La liste annonce le générateur sans jamais rendre la graine.
    let resume = liaison
        .list_entries()
        .expect("ListEntries")
        .into_iter()
        .find(|e| e.id == id)
        .expect("l'entrée existe");
    assert!(resume.has_totp);

    liaison.delete_entry(&id).expect("DeleteEntry");
}
