//! Serveur de pipe nommé (`docs/j2a-spec.md` §4.1).
//!
//! Une tâche asynchrone par connexion, une nouvelle instance de pipe créée
//! dès qu'une connexion est acceptée : l'agent sert ses clients de façon
//! concurrente, jamais en attendant la fin d'une interaction avant
//! d'accepter la suivante.

use std::io;
use std::os::windows::io::AsRawHandle;
use std::sync::Arc;

use tokio::net::windows::named_pipe::NamedPipeServer;
use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::{
    FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, PIPE_ACCESS_DUPLEX, SECURITY_ANONYMOUS,
};
use windows_sys::Win32::System::Pipes::{
    CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
};

use crate::actor::ActorHandle;
use crate::manifest::ClientManifest;
use crate::unlock_prompt::UnlockPrompt;
use crate::verify;
use crate::win32::{process, security, to_wide_null};

/// Nom du pipe nommé pour le SID donné, avec l'étiquette d'instance des
/// tests si elle n'est pas vide
/// (`docs/j2a-implementation-plan.md`, décision 6).
pub fn pipe_name(sid: &str, instance_tag: &str) -> String {
    if instance_tag.is_empty() {
        format!(r"\\.\pipe\sidvault-{sid}")
    } else {
        format!(r"\\.\pipe\sidvault-{sid}-{instance_tag}")
    }
}

/// Crée une instance brute du pipe nommé, avec le descripteur de sécurité
/// donné et le niveau d'usurpation fixé explicitement à `SECURITY_ANONYMOUS`
/// plutôt que laissé au défaut (`docs/j2a-spec.md` §4.1).
///
/// `SECURITY_ANONYMOUS` vaut `0` : le fixer n'ajoute donc aucun bit à
/// `dwOpenMode`, mais documente que ce choix est délibéré plutôt qu'un
/// oubli — un futur ajout de `SECURITY_IDENTIFICATION` ou
/// `SECURITY_IMPERSONATION` devra remplacer cette ligne, pas en ajouter une
/// à côté. **`SECURITY_SQOS_PRESENT` n'a volontairement pas sa place ici** :
/// c'est un indicateur de `CreateFileW`, côté client, signalant que les bits
/// de niveau d'usurpation qu'il porte doivent être interprétés — `CreateNamedPipeW`,
/// côté serveur, n'en a pas besoin et le rejette avec
/// `ERROR_INVALID_PARAMETER`.
fn create_pipe_instance(
    pipe_name: &str,
    security_attributes: *const SECURITY_ATTRIBUTES,
    first_instance: bool,
) -> io::Result<NamedPipeServer> {
    let nom_large = to_wide_null(pipe_name);
    let mut mode_ouverture = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | SECURITY_ANONYMOUS;
    if first_instance {
        mode_ouverture |= FILE_FLAG_FIRST_PIPE_INSTANCE;
    }

    // SAFETY: `nom_large` est une chaîne large valide, terminée par un zéro,
    // vivante pour la durée de l'appel ; `security_attributes` reste valide
    // pour la durée de l'appel (possédé par l'appelant de `serve`, qui le
    // conserve pour toute la durée du service). `FILE_FLAG_OVERLAPPED` rend
    // le HANDLE obtenu compatible avec l'enveloppe asynchrone de tokio
    // ci-dessous.
    let handle = unsafe {
        CreateNamedPipeW(
            nom_large.as_ptr(),
            mode_ouverture,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
            PIPE_UNLIMITED_INSTANCES,
            65536,
            65536,
            0,
            security_attributes,
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `handle` vient d'être créé avec succès, avec
    // `FILE_FLAG_OVERLAPPED`, ce qu'exige l'enveloppe I/O asynchrone de
    // tokio pour ce HANDLE ; il n'est possédé par personne d'autre.
    unsafe { NamedPipeServer::from_raw_handle(handle as _) }
}

/// Sert indéfiniment le pipe nommé `name`, vérifiant chaque connexion contre
/// `manifest` avant de la remettre à `actor`.
///
/// Ne retourne qu'en cas d'échec irrécupérable de création du pipe — chaque
/// échec de connexion individuelle (client rejeté, erreur transitoire) est
/// géré sans faire échouer la boucle.
pub async fn serve(
    name: &str,
    manifest: Arc<ClientManifest>,
    actor: ActorHandle,
    prompt: Arc<UnlockPrompt>,
) -> io::Result<()> {
    let sid = security::current_user_sid_string()?;
    let (attributs, _garde_descripteur) = security::pipe_security_attributes(&sid)?;

    let mut serveur = create_pipe_instance(name, &attributs, true)?;
    loop {
        if serveur.connect().await.is_err() {
            // Échec transitoire d'acceptation : on relance une nouvelle
            // instance plutôt que d'arrêter tout le service pour un seul
            // client fautif.
            serveur = create_pipe_instance(name, &attributs, false)?;
            continue;
        }

        // Crée la **prochaine** instance immédiatement, avant toute
        // vérification de la connexion qui vient d'être acceptée : la
        // vérification (ouverture du processus, lecture et hachage de son
        // exécutable) prend un temps non négligeable, et la laisser
        // s'exécuter avant de recréer une instance laisserait une fenêtre
        // où le pipe n'accepte plus personne — un second client tombe alors
        // sur `ERROR_PIPE_BUSY` bien que le service tourne normalement.
        let suivante = create_pipe_instance(name, &attributs, false)?;
        let courante = std::mem::replace(&mut serveur, suivante);

        match verify_and_dispatch(courante, &manifest, &actor, &prompt).await {
            Ok(()) => {}
            Err(erreur) => {
                crate::journal::warn(&format!("connexion rejetée : {erreur}"));
            }
        }
    }
}

async fn verify_and_dispatch(
    serveur: NamedPipeServer,
    manifest: &ClientManifest,
    actor: &ActorHandle,
    prompt: &Arc<UnlockPrompt>,
) -> Result<(), verify::VerifyError> {
    let raw = serveur.as_raw_handle() as windows_sys::Win32::Foundation::HANDLE;
    // SAFETY: `raw` provient de `NamedPipeServer::as_raw_handle` sur une
    // instance dont `connect()` vient de réussir : c'est un HANDLE de pipe
    // serveur valide et actuellement connecté, vivant pour la durée de cet
    // appel (`serveur` n'est déplacé qu'après).
    let pid = unsafe { process::client_process_id(raw) }
        .map_err(verify::VerifyError::ProcessOpenFailed)?;
    let verifie = verify::verify_client_pid(pid, manifest)?;

    let actor = actor.clone();
    let prompt = Arc::clone(prompt);
    tokio::spawn(async move {
        crate::dispatch::run_connection(serveur, verifie.class, actor, prompt).await;
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn le_nom_du_pipe_incorpore_le_sid_et_l_etiquette() {
        assert_eq!(pipe_name("S-1-5-21-1", ""), r"\\.\pipe\sidvault-S-1-5-21-1");
        assert_eq!(
            pipe_name("S-1-5-21-1", "test42"),
            r"\\.\pipe\sidvault-S-1-5-21-1-test42"
        );
    }

    #[tokio::test]
    async fn une_instance_de_pipe_se_cree_sans_descripteur_de_securite() {
        let nom = format!(r"\\.\pipe\sidvault-diag-{}", std::process::id());
        let resultat = create_pipe_instance(&nom, std::ptr::null(), true);
        assert!(
            resultat.is_ok(),
            "échec sans descripteur : {:?}",
            resultat.err()
        );
    }

    /// Régression : `SECURITY_SQOS_PRESENT` n'a pas sa place dans
    /// `dwOpenMode` de `CreateNamedPipeW` — Windows le rejette avec
    /// `ERROR_INVALID_PARAMETER`, ce que ce test aurait détecté avant
    /// qu'aucun client ne puisse jamais se connecter en pratique.
    #[tokio::test]
    async fn une_instance_de_pipe_se_cree_avec_le_descripteur_de_securite_reel() {
        let sid = security::current_user_sid_string().unwrap();
        let (attributs, _garde) = security::pipe_security_attributes(&sid).unwrap();
        let nom = format!(r"\\.\pipe\sidvault-diag2-{}", std::process::id());
        let resultat = create_pipe_instance(&nom, &attributs, true);
        assert!(
            resultat.is_ok(),
            "échec avec descripteur : {:?}",
            resultat.err()
        );
    }
}
