//! Relance l'agent sous un jeton dépourvu de tout privilège, une fois, au
//! tout début du démarrage (P2, `docs/design.md` §2 et §10 : « agent en
//! processus à jeton restreint »).
//!
//! # Ce que ceci ferme, et ce que ça ne ferme pas
//!
//! Un jeton Windows porte, entre autres, une liste de **privilèges** —
//! `SeDebugPrivilege`, `SeBackupPrivilege`, `SeTakeOwnershipPrivilege`, etc.
//! — que peu de programmes ordinaires utilisent jamais, mais qu'un jeton de
//! session interactive porte par défaut. Un privilège comme
//! `SeDebugPrivilege` permettrait à qui l'exercerait d'ouvrir n'importe quel
//! processus du système, y compris à des fins de lecture de sa mémoire ; un
//! `SeBackupPrivilege` permettrait de lire un fichier en contournant sa
//! liste de contrôle d'accès. Aucun n'est jamais nécessaire à cet agent.
//!
//! Ce module ne défend donc pas contre un attaquant qui obtiendrait un accès
//! *au* processus de l'agent — la classe P2, code hostile déjà exécuté sous
//! le compte de l'utilisateur pendant que le coffre est déverrouillé, reste
//! hors du modèle de menace v1 (`docs/design.md` §2), et un tel code peut de
//! toute façon lire la mémoire de l'agent. Ce qu'il réduit, c'est ce que du
//! code qui parviendrait à s'exécuter **à l'intérieur** du processus de
//! l'agent — par injection de DLL malgré `crate::win32::mitigation`, par une
//! vulnérabilité de mémoire dans une dépendance — pourrait faire *au-delà*
//! de cette mémoire : sans privilèges, il ne peut pas se servir de l'agent
//! comme d'un tremplin vers le reste du système.
//!
//! # Le mécanisme : `CreateRestrictedToken` puis se relancer soi-même
//!
//! Windows n'offre aucun appel qui retire des privilèges au jeton du
//! processus **courant** une fois qu'il tourne : un jeton de processus est
//! fixé à sa création. La seule voie est donc de fabriquer un jeton
//! restreint à partir du jeton actuel (`CreateRestrictedToken`,
//! `DISABLE_MAX_PRIVILEGE` — retire tous les privilèges sauf
//! `SeChangeNotifyPrivilege`, que Windows n'autorise de toute façon jamais à
//! désactiver), puis de relancer ce même exécutable sous ce jeton
//! (`CreateProcessAsUserW`) et de laisser le processus d'origine, encore
//! doté de tous ses privilèges, se terminer aussitôt sans avoir rien fait
//! d'autre.
//!
//! **Pourquoi `CreateProcessAsUserW` réussit sans droits élevés.** Cet appel
//! exige normalement `SeAssignPrimaryTokenPrivilege` et
//! `SeIncreaseQuotaPrivilege` — que ce processus n'a aucune raison d'avoir.
//! Windows documente une exception précise, et c'est elle que ce module
//! exploite : ces deux privilèges ne sont pas exigés quand le jeton fourni
//! est une version restreinte du propre jeton primaire de l'appelant,
//! obtenue par `CreateRestrictedToken` — exactement ce cas.
//!
//! # Pourquoi seulement les privilèges, jamais les groupes ni les SID
//!
//! `CreateRestrictedToken` sait aussi désactiver des SID de groupe (rendre
//! `BUILTIN\Administrators` inopérant même si l'utilisateur en est membre)
//! ou poser une liste de SID restrictifs (exigés en plus des SID normaux
//! pour toute vérification d'accès — le niveau le plus strict, utilisé par
//! les processus de rendu des navigateurs). Aucun des deux n'est employé
//! ici. Le premier casserait silencieusement toute vérification future qui
//! se fierait à l'appartenance au groupe Administrateurs ; le second est
//! documenté par Microsoft lui-même comme pouvant faire échouer l'accès à
//! la station de fenêtre et au bureau si l'appelant n'a pas explicitement
//! réattribué les droits nécessaires dessus — ce qui casserait l'icône de
//! barre système et la fenêtre de déverrouillage. La seule réduction
//! retenue est donc celle qui ne peut, par construction, rien casser chez
//! un programme qui n'utilisait déjà aucun privilège.
//!
//! # Pourquoi en meilleur effort, jamais fatal
//!
//! Comme `crate::win32::mitigation`, dont ce module partage la philosophie :
//! un échec à n'importe quelle étape (jeton restreint non constructible,
//! relance refusée) est journalisé et l'agent continue de démarrer
//! **normalement, sous son jeton d'origine** plutôt que de refuser de
//! servir le coffre de son propriétaire pour un gain de défense en
//! profondeur.

#![allow(unsafe_code)]

use std::io;
use std::path::Path;
use std::ptr;

use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
use windows_sys::Win32::Security::{
    CreateRestrictedToken, DISABLE_MAX_PRIVILEGE, TOKEN_ADJUST_DEFAULT, TOKEN_ADJUST_SESSIONID,
    TOKEN_ASSIGN_PRIMARY, TOKEN_DUPLICATE, TOKEN_QUERY,
};
use windows_sys::Win32::System::Threading::{
    CreateProcessAsUserW, GetCurrentProcess, OpenProcessToken, PROCESS_INFORMATION, STARTUPINFOW,
};

use super::to_wide_null;

/// Argument qui marque un processus déjà relancé sous jeton restreint —
/// jamais interprété comme une preuve de sécurité, seulement comme un
/// garde-fou évitant une relance infinie. `StartupOptions::parse`
/// (`crate::run`) ignore déjà tout argument qu'il ne reconnaît pas
/// (`docs/j2a-implementation-plan.md`, décision 6), donc sa seule présence
/// ici ne change aucun autre comportement.
pub const ARGUMENT_DEJA_RESTREINT: &str = "--jeton-deja-restreint";

/// Vrai si `args` porte déjà [`ARGUMENT_DEJA_RESTREINT`].
pub fn deja_restreint(args: &[String]) -> bool {
    args.iter().any(|a| a == ARGUMENT_DEJA_RESTREINT)
}

/// Relance l'exécutable courant, avec les mêmes arguments plus le
/// garde-fou de relance, sous un jeton dépourvu de tout privilège
/// désactivable.
///
/// Rend `Ok(())` si la relance a réussi — l'appelant doit alors se terminer
/// **sans rien faire d'autre** : le nouveau processus prend le relais. Rend
/// `Err` si une étape a échoué, auquel cas l'appelant continue son
/// démarrage normalement, sous son jeton d'origine.
pub fn relancer_sous_jeton_restreint(args_actuels: &[String]) -> io::Result<()> {
    let exe = std::env::current_exe()?;

    let restreint = construire_jeton_restreint()?;
    let resultat = lancer_avec_jeton(&restreint, &exe, args_actuels);
    // SAFETY: `restreint` a été ouvert avec succès par
    // `construire_jeton_restreint`, jamais fermé ailleurs.
    unsafe { CloseHandle(restreint) };
    resultat
}

/// Construit un jeton restreint à partir du jeton primaire du processus
/// courant, en retirant tous les privilèges désactivables
/// (`DISABLE_MAX_PRIVILEGE`) — aucun SID de groupe désactivé, aucune liste
/// de SID restrictifs posée (voir la documentation de ce module).
fn construire_jeton_restreint() -> io::Result<HANDLE> {
    // `CreateRestrictedToken` ne prend aucun paramètre d'accès désiré pour
    // le nouveau jeton qu'il produit : les droits de la source déterminent
    // ceux du résultat. `TOKEN_DUPLICATE` seul — la précondition minimale
    // que documente `CreateRestrictedToken` — a produit un jeton restreint
    // que `CreateProcessAsUserW` refusait ensuite (`ERROR_ACCESS_DENIED`,
    // vérifié en conditions réelles) : les droits qu'exige *cet* appel-là
    // (`TOKEN_QUERY`, `TOKEN_ASSIGN_PRIMARY`, `TOKEN_ADJUST_DEFAULT`,
    // `TOKEN_ADJUST_SESSIONID`) doivent donc déjà être présents sur la
    // source, pas seulement sur ce que `CreateRestrictedToken` en dérive.
    // C'est aussi le jeu de droits que l'échantillon Microsoft historique
    // « DropMyRights » demande pour ce même motif.
    let droits_source = TOKEN_DUPLICATE
        | TOKEN_QUERY
        | TOKEN_ASSIGN_PRIMARY
        | TOKEN_ADJUST_DEFAULT
        | TOKEN_ADJUST_SESSIONID;

    let mut jeton_source: HANDLE = ptr::null_mut();
    // SAFETY: `GetCurrentProcess` est un pseudo-handle valide sans
    // fermeture requise ; `jeton_source` reçoit le HANDLE de résultat.
    let ok = unsafe { OpenProcessToken(GetCurrentProcess(), droits_source, &mut jeton_source) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }

    let mut jeton_restreint: HANDLE = ptr::null_mut();
    // SAFETY: `jeton_source` vient d'être ouvert avec succès ci-dessus ;
    // aucun SID ni privilège à désactiver n'est fourni (comptes à zéro,
    // pointeurs nuls) puisque seul `DISABLE_MAX_PRIVILEGE` est demandé ;
    // `jeton_restreint` reçoit le HANDLE de résultat.
    let ok = unsafe {
        CreateRestrictedToken(
            jeton_source,
            DISABLE_MAX_PRIVILEGE,
            0,
            ptr::null(),
            0,
            ptr::null(),
            0,
            ptr::null(),
            &mut jeton_restreint,
        )
    };
    let erreur_creation = if ok == 0 {
        Some(io::Error::last_os_error())
    } else {
        None
    };
    // SAFETY: `jeton_source` a été ouvert avec succès ci-dessus et n'est
    // plus utile après cet appel, qu'il ait réussi ou non.
    unsafe { CloseHandle(jeton_source) };

    match erreur_creation {
        Some(e) => Err(e),
        None => Ok(jeton_restreint),
    }
}

/// Lance `exe` sous `jeton`, avec `args_actuels` plus le garde-fou de
/// relance, sur le même bureau que le processus appelant (`winsta0\default`
/// — nécessaire pour que l'icône de barre système et la fenêtre de
/// déverrouillage restent accessibles au processus relancé).
fn lancer_avec_jeton(jeton: &HANDLE, exe: &Path, args_actuels: &[String]) -> io::Result<()> {
    let application = to_wide_null(&exe.to_string_lossy());

    let mut ligne_de_commande = quote_arg(&exe.to_string_lossy());
    for arg in args_actuels {
        ligne_de_commande.push(' ');
        ligne_de_commande.push_str(&quote_arg(arg));
    }
    ligne_de_commande.push(' ');
    ligne_de_commande.push_str(ARGUMENT_DEJA_RESTREINT);
    let mut ligne_de_commande_wide = to_wide_null(&ligne_de_commande);

    let mut bureau = to_wide_null(r"winsta0\default");

    let mut demarrage: STARTUPINFOW = unsafe { std::mem::zeroed() };
    demarrage.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
    demarrage.lpDesktop = bureau.as_mut_ptr();

    let mut info_processus: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };

    // SAFETY: `jeton` a les droits requis (voir `construire_jeton_restreint`
    // et la documentation de module sur le cas particulier que
    // `CreateProcessAsUserW` accorde à un jeton restreint du propre jeton
    // de l'appelant) ; `application` et `ligne_de_commande_wide` sont des
    // chaînes larges valides et vivantes pour la durée de l'appel ;
    // `demarrage.lpDesktop` pointe dans `bureau`, vivant jusqu'à la fin de
    // cette fonction ; `info_processus` reçoit les HANDLE de résultat, qui
    // ne sont utiles à personne ici et sont fermés immédiatement après.
    let ok = unsafe {
        CreateProcessAsUserW(
            *jeton,
            application.as_ptr(),
            ligne_de_commande_wide.as_mut_ptr(),
            ptr::null(),
            ptr::null(),
            0,
            0,
            ptr::null(),
            ptr::null(),
            &demarrage,
            &mut info_processus,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: les deux HANDLE viennent d'être remplis par l'appel réussi
    // ci-dessus, et rien d'autre dans ce processus n'en a besoin — le
    // nouveau processus tourne indépendamment de ces handles locaux.
    unsafe {
        CloseHandle(info_processus.hProcess);
        CloseHandle(info_processus.hThread);
    }
    Ok(())
}

/// Cite un argument selon la convention Windows (celle que
/// `CommandLineToArgvW`, donc `std::env::args`, sait relire) : sans
/// guillemets si l'argument ne contient ni espace, ni tabulation, ni
/// guillemet ; entre guillemets sinon, avec les antislashs doublés
/// immédiatement avant un guillemet ou avant la fermeture, jamais ailleurs.
///
/// Nécessaire ici parce que `CreateProcessAsUserW` prend une ligne de
/// commande déjà assemblée, à la différence de `std::process::Command` (qui
/// ne permet de toute façon pas de spécifier un jeton) : cette fonction est
/// ce que la bibliothèque standard fait pour nous d'ordinaire.
fn quote_arg(arg: &str) -> String {
    if !arg.is_empty()
        && !arg
            .chars()
            .any(|c| c == ' ' || c == '\t' || c == '\n' || c == '\x0b' || c == '"')
    {
        return arg.to_owned();
    }

    let mut sortie = String::from("\"");
    let caracteres: Vec<char> = arg.chars().collect();
    let mut i = 0;
    while i < caracteres.len() {
        let mut nb_antislashs = 0usize;
        while i < caracteres.len() && caracteres[i] == '\\' {
            nb_antislashs += 1;
            i += 1;
        }
        if i == caracteres.len() {
            sortie.extend(std::iter::repeat_n('\\', nb_antislashs * 2));
            break;
        } else if caracteres[i] == '"' {
            sortie.extend(std::iter::repeat_n('\\', nb_antislashs * 2 + 1));
            sortie.push('"');
            i += 1;
        } else {
            sortie.extend(std::iter::repeat_n('\\', nb_antislashs));
            sortie.push(caracteres[i]);
            i += 1;
        }
    }
    sortie.push('"');
    sortie
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deja_restreint_detecte_le_garde_fou() {
        assert!(!deja_restreint(&[
            "--instance-tag".to_owned(),
            "x".to_owned()
        ]));
        assert!(deja_restreint(&[
            "--instance-tag".to_owned(),
            "x".to_owned(),
            ARGUMENT_DEJA_RESTREINT.to_owned(),
        ]));
    }

    #[test]
    fn un_argument_simple_n_est_pas_cite() {
        assert_eq!(quote_arg("pentest"), "pentest");
        assert_eq!(quote_arg(ARGUMENT_DEJA_RESTREINT), ARGUMENT_DEJA_RESTREINT);
    }

    #[test]
    fn un_chemin_avec_espace_est_cite() {
        assert_eq!(
            quote_arg(r"C:\Program Files\SidVault\sidvault-agent.exe"),
            r#""C:\Program Files\SidVault\sidvault-agent.exe""#
        );
    }

    #[test]
    fn un_guillemet_interne_est_echappe() {
        assert_eq!(quote_arg(r#"a"b"#), r#""a\"b""#);
    }

    #[test]
    fn des_antislashs_avant_un_guillemet_sont_doubles() {
        // `\\"` doit devenir `\\\\"` (les deux antislashs originaux doublés)
        // suivi du guillemet échappé, pour que CommandLineToArgvW relise
        // exactement `\\"` comme deux antislashs littéraux puis un guillemet
        // littéral.
        assert_eq!(quote_arg(r#"a\\"b"#), r#""a\\\\\"b""#);
    }

    #[test]
    fn des_antislashs_en_fin_de_chaine_sont_doubles() {
        assert_eq!(quote_arg(r"a b\"), r#""a b\\""#);
    }
}
