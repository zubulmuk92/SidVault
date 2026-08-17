//! Le côté client du pipe : transport, gestes, et nom du pipe.
//!
//! Rien dans ce sous-module ne connaît Tauri ni la fenêtre : la frontière est
//! délibérée, c'est elle qui rend ces gestes testables contre un agent réel sans
//! ouvrir de fenêtre (`tests/parcours_agent.rs`).

pub mod client;
pub mod liaison;
pub mod sid;

use crate::errors::UiError;

/// Résout le nom du pipe de l'agent pour l'utilisateur courant.
///
/// `instance_tag` suit la convention de l'agent (`--instance-tag`) : un suffixe
/// qui permet à un exécuteur de tests, ou à une vérification manuelle, de faire
/// coexister un agent isolé sans toucher à celui de l'utilisateur.
pub fn resolve_pipe_name(instance_tag: &str) -> Result<String, UiError> {
    let sid = sid::current_user_sid_string().map_err(|e| UiError::PipeNonResolu(e.to_string()))?;
    Ok(sid::pipe_name(&sid, instance_tag))
}
