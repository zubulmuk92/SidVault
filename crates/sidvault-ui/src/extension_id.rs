//! Validation d'un identifiant d'extension, du côté de la fenêtre.
//!
//! **Redite, et assumée.** La même règle vit dans
//! `sidvault_cli::commands::extension::normaliser_identifiant`, et c'est elle
//! qui décide : cette fenêtre lance le binaire, elle ne le lie pas. Lier
//! `sidvault-cli` depuis `sidvault-ui` ferait entrer dans cette fenêtre un
//! crate qui lit le fichier-clé et sait demander un mot de passe maître —
//! trois capacités dont elle n'a pas besoin, et `docs/design.md` §3 fait
//! appliquer cette frontière par le compilateur.
//!
//! Ce que cette copie apporte : ne pas faire apparaître une invite UAC pour
//! une faute de frappe. Elle ne décide de rien d'autre.

const PREFIXE_ORIGINE: &str = "chrome-extension://";

/// Rend l'origine complète, ou `None` si ce n'est pas un identifiant Chromium.
pub fn normaliser(brut: &str) -> Option<String> {
    let net = brut.trim();
    let net = net.strip_prefix(PREFIXE_ORIGINE).unwrap_or(net);
    let net = net.strip_suffix('/').unwrap_or(net);
    if net.len() != 32 || !net.bytes().all(|b| matches!(b, b'a'..=b'p')) {
        return None;
    }
    Some(format!("{PREFIXE_ORIGINE}{net}/"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepte_les_deux_formes_et_refuse_le_reste() {
        assert!(normaliser("abcdefghijklmnopabcdefghijklmnop").is_some());
        assert!(normaliser("chrome-extension://abcdefghijklmnopabcdefghijklmnop/").is_some());
        assert!(normaliser("").is_none());
        assert!(normaliser("trop-court").is_none());
        assert!(normaliser("qbcdefghijklmnopabcdefghijklmnop").is_none());
        assert!(normaliser("ABCDEFGHIJKLMNOPABCDEFGHIJKLMNOP").is_none());
    }
}
