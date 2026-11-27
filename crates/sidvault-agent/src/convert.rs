//! Conversions entre les types du protocole (`sidvault_proto`) et les types
//! du noyau (`sidvault_core`).
//!
//! Isolé ici pour qu'aucune autre partie de l'agent n'ait à se souvenir, par
//! exemple, que l'identifiant hexadécimal transporté par le protocole est en
//! minuscules et fait exactement 32 caractères.

use data_encoding::HEXLOWER;
use sidvault_core::keyslot::KeyslotKind;
use sidvault_core::model::{EntryId, EntryKind, EntryMeta};
use sidvault_core::vault::KeyslotInfo;
use sidvault_proto::response::{EntryKindWire, EntrySummary, KeyslotKindWire, KeyslotSummary};

/// Encode un identifiant d'entrée en hexadécimal minuscule.
pub fn entry_id_to_hex(id: &EntryId) -> String {
    HEXLOWER.encode(id.as_bytes())
}

/// Décode un identifiant d'entrée depuis sa forme hexadécimale. `None` si la
/// chaîne n'est pas exactement 32 caractères hexadécimaux minuscules
/// valides — jamais une panique sur une entrée fournie par un client.
pub fn entry_id_from_hex(hex: &str) -> Option<EntryId> {
    if hex.len() != 32 {
        return None;
    }
    let octets = HEXLOWER.decode(hex.as_bytes()).ok()?;
    let tableau: [u8; 16] = octets.try_into().ok()?;
    Some(EntryId::from_bytes(tableau))
}

fn entry_kind_to_wire(kind: EntryKind) -> EntryKindWire {
    match kind {
        EntryKind::Login => EntryKindWire::Login,
        EntryKind::SecureNote => EntryKindWire::SecureNote,
        EntryKind::CryptoWallet => EntryKindWire::CryptoWallet,
    }
}

/// Convertit une nature d'entrée du protocole vers le noyau.
pub fn entry_kind_from_wire(kind: EntryKindWire) -> EntryKind {
    match kind {
        EntryKindWire::Login => EntryKind::Login,
        EntryKindWire::SecureNote => EntryKind::SecureNote,
        EntryKindWire::CryptoWallet => EntryKind::CryptoWallet,
    }
}

/// Projette des métadonnées d'entrée du noyau vers leur forme sur le fil.
/// **Ne contient jamais de secret** : ces champs sont déjà ceux que le
/// noyau garde en clair dans l'index.
///
/// `origin_match` vaut toujours `None` ici : cette fonction ne connaît pas
/// l'origine déclarée par le client, seulement l'entrée. C'est
/// `sidvault_agent::actor::handle_list_entries`, qui a les deux, qui
/// renseigne ce champ après coup pour un client `Browser` — voir sa
/// documentation.
pub fn entry_meta_to_summary(meta: &EntryMeta, has_totp: bool) -> EntrySummary {
    EntrySummary {
        id: entry_id_to_hex(&meta.id),
        kind: entry_kind_to_wire(meta.kind),
        title: meta.title.clone(),
        username: meta.username.clone(),
        urls: meta.urls.clone(),
        folder: meta.folder.clone(),
        tags: meta.tags.clone(),
        created_at: meta.created_at,
        updated_at: meta.updated_at,
        has_totp,
        origin_match: None,
    }
}

fn keyslot_kind_to_wire(kind: KeyslotKind) -> KeyslotKindWire {
    match kind {
        KeyslotKind::PasswordKeyfile => KeyslotKindWire::PasswordKeyfile,
        KeyslotKind::Recovery => KeyslotKindWire::Recovery,
        KeyslotKind::Machine => KeyslotKindWire::Machine,
        KeyslotKind::PasswordYubikey => KeyslotKindWire::PasswordYubikey,
        KeyslotKind::Hello => KeyslotKindWire::Hello,
    }
}

/// Projette un keyslot du noyau vers sa forme sur le fil. **Ne porte jamais**
/// `wrapped`, `salt` ni `nonce` — voir la documentation de [`KeyslotInfo`].
pub fn keyslot_info_to_summary(info: &KeyslotInfo) -> KeyslotSummary {
    KeyslotSummary {
        index: info.index as u32,
        kind: keyslot_kind_to_wire(info.kind),
        label_id: info.label_id,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sidvault_core::rng::TestRng;

    #[test]
    fn identifiant_fait_un_aller_retour() {
        let mut rng = TestRng::new(1);
        let id = EntryId::generate(&mut rng);
        let hex = entry_id_to_hex(&id);
        assert_eq!(hex.len(), 32);
        assert_eq!(entry_id_from_hex(&hex), Some(id));
    }

    #[test]
    fn un_identifiant_malforme_ne_panique_jamais() {
        for texte in [
            "",
            "trop-court",
            "Z".repeat(32).as_str(),
            &"a".repeat(31),
            &"a".repeat(33),
        ] {
            assert_eq!(entry_id_from_hex(texte), None, "texte={texte}");
        }
    }
}
