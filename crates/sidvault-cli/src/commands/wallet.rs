//! `sidvault add-wallet` / `reveal-wallet-seed` — entrées de portefeuille
//! crypto.
//!
//! L'entrée elle-même (titre, adresse publique, note) suit le chemin
//! ordinaire, comme `commands::add` : ni l'une ni l'autre de ces valeurs
//! n'est un secret irrécupérable. La phrase mnémonique n'entre jamais dans ce
//! module — voir `sidvault_core::wallet_seed` et `crate::vault_ops`, seuls à
//! la manipuler.

use sidvault_core::model::EntryId;
use sidvault_core::rng::Rng;
use sidvault_core::UnlockedVault;

use crate::entry_input::{self, WalletFields};
use crate::errors::CliError;

/// Ajoute une entrée de portefeuille crypto et renvoie son identifiant.
pub fn add_wallet(
    vault: &mut UnlockedVault,
    fields: WalletFields,
    now_ms: i64,
    rng: &mut impl Rng,
) -> Result<EntryId, CliError> {
    let id = EntryId::generate(rng);
    let (meta, secret) = entry_input::assemble_wallet(fields, id, now_ms, now_ms)?;
    vault.upsert(meta, &secret, now_ms, rng)?;
    Ok(id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sidvault_core::crypto::kdf::Argon2Params;
    use sidvault_core::model::EntryKind;
    use sidvault_core::rng::TestRng;

    fn params() -> Argon2Params {
        Argon2Params {
            m_kib: 8192,
            t: 1,
            p: 1,
        }
    }

    fn champs() -> WalletFields {
        WalletFields {
            title: "Portefeuille".to_owned(),
            address: "bc1qexemple".to_owned(),
            note: String::new(),
        }
    }

    #[test]
    fn ajouter_un_portefeuille_le_rend_listable() {
        let mut rng = TestRng::new(1);
        let (mut coffre, _) =
            UnlockedVault::create(b"mdp maitre", &[7u8; 32], params(), 0, &mut rng).unwrap();

        let id = add_wallet(&mut coffre, champs(), 1_000, &mut rng).unwrap();

        assert_eq!(coffre.list().len(), 1);
        assert_eq!(coffre.list()[0].id, id);
        assert_eq!(coffre.list()[0].kind, EntryKind::CryptoWallet);
        assert_eq!(coffre.list()[0].username.as_deref(), Some("bc1qexemple"));
    }

    #[test]
    fn titre_vide_n_ajoute_rien() {
        let mut rng = TestRng::new(2);
        let (mut coffre, _) =
            UnlockedVault::create(b"mdp maitre", &[7u8; 32], params(), 0, &mut rng).unwrap();

        let mut champs_invalides = champs();
        champs_invalides.title = String::new();
        assert!(add_wallet(&mut coffre, champs_invalides, 0, &mut rng).is_err());
        assert!(coffre.list().is_empty());
    }
}
