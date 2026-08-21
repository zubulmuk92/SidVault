//! Ouverture et sauvegarde du coffre par ce CLI en mode direct.
//!
//! « Mode direct » : ce binaire lie `sidvault-core` et déchiffre le coffre
//! lui-même, ce que `docs/design.md` §5.2 point 3 autorise explicitement
//! pour un client `Terminal` — l'interdiction ne vise que l'interface
//! graphique et le proxy navigateur.

use std::path::Path;

use sidvault_core::keyslot::Credentials;
use sidvault_core::rng::Rng;
use sidvault_core::{LockedVault, UnlockedVault};

use crate::atomic_write::{self, WriteReport};
use crate::errors::CliError;
use crate::paths::VaultPaths;

/// Ouvre le coffre à `paths.vault()` avec le mot de passe maître et le
/// fichier-clé.
pub fn open(paths: &VaultPaths, master_password: &[u8]) -> Result<UnlockedVault, CliError> {
    let keyfile = crate::keyfile::read(paths.keyfile())?;
    open_with_keyfile(paths, master_password, &keyfile)
}

/// Même chose, mais avec un fichier-clé déjà lu par l'appelant.
///
/// Existe pour les commandes qui ont besoin des octets du fichier-clé pour
/// autre chose que la dérivation — le kit de récupération en reproduit le
/// contenu en code QR (`crate::recovery_kit`) — et qui ne doivent donc pas
/// avoir à le relire du disque une seconde fois, ce qui ferait vivre deux
/// tampons du même secret au même instant.
pub fn open_with_keyfile(
    paths: &VaultPaths,
    master_password: &[u8],
    keyfile: &[u8],
) -> Result<UnlockedVault, CliError> {
    if !paths.vault().exists() {
        return Err(CliError::VaultNotFound(paths.vault().to_path_buf()));
    }
    let octets = std::fs::read(paths.vault())?;

    let locked = LockedVault::parse(&octets)?;
    let creds = Credentials::PasswordKeyfile {
        password: master_password,
        keyfile,
    };
    let unlocked = locked.unlock(&creds)?;
    Ok(unlocked)
}

/// Sérialise et écrit le coffre, atomiquement, en sauvegardant l'ancien
/// contenu au préalable.
pub fn save(
    paths: &VaultPaths,
    vault: &mut UnlockedVault,
    rng: &mut impl Rng,
) -> Result<WriteReport, CliError> {
    let octets = vault.serialize(rng)?;
    let rapport =
        atomic_write::write_vault_atomically(paths.vault(), &paths.backups_dir(), &octets)?;
    Ok(rapport)
}

/// Sérialise le coffre, **vérifie que les facteurs fournis rouvrent
/// réellement le fichier obtenu**, et ne l'écrit qu'ensuite.
///
/// Réservé aux opérations qui réécrivent un keyslot : après un changement de
/// mot de passe maître ou un renouvellement de clé de récupération, le
/// facteur d'avant ne fonctionne plus. Un keyslot mal emballé ne se
/// découvrirait donc qu'au déverrouillage suivant, quand plus aucun facteur
/// n'ouvre le coffre — une perte totale et irréversible de tous les mots de
/// passe qu'il contient. Le prix de cette garantie est une dérivation Argon2id
/// de plus, payée une fois par rotation.
///
/// Ce que la vérification couvre, et que
/// [`UnlockedVault::verify_credentials`] seul ne couvrirait pas : les octets
/// candidats sont **réanalysés depuis zéro** (`LockedVault::parse`) puis
/// déverrouillés (`unlock`) comme le ferait une invocation future du
/// programme. Une erreur de sérialisation de l'en-tête, un `header_len`
/// incohérent avec le nombre de keyslots ou un index qui ne s'authentifie
/// plus sont donc attrapés ici, avant que le fichier ne prenne la place de
/// l'ancien.
///
/// La clé de coffre retrouvée depuis le keyslot réécrit est comparée en temps
/// constant à celle que `vault` tient déjà
/// ([`UnlockedVault::holds_same_vault_key`]) : les deux instances doivent
/// porter la même clé (spec §4.1), faute de quoi les corps d'entrées déjà
/// écrits ne se déchiffreraient plus.
///
/// # Ce que cela coûte, et pourquoi c'est payé volontiers
///
/// Une rotation paie quatre dérivations Argon2id au lieu d'une : l'ouverture
/// initiale, la fabrication du nouveau keyslot, la vérification que
/// `sidvault-core` en fait avant de l'installer, et le déverrouillage du
/// fichier candidat ici. À une cible de calibration d'environ 1,5 seconde
/// (`docs/design.md` §4.4), cela met une rotation à quelques secondes. La
/// comparaison de clé ci-dessous, elle, est gratuite. C'est le bon échange
/// pour une opération rare et délibérée : l'alternative est un keyslot faux
/// découvert quand plus aucun facteur n'ouvre le coffre.
pub fn save_verified(
    paths: &VaultPaths,
    vault: &mut UnlockedVault,
    verification: &Credentials,
    rng: &mut impl Rng,
) -> Result<WriteReport, CliError> {
    let octets = vault.serialize(rng)?;

    let relu = LockedVault::parse(&octets)
        .and_then(|verrouille| verrouille.unlock(verification))
        .map_err(|_| CliError::RewrapVerificationFailed)?;

    // L'identifiant du coffre ne change jamais (`docs/design.md` §4.1) : s'il
    // avait bougé, l'AAD de tout le fichier aurait changé avec lui.
    if relu.vault_id() != vault.vault_id() {
        return Err(CliError::RewrapVerificationFailed);
    }
    // Le coffre relu tient la clé de coffre obtenue depuis le keyslot réécrit.
    // La comparer à celle que `vault` détient déjà vérifie que ce keyslot rend
    // bien *cette* clé, et pas seulement qu'une ouverture AEAD a réussi.
    if !vault.holds_same_vault_key(&relu) {
        return Err(CliError::RewrapVerificationFailed);
    }
    // Les métadonnées ne sont pas secrètes et doivent survivre intactes à une
    // opération qui ne touche qu'un keyslot de 128 octets.
    if relu.list() != vault.list() {
        return Err(CliError::RewrapVerificationFailed);
    }
    // Chaque corps d'entrée doit s'ouvrir avec la clé retrouvée. Le clair
    // n'est ni comparé ni conservé — `EntrySecret` est `ZeroizeOnDrop` et
    // meurt à la fin du tour de boucle : la clé de coffre étant déjà prouvée
    // identique, une ouverture réussie suffit à établir que le contenu se
    // relira à l'identique.
    for meta in relu.list() {
        relu.reveal(&meta.id)
            .map_err(|_| CliError::RewrapVerificationFailed)?;
    }
    drop(relu);

    let rapport =
        atomic_write::write_vault_atomically(paths.vault(), &paths.backups_dir(), &octets)?;
    Ok(rapport)
}

/// Écrit un coffre tout neuf (`init`) : pas de sauvegarde possible puisqu'il
/// n'existe encore aucun fichier à cet emplacement.
pub fn save_new(
    vault_path: &Path,
    backups_dir: &Path,
    vault: &mut UnlockedVault,
    rng: &mut impl Rng,
) -> Result<WriteReport, CliError> {
    if vault_path.exists() {
        return Err(CliError::VaultAlreadyExists(vault_path.to_path_buf()));
    }
    let octets = vault.serialize(rng)?;
    let rapport = atomic_write::write_vault_atomically(vault_path, backups_dir, &octets)?;
    Ok(rapport)
}

/// Charge le magasin de graines de portefeuille, ou un magasin vide si le
/// fichier n'existe pas encore.
pub fn load_wallet_seeds(
    paths: &VaultPaths,
    vault: &UnlockedVault,
) -> Result<sidvault_core::wallet_seed::WalletSeedStore, CliError> {
    use sidvault_core::wallet_seed::WalletSeedStore;

    let chemin = paths.wallet_seeds();
    let key = vault.vault_key_for_wallet_seed();
    if !chemin.exists() {
        return Ok(WalletSeedStore::empty(*vault.vault_id()));
    }
    let octets = std::fs::read(&chemin)?;
    Ok(WalletSeedStore::load(&octets, key, *vault.vault_id())?)
}

/// Écrit le magasin de graines, atomiquement, **sans** passer par
/// `atomic_write::write_vault_atomically` : ce fichier n'entre délibérément
/// jamais dans la rotation de sauvegardes du coffre (`crate::paths`, voir la
/// documentation de `WALLET_SEEDS_FILE_NAME`) — une écriture temporaire puis
/// un renommage suffisent à empêcher qu'une coupure de courant laisse un
/// mélange de deux versions, sans disperser une graine dans un répertoire
/// que personne n'audite.
pub fn save_wallet_seeds(
    paths: &VaultPaths,
    vault: &UnlockedVault,
    magasin: &sidvault_core::wallet_seed::WalletSeedStore,
    rng: &mut impl Rng,
) -> Result<(), CliError> {
    use std::io::Write;

    let octets = magasin.save(vault.vault_key_for_wallet_seed(), rng)?;
    let chemin = paths.wallet_seeds();
    let tmp = chemin.with_extension("walletseeds.tmp");

    {
        let mut fichier = std::fs::File::create(&tmp)?;
        fichier.write_all(&octets)?;
        fichier.sync_all()?;
    }
    std::fs::rename(&tmp, &chemin)?;
    Ok(())
}
