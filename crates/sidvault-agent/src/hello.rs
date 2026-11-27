//! Déverrouillage par Windows Hello : le fichier scellé et ses règles.
//!
//! # Ce que l'option change, et ce qu'elle ne change pas
//!
//! Activer Hello inscrit dans le coffre un keyslot `Hello` ouvert par un
//! secret aléatoire de 32 octets. Ce secret, avec sa date d'expiration, est
//! chiffré par la clé publique d'une clé Windows Hello de la machine et rangé
//! dans `hello.bin`, à côté du coffre. Le déchiffrer exige un geste Hello
//! (`crate::win32::hello`). Le mot de passe maître et le fichier-clé
//! continuent d'ouvrir le coffre, toujours : l'option ajoute une porte, elle
//! n'en retire aucune (`docs/conception/specs/2026-11-27-deverrouillage-windows-hello-design.md`).
//!
//! # Pourquoi l'expiration est scellée avec le secret
//!
//! Le mot de passe redevient obligatoire [`DUREE_VALIDITE_MS`] après le
//! dernier déverrouillage par mot de passe. Une date en clair se modifie d'un
//! éditeur hexadécimal ; scellée avec le secret, elle ne se prolonge qu'en
//! fabriquant un nouveau bloc, ce qui exige de connaître un secret que le
//! keyslot accepte, donc d'avoir déjà ouvert le coffre. La copie en clair du
//! fichier ne sert qu'à décider si la fenêtre **propose** le geste.

use std::io;
use std::sync::Arc;

use sidvault_core::rng::{random_array, OsRng};
use sidvault_proto::{policy, ErrorKind, Request, RequestKind, Response, TrustClass};
use zeroize::Zeroizing;

use crate::actor::ActorHandle;
use crate::journal;
use crate::store::VaultPaths;

/// Durée pendant laquelle Hello suffit, comptée depuis le dernier
/// déverrouillage par mot de passe : sept jours.
pub const DUREE_VALIDITE_MS: i64 = 7 * 24 * 3_600_000;

/// Signature des fichiers `hello.bin` de cette version.
const MAGIE: &[u8; 8] = b"SVHELLO1";

/// Taille du clair scellé : le secret puis l'expiration en `i64` LE.
const TAILLE_CLAIR: usize = 32 + 8;

/// Échec d'une opération Windows Hello.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErreurHello {
    /// L'utilisateur a fermé l'invite sans geste.
    Annule,
    /// La clé n'existe plus : Windows Hello a été réinitialisé, ou la clé
    /// supprimée.
    CleAbsente,
    /// Windows Hello n'est pas utilisable (aucun geste configuré, fournisseur
    /// absent, échec du système). Le détail est au journal.
    Indisponible,
}

/// Accès à Windows Hello, vu par l'agent. Un trait pour que toute la logique
/// se teste sans bureau interactif (`crate::win32::hello::HelloLogiciel`).
pub trait CoffreHello: Send + Sync + 'static {
    /// Crée (ou remplace) la clé de `label_id`, ce qui affiche l'invite, et
    /// rend sa clé publique au format `BCRYPT_RSAPUBLIC_BLOB`.
    fn creer_cle(&self, label_id: u64, fenetre: isize) -> Result<Vec<u8>, ErreurHello>;
    /// Déchiffre `chiffre` par la clé de `label_id`, ce qui affiche l'invite.
    fn dechiffrer(
        &self,
        label_id: u64,
        fenetre: isize,
        chiffre: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, ErreurHello>;
    /// Supprime la clé de `label_id`. Sans invite, sans échec visible :
    /// une clé déjà absente est le résultat voulu.
    fn supprimer_cle(&self, label_id: u64);
}

/// Contenu de `hello.bin`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FichierScelle {
    /// Relie le fichier à son keyslot et à sa clé Windows Hello.
    pub label_id: u64,
    /// Copie **indicative** de l'expiration scellée.
    pub expire_ms: i64,
    /// Clé publique, pour rescellement sans invite.
    pub cle_publique: Vec<u8>,
    /// `secret ‖ expire_ms`, chiffrés par `cle_publique`.
    pub chiffre: Vec<u8>,
}

impl FichierScelle {
    /// Sérialise : magie, `label_id`, `expire_ms`, puis deux blocs préfixés
    /// de leur longueur en `u32` LE.
    pub fn encoder(&self) -> Vec<u8> {
        let mut octets = Vec::with_capacity(32 + self.cle_publique.len() + self.chiffre.len());
        octets.extend_from_slice(MAGIE);
        octets.extend_from_slice(&self.label_id.to_le_bytes());
        octets.extend_from_slice(&self.expire_ms.to_le_bytes());
        for bloc in [&self.cle_publique, &self.chiffre] {
            octets.extend_from_slice(&(bloc.len() as u32).to_le_bytes());
            octets.extend_from_slice(bloc);
        }
        octets
    }

    /// Lit un fichier ; `None` pour tout contenu qui n'est pas exactement de
    /// cette forme. Un fichier illisible se traite comme un fichier absent :
    /// Hello n'est pas proposé, le mot de passe reste là.
    pub fn decoder(octets: &[u8]) -> Option<Self> {
        let reste = octets.strip_prefix(MAGIE)?;
        let (label, reste) = reste.split_first_chunk::<8>()?;
        let (expire, reste) = reste.split_first_chunk::<8>()?;
        let (cle_publique, reste) = lire_bloc(reste)?;
        let (chiffre, reste) = lire_bloc(reste)?;
        if !reste.is_empty() {
            return None;
        }
        Some(Self {
            label_id: u64::from_le_bytes(*label),
            expire_ms: i64::from_le_bytes(*expire),
            cle_publique: cle_publique.to_vec(),
            chiffre: chiffre.to_vec(),
        })
    }
}

fn lire_bloc(octets: &[u8]) -> Option<(&[u8], &[u8])> {
    let (longueur, reste) = octets.split_first_chunk::<4>()?;
    let longueur = u32::from_le_bytes(*longueur) as usize;
    (reste.len() >= longueur).then(|| reste.split_at(longueur))
}

/// Lit `hello.bin` ; `None` s'il est absent ou malformé.
pub fn lire(paths: &VaultPaths) -> Option<FichierScelle> {
    FichierScelle::decoder(&std::fs::read(paths.hello()).ok()?)
}

/// Écrit `hello.bin` par remplacement : un fichier à moitié écrit serait
/// illisible, donc traité comme absent, ce qui est sûr mais déroutant.
pub fn ecrire(paths: &VaultPaths, fichier: &FichierScelle) -> io::Result<()> {
    let destination = paths.hello();
    let temporaire = destination.with_extension("bin.tmp");
    std::fs::write(&temporaire, fichier.encoder())?;
    std::fs::rename(&temporaire, &destination)
}

/// Supprime `hello.bin`, s'il existe.
pub fn supprimer(paths: &VaultPaths) {
    if let Err(erreur) = std::fs::remove_file(paths.hello()) {
        if erreur.kind() != io::ErrorKind::NotFound {
            journal::warn(&format!("hello.bin n'a pas pu être supprimé : {erreur}"));
        }
    }
}

/// Clair à sceller : `secret ‖ expire_ms`.
pub fn clair(secret: &[u8; 32], expire_ms: i64) -> Zeroizing<Vec<u8>> {
    let mut octets = Zeroizing::new(Vec::with_capacity(TAILLE_CLAIR));
    octets.extend_from_slice(secret);
    octets.extend_from_slice(&expire_ms.to_le_bytes());
    octets
}

/// Inverse de [`clair`].
pub fn decouper(clair: &[u8]) -> Option<(Zeroizing<[u8; 32]>, i64)> {
    if clair.len() != TAILLE_CLAIR {
        return None;
    }
    let mut secret = Zeroizing::new([0u8; 32]);
    secret.copy_from_slice(&clair[..32]);
    let expire = i64::from_le_bytes(clair[32..].try_into().ok()?);
    Some((secret, expire))
}

/// Tire un nouveau secret et produit le fichier scellé correspondant.
pub fn nouveau_scellement(
    label_id: u64,
    cle_publique: Vec<u8>,
    maintenant_ms: i64,
) -> Result<(Zeroizing<[u8; 32]>, FichierScelle), ErreurHello> {
    let secret = Zeroizing::new(random_array::<32>(&mut OsRng));
    let expire_ms = maintenant_ms.saturating_add(DUREE_VALIDITE_MS);
    let chiffre = crate::win32::hello::sceller(&cle_publique, &clair(&secret, expire_ms))?;
    Ok((
        secret,
        FichierScelle {
            label_id,
            expire_ms,
            cle_publique,
            chiffre,
        },
    ))
}

/// Sert `EnableHello` et `DisableHello`, hors de l'acteur.
///
/// Même montage que `crate::unlock_prompt` : l'invite Windows Hello attend un
/// geste humain, et l'acteur doit continuer de servir les autres clients
/// pendant ce temps.
pub struct ServiceHello {
    coffre: Arc<dyn CoffreHello>,
    paths: VaultPaths,
}

impl ServiceHello {
    /// Construit le service.
    pub fn new(coffre: Arc<dyn CoffreHello>, paths: VaultPaths) -> Arc<Self> {
        Arc::new(Self { coffre, paths })
    }

    /// Accès Windows Hello partagé avec la fenêtre de déverrouillage.
    pub fn coffre(&self) -> Arc<dyn CoffreHello> {
        Arc::clone(&self.coffre)
    }

    async fn verifier_etat(
        actor: &ActorHandle,
        kind: RequestKind,
        class: TrustClass,
        correlation_id: u64,
    ) -> Option<Response> {
        let etat = match actor.request(class, Request::Status, correlation_id).await {
            Response::Status(info) => info.state,
            _ => return Some(Response::Error(ErrorKind::Internal)),
        };
        match policy::state_verdict(kind, etat) {
            policy::StateVerdict::Proceed => None,
            policy::StateVerdict::Refuse(erreur) => Some(Response::Error(erreur)),
            policy::StateVerdict::AlreadySatisfied => Some(Response::Ok),
        }
    }

    /// Active Hello : clé (invite), secret, keyslot, puis `hello.bin`.
    pub async fn activer(
        self: &Arc<Self>,
        actor: &ActorHandle,
        class: TrustClass,
        correlation_id: u64,
        fenetre: isize,
    ) -> Response {
        if let Some(refus) =
            Self::verifier_etat(actor, RequestKind::EnableHello, class, correlation_id).await
        {
            return refus;
        }
        let ancien = lire(&self.paths).map(|f| f.label_id);
        let label_id = u64::from_le_bytes(random_array::<8>(&mut OsRng));

        let coffre = Arc::clone(&self.coffre);
        let creation =
            tokio::task::spawn_blocking(move || coffre.creer_cle(label_id, fenetre)).await;
        let cle_publique = match creation {
            Ok(Ok(cle)) => cle,
            Ok(Err(erreur)) => {
                journal::info(&format!(
                    "activation de Windows Hello abandonnée : {erreur:?}"
                ));
                return Response::Error(ErrorKind::Internal);
            }
            Err(_) => return Response::Error(ErrorKind::Internal),
        };

        let (secret, fichier) =
            match nouveau_scellement(label_id, cle_publique, actor.now_ms().await) {
                Ok(paire) => paire,
                Err(_) => {
                    self.coffre.supprimer_cle(label_id);
                    return Response::Error(ErrorKind::Internal);
                }
            };

        if let Err(erreur) = actor.activer_hello(label_id, secret, ancien).await {
            self.coffre.supprimer_cle(label_id);
            return Response::Error(erreur);
        }
        if let Err(erreur) = ecrire(&self.paths, &fichier) {
            journal::warn(&format!("hello.bin n'a pas pu être écrit : {erreur}"));
            // Sans fichier, le keyslot ajouté n'ouvrirait jamais rien : il est
            // retiré plutôt que laissé en trompe-l'œil.
            let _ = actor.desactiver_hello(Some(label_id)).await;
            self.coffre.supprimer_cle(label_id);
            return Response::Error(ErrorKind::Internal);
        }
        if let Some(ancien) = ancien {
            self.coffre.supprimer_cle(ancien);
        }
        journal::info("Windows Hello activé");
        Response::Ok
    }

    /// Désactive Hello : keyslots, `hello.bin`, puis clé.
    pub async fn desactiver(
        self: &Arc<Self>,
        actor: &ActorHandle,
        class: TrustClass,
        correlation_id: u64,
    ) -> Response {
        if let Some(refus) =
            Self::verifier_etat(actor, RequestKind::DisableHello, class, correlation_id).await
        {
            return refus;
        }
        // Sans fichier lisible, on ne sait plus quel keyslot est celui de
        // cette machine : tous les keyslots Hello sont retirés, ce qui ne
        // fait perdre que des portes, jamais le coffre.
        let label = lire(&self.paths).map(|f| f.label_id);
        if let Err(erreur) = actor.desactiver_hello(label).await {
            return Response::Error(erreur);
        }
        supprimer(&self.paths);
        if let Some(label) = label {
            let coffre = Arc::clone(&self.coffre);
            let _ = tokio::task::spawn_blocking(move || coffre.supprimer_cle(label)).await;
        }
        journal::info("Windows Hello désactivé");
        Response::Ok
    }
}

/// Ce que la fenêtre de déverrouillage doit proposer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PropositionHello {
    /// Hello n'est pas activé sur cette machine.
    Aucune,
    /// Le geste est proposé (et lancé dès l'ouverture).
    Disponible,
    /// Le délai est écoulé : mot de passe requis.
    Expiree,
}

/// Décide de la proposition d'après la copie en clair de l'expiration.
pub fn proposition(paths: &VaultPaths, maintenant_ms: i64) -> PropositionHello {
    match lire(paths) {
        None => PropositionHello::Aucune,
        Some(f) if f.expire_ms > maintenant_ms => PropositionHello::Disponible,
        Some(_) => PropositionHello::Expiree,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn exemple() -> FichierScelle {
        FichierScelle {
            label_id: 0x0102_0304_0506_0708,
            expire_ms: 1_700_000_000_000,
            cle_publique: vec![1, 2, 3],
            chiffre: vec![9; 256],
        }
    }

    #[test]
    fn le_fichier_scelle_fait_l_aller_retour() {
        assert_eq!(
            FichierScelle::decoder(&exemple().encoder()),
            Some(exemple())
        );
    }

    #[test]
    fn un_fichier_tronque_allonge_ou_d_une_autre_version_est_ignore() {
        let octets = exemple().encoder();
        assert_eq!(FichierScelle::decoder(&octets[..octets.len() - 1]), None);
        let mut long = octets.clone();
        long.push(0);
        assert_eq!(FichierScelle::decoder(&long), None);
        let mut autre = octets;
        autre[7] = b'2';
        assert_eq!(FichierScelle::decoder(&autre), None);
    }

    #[test]
    fn le_clair_se_decoupe_en_secret_et_echeance() {
        let (secret, echeance) = decouper(&clair(&[7; 32], -5)).unwrap();
        assert_eq!(*secret, [7; 32]);
        assert_eq!(echeance, -5);
        assert!(decouper(&[0; 39]).is_none());
    }

    #[test]
    fn la_proposition_suit_la_presence_et_l_echeance_du_fichier() {
        let dir = tempfile::tempdir().unwrap();
        let paths = VaultPaths::at_root(dir.path().to_path_buf());
        assert_eq!(proposition(&paths, 0), PropositionHello::Aucune);
        ecrire(&paths, &exemple()).unwrap();
        assert_eq!(
            proposition(&paths, 1_699_999_999_999),
            PropositionHello::Disponible
        );
        assert_eq!(
            proposition(&paths, 1_700_000_000_000),
            PropositionHello::Expiree
        );
        supprimer(&paths);
        assert_eq!(proposition(&paths, 0), PropositionHello::Aucune);
    }

    /// Bout en bout avec le vrai acteur, un vrai coffre et le faux Hello : tout
    /// est réel sauf l'invite du système.
    mod parcours {
        use super::super::*;
        use crate::actor::{self, ActorConfig, IssueHello};
        use crate::clock::TestClock;
        use crate::idle::TestIdleSource;
        use crate::unlock_prompt::{ActorUnlockAttempt, IssueTentativeHello, UnlockAttempt};
        use crate::win32::hello::HelloLogiciel;
        use sidvault_proto::message::UnlockArgs;
        use sidvault_proto::response::KeyslotKindWire;
        use sidvault_proto::{SecretBlob, SecretText, VaultState};
        use std::time::Duration;

        const MDP: &str = "mot de passe de test pour Windows Hello, assez long";
        const CLE: &[u8] = &[0x44; 32];
        const T0: i64 = 1_700_000_000_000;

        struct Banc {
            _dir: tempfile::TempDir,
            paths: VaultPaths,
            horloge: TestClock,
            acteur: ActorHandle,
            faux: Arc<HelloLogiciel>,
            service: Arc<ServiceHello>,
        }

        impl Banc {
            async fn nouveau() -> Self {
                use sidvault_core::crypto::kdf::Argon2Params;
                use sidvault_core::rng::TestRng;
                use sidvault_core::UnlockedVault;

                let dir = tempfile::tempdir().unwrap();
                let paths = VaultPaths::at_root(dir.path().to_path_buf());
                let mut rng = TestRng::new(11);
                let params = Argon2Params {
                    m_kib: 8192,
                    t: 1,
                    p: 1,
                };
                let (mut coffre, _) =
                    UnlockedVault::create(MDP.as_bytes(), CLE, params, 0, &mut rng).unwrap();
                let octets = coffre.serialize(&mut rng).unwrap();
                crate::store::write_vault_atomically(&paths, &octets, T0).unwrap();

                let horloge = TestClock::new(T0);
                let acteur = actor::spawn(
                    ActorConfig {
                        paths: paths.clone(),
                        idle_timeout_ms: 600_000,
                        manifest_mode: sidvault_proto::ManifestMode::Development,
                    },
                    Arc::new(horloge.clone()),
                    Arc::new(TestIdleSource::new(0)),
                    Duration::from_secs(3_600),
                );
                let faux = Arc::new(HelloLogiciel::default());
                let service = ServiceHello::new(faux.clone(), paths.clone());
                Self {
                    _dir: dir,
                    paths,
                    horloge,
                    acteur,
                    faux,
                    service,
                }
            }

            async fn par_mot_de_passe(&self) {
                let reponse = self
                    .acteur
                    .request(
                        TrustClass::Terminal,
                        Request::Unlock(UnlockArgs {
                            master_password: SecretText::new(MDP.to_owned()),
                            keyfile: SecretBlob::new(CLE.to_vec()),
                        }),
                        1,
                    )
                    .await;
                assert_eq!(reponse, Response::Unlocked);
            }

            async fn verrouiller(&self) {
                self.acteur
                    .request(TrustClass::Terminal, Request::Lock, 2)
                    .await;
                assert_eq!(
                    self.acteur.current_state_via_status().await,
                    VaultState::Locked
                );
            }

            async fn activer(&self) -> Response {
                self.service
                    .activer(&self.acteur, TrustClass::Renderer, 3, 0)
                    .await
            }

            /// La fenêtre appelle `try_hello` depuis son propre thread, hors
            /// du runtime : reproduit ici par `spawn_blocking`.
            async fn geste(&self) -> IssueTentativeHello {
                let tentative =
                    ActorUnlockAttempt::new(self.acteur.clone(), tokio::runtime::Handle::current())
                        .avec_hello(self.faux.clone(), self.paths.clone());
                tokio::task::spawn_blocking(move || tentative.try_hello(0))
                    .await
                    .unwrap()
            }

            async fn slots_hello(&self) -> usize {
                match self
                    .acteur
                    .request(TrustClass::Terminal, Request::ListKeyslots, 4)
                    .await
                {
                    Response::Keyslots(liste) => liste
                        .iter()
                        .filter(|s| s.kind == KeyslotKindWire::Hello)
                        .count(),
                    autre => panic!("ListKeyslots : {autre:?}"),
                }
            }
        }

        #[tokio::test(flavor = "multi_thread")]
        async fn activer_puis_deverrouiller_par_hello_sans_mot_de_passe() {
            let banc = Banc::nouveau().await;
            assert_eq!(
                banc.activer().await,
                Response::Error(ErrorKind::VaultLocked)
            );

            banc.par_mot_de_passe().await;
            assert_eq!(banc.activer().await, Response::Ok);
            assert_eq!(banc.slots_hello().await, 1);
            assert_eq!(proposition(&banc.paths, T0), PropositionHello::Disponible);

            banc.verrouiller().await;
            assert_eq!(banc.geste().await, IssueTentativeHello::Deverrouille);
            assert_eq!(
                banc.acteur.current_state_via_status().await,
                VaultState::Unlocked
            );

            // Réactiver remplace la clé et le slot au lieu de les cumuler.
            assert_eq!(banc.activer().await, Response::Ok);
            assert_eq!(banc.slots_hello().await, 1);
            assert_eq!(banc.faux.nombre_de_cles(), 1);
        }

        #[tokio::test(flavor = "multi_thread")]
        async fn l_echeance_scellee_fait_foi_meme_si_la_copie_en_clair_est_falsifiee() {
            let banc = Banc::nouveau().await;
            banc.par_mot_de_passe().await;
            assert_eq!(banc.activer().await, Response::Ok);
            banc.verrouiller().await;

            let mut fichier = lire(&banc.paths).unwrap();
            fichier.expire_ms = i64::MAX;
            ecrire(&banc.paths, &fichier).unwrap();
            banc.horloge.advance_ms(DUREE_VALIDITE_MS);

            assert_eq!(banc.geste().await, IssueTentativeHello::Expire);
            assert_eq!(
                banc.acteur.current_state_via_status().await,
                VaultState::Locked
            );
        }

        #[tokio::test(flavor = "multi_thread")]
        async fn un_mot_de_passe_renouvelle_le_secret_et_l_echeance() {
            let banc = Banc::nouveau().await;
            banc.par_mot_de_passe().await;
            assert_eq!(banc.activer().await, Response::Ok);
            let avant = lire(&banc.paths).unwrap();
            banc.verrouiller().await;

            banc.horloge.advance_ms(DUREE_VALIDITE_MS + 1);
            assert_eq!(
                proposition(&banc.paths, crate::clock::Clock::now_ms(&banc.horloge)),
                PropositionHello::Expiree
            );
            banc.par_mot_de_passe().await;
            let apres = lire(&banc.paths).unwrap();
            assert_eq!(apres.label_id, avant.label_id);
            assert!(apres.expire_ms > avant.expire_ms);
            assert_eq!(banc.slots_hello().await, 1);
            banc.verrouiller().await;

            // L'ancien secret, même encore dans son délai, n'ouvre plus rien.
            let ancien = banc
                .faux
                .dechiffrer(avant.label_id, 0, &avant.chiffre)
                .unwrap();
            let (secret, _) = decouper(&ancien).unwrap();
            assert_eq!(
                banc.acteur.deverrouiller_hello(secret, i64::MAX).await,
                IssueHello::Refuse
            );
            assert_eq!(banc.geste().await, IssueTentativeHello::Deverrouille);
        }

        #[tokio::test(flavor = "multi_thread")]
        async fn desactiver_retire_slot_fichier_et_cle() {
            let banc = Banc::nouveau().await;
            banc.par_mot_de_passe().await;
            assert_eq!(banc.activer().await, Response::Ok);
            assert_eq!(
                banc.service
                    .desactiver(&banc.acteur, TrustClass::Renderer, 5)
                    .await,
                Response::Ok
            );
            assert_eq!(banc.slots_hello().await, 0);
            assert!(lire(&banc.paths).is_none());
            assert_eq!(banc.faux.nombre_de_cles(), 0);
        }

        #[tokio::test(flavor = "multi_thread")]
        async fn sans_fichier_lisible_desactiver_retire_tous_les_slots_hello() {
            let banc = Banc::nouveau().await;
            banc.par_mot_de_passe().await;
            assert_eq!(banc.activer().await, Response::Ok);
            std::fs::write(banc.paths.hello(), b"illisible").unwrap();
            assert_eq!(
                banc.service
                    .desactiver(&banc.acteur, TrustClass::Renderer, 6)
                    .await,
                Response::Ok
            );
            assert_eq!(banc.slots_hello().await, 0);
        }

        #[tokio::test(flavor = "multi_thread")]
        async fn invite_annulee_ou_cle_disparue_laissent_le_coffre_ferme() {
            let banc = Banc::nouveau().await;
            banc.par_mot_de_passe().await;
            assert_eq!(banc.activer().await, Response::Ok);
            banc.verrouiller().await;

            banc.faux.annuler_les_invites(true);
            assert_eq!(banc.geste().await, IssueTentativeHello::Annule);
            banc.faux.annuler_les_invites(false);
            banc.faux.oublier_les_cles();
            assert_eq!(banc.geste().await, IssueTentativeHello::Indisponible);
            assert_eq!(
                banc.acteur.current_state_via_status().await,
                VaultState::Locked
            );
            // Le mot de passe, lui, marche toujours.
            banc.par_mot_de_passe().await;
        }

        #[tokio::test(flavor = "multi_thread")]
        async fn un_fichier_impossible_a_ecrire_annule_l_activation() {
            let banc = Banc::nouveau().await;
            banc.par_mot_de_passe().await;
            // Un répertoire à la place du fichier : le remplacement échoue.
            std::fs::create_dir(banc.paths.hello()).unwrap();
            assert_eq!(banc.activer().await, Response::Error(ErrorKind::Internal));
            assert_eq!(banc.slots_hello().await, 0);
            assert_eq!(banc.faux.nombre_de_cles(), 0);
        }
    }
}
