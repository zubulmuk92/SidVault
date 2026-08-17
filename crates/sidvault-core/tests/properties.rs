//! Invariants de `sidvault-core`, vérifiés par exploration (spec §9).

use proptest::prelude::*;

use sidvault_core::crypto::kdf::Argon2Params;
use sidvault_core::generator::{
    generate_passphrase, generate_password, PassphrasePolicy, PasswordPolicy,
};
use sidvault_core::keyslot::Credentials;
use sidvault_core::model::{EntryId, EntryKind, EntryMeta, EntrySecret};
use sidvault_core::recovery::RecoveryKey;
use sidvault_core::rng::TestRng;
use sidvault_core::{LockedVault, UnlockedVault};

const MDP: &[u8] = b"un mot de passe maitre assez long";
const KEYFILE: &[u8] = &[0x42; 32];
const T0: i64 = 1_700_000_000_000;

/// Paramètres minimaux : ces tests vérifient des invariants, pas un coût.
fn params() -> Argon2Params {
    Argon2Params {
        m_kib: 8192,
        t: 1,
        p: 1,
    }
}

fn creds() -> Credentials<'static> {
    Credentials::PasswordKeyfile {
        password: MDP,
        keyfile: KEYFILE,
    }
}

/// Construit un coffre contenant les entrées décrites, et le sérialise.
///
/// Rend aussi la clé de récupération tirée à la création : les propriétés du
/// renouvellement en ont besoin pour vérifier que l'ancienne cesse d'ouvrir.
fn coffre_avec(entrees: &[(String, String)], graine: u8) -> (Vec<u8>, Vec<EntryId>, RecoveryKey) {
    let mut rng = TestRng::new(graine);
    let (mut coffre, recuperation) =
        UnlockedVault::create(MDP, KEYFILE, params(), T0, &mut rng).unwrap();

    let mut ids = Vec::new();
    for (titre, mot_de_passe) in entrees {
        let id = EntryId::generate(&mut rng);
        ids.push(id);
        let meta = EntryMeta {
            id,
            kind: EntryKind::Login,
            title: titre.clone(),
            urls: vec![],
            username: None,
            folder: None,
            tags: vec![],
            created_at: T0,
            updated_at: T0,
        };
        let secret = EntrySecret {
            password: Some(mot_de_passe.clone()),
            note: None,
            totp: None,
        };
        coffre.upsert(meta, &secret, T0, &mut rng).unwrap();
    }
    (coffre.serialize(&mut rng).unwrap(), ids, recuperation)
}

/// Jusqu'à 8 entrées, titres et mots de passe UTF-8 arbitraires non vides.
fn entrees() -> impl Strategy<Value = Vec<(String, String)>> {
    prop::collection::vec((".{1,40}", ".{1,60}"), 0..8)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]

    /// Tout coffre sérialisé se relit à l'identique.
    #[test]
    fn aller_retour_integral(entrees in entrees()) {
        let (octets, ids, _) = coffre_avec(&entrees, 1);
        let relu = LockedVault::parse(&octets).unwrap().unlock(&creds()).unwrap();

        prop_assert_eq!(relu.list().len(), entrees.len());
        for (id, (titre, mot_de_passe)) in ids.iter().zip(&entrees) {
            let meta = relu.list().iter().find(|m| m.id == *id).unwrap();
            prop_assert_eq!(&meta.title, titre);
            let revele = relu.reveal(id).unwrap();
            prop_assert_eq!(revele.password.as_ref(), Some(mot_de_passe));
        }
    }

    /// Toute modification d'un seul octet est détectée — jamais une
    /// ouverture silencieuse sur un contenu altéré.
    #[test]
    fn tout_octet_modifie_est_detecte(
        entrees in prop::collection::vec((".{1,20}", ".{1,20}"), 1..4),
        position in 0usize..4096,
        masque in 1u8..=255,
    ) {
        let (octets, ids, _) = coffre_avec(&entrees, 2);
        prop_assume!(position < octets.len());

        let mut altere = octets.clone();
        altere[position] ^= masque;
        prop_assume!(altere != octets);

        let resultat = LockedVault::parse(&altere).and_then(|v| v.unlock(&creds()));
        match resultat {
            Err(_) => {}
            Ok(coffre) => {
                // Une altération dans une zone non couverte reste possible si
                // et seulement si le contenu est rigoureusement inchangé.
                // `list()` ne reflète que l'index : il faut aussi déchiffrer au
                // moins un corps d'entrée, car `unlock` ne les ouvre pas et un
                // octet retourné dans un nonce ou un texte chiffré d'entrée
                // passerait sinon inaperçu.
                let intact = LockedVault::parse(&octets).unwrap().unlock(&creds()).unwrap();
                prop_assert_eq!(coffre.list(), intact.list(),
                    "octet {} altéré et pourtant index différent accepté", position);

                // `unlock` n'authentifie pas les corps d'entrées : chacun est
                // chiffré et scellé (AEAD) individuellement, et n'est ouvert
                // qu'à la demande. Une altération logée dans le nonce ou le
                // texte chiffré d'un corps n'est donc détectée qu'à sa
                // lecture — via l'échec d'authentification `reveal` renvoie
                // alors une erreur, ce qui est correct et déjà couvert par
                // `intact` réussissant toujours. Le seul résultat que cette
                // propriété doit refuser est un corps altéré qui s'ouvre tout
                // de même, avec un contenu différent de l'original : la vraie
                // ouverture silencieuse sur un contenu falsifié.
                for id in &ids {
                    if let Ok(revele) = coffre.reveal(id) {
                        let attendu = intact.reveal(id).unwrap();
                        prop_assert_eq!(
                            revele, attendu,
                            "octet {} altéré et pourtant entrée déchiffrée différente acceptée",
                            position
                        );
                    }
                }
            }
        }
    }

    /// Changer de mot de passe maître préserve intégralement le contenu.
    #[test]
    fn changement_de_mot_de_passe_preserve_le_contenu(entrees in entrees()) {
        let (octets, ids, _) = coffre_avec(&entrees, 3);
        let mut rng = TestRng::new(30);
        let mut coffre = LockedVault::parse(&octets).unwrap().unlock(&creds()).unwrap();

        let nouveau: &[u8] = b"un tout autre mot de passe maitre";
        coffre.change_master_password(nouveau, KEYFILE, params(), &mut rng).unwrap();
        let apres = coffre.serialize(&mut rng).unwrap();

        let relu = LockedVault::parse(&apres)
            .unwrap()
            .unlock(&Credentials::PasswordKeyfile { password: nouveau, keyfile: KEYFILE })
            .unwrap();

        prop_assert_eq!(relu.list().len(), entrees.len());
        for (id, (_, mot_de_passe)) in ids.iter().zip(&entrees) {
            let revele = relu.reveal(id).unwrap();
            prop_assert_eq!(revele.password.as_ref(), Some(mot_de_passe));
        }
    }

    /// L'ancien mot de passe n'ouvre plus rien après changement.
    #[test]
    fn l_ancien_mot_de_passe_ne_fonctionne_plus(entrees in entrees()) {
        let (octets, _, _) = coffre_avec(&entrees, 4);
        let mut rng = TestRng::new(40);
        let mut coffre = LockedVault::parse(&octets).unwrap().unlock(&creds()).unwrap();
        coffre.change_master_password(b"autre chose entierement", KEYFILE, params(), &mut rng)
            .unwrap();
        let apres = coffre.serialize(&mut rng).unwrap();

        prop_assert!(LockedVault::parse(&apres).unwrap().unlock(&creds()).is_err());
    }

    /// Renouveler la clé de récupération préserve intégralement le contenu, et
    /// laisse le mot de passe maître intact : c'est la même propriété que pour
    /// le changement de mot de passe, appliquée à l'autre facteur singulier.
    #[test]
    fn renouvellement_de_la_cle_de_recuperation_preserve_le_contenu(entrees in entrees()) {
        let (octets, ids, _) = coffre_avec(&entrees, 6);
        let mut rng = TestRng::new(60);
        let mut coffre = LockedVault::parse(&octets).unwrap().unlock(&creds()).unwrap();

        let nouvelle = coffre.renew_recovery_key(&mut rng).unwrap();
        let apres = coffre.serialize(&mut rng).unwrap();

        // Par la nouvelle clé de récupération, seule.
        let relu = LockedVault::parse(&apres)
            .unwrap()
            .unlock(&Credentials::Recovery { key: &nouvelle })
            .unwrap();
        prop_assert_eq!(relu.list().len(), entrees.len());
        for (id, (_, mot_de_passe)) in ids.iter().zip(&entrees) {
            let revele = relu.reveal(id).unwrap();
            prop_assert_eq!(revele.password.as_ref(), Some(mot_de_passe));
        }

        // Et par le mot de passe maître, que cette opération ne touche pas.
        let par_mot_de_passe = LockedVault::parse(&apres).unwrap().unlock(&creds()).unwrap();
        prop_assert_eq!(par_mot_de_passe.list().len(), entrees.len());
    }

    /// L'ancienne clé de récupération n'ouvre plus rien après renouvellement.
    #[test]
    fn l_ancienne_cle_de_recuperation_ne_fonctionne_plus(entrees in entrees()) {
        let (octets, _, ancienne) = coffre_avec(&entrees, 7);
        let mut rng = TestRng::new(70);
        let mut coffre = LockedVault::parse(&octets).unwrap().unlock(&creds()).unwrap();
        let nouvelle = coffre.renew_recovery_key(&mut rng).unwrap();
        prop_assert!(ancienne != nouvelle);
        let apres = coffre.serialize(&mut rng).unwrap();

        // Liée à une variable : `prop_assert!` reprend l'expression telle
        // quelle comme chaîne de format, et les accolades d'un littéral de
        // structure y seraient prises pour un champ à substituer.
        let ouvre_encore = LockedVault::parse(&apres)
            .unwrap()
            .unlock(&Credentials::Recovery { key: &ancienne })
            .is_ok();
        prop_assert!(!ouvre_encore);
    }

    /// Ajouter puis retirer un keyslot laisse le contenu intact.
    #[test]
    fn les_operations_sur_keyslots_sont_neutres(entrees in entrees()) {
        let (octets, ids, _) = coffre_avec(&entrees, 5);
        let mut rng = TestRng::new(50);
        let mut coffre = LockedVault::parse(&octets).unwrap().unlock(&creds()).unwrap();

        coffre.add_keyslot(
            &Credentials::Machine { password: MDP, machine_secret: &[0xAB; 32] },
            params(), 1234, &mut rng,
        ).unwrap();
        coffre.remove_keyslot(2).unwrap();
        let apres = coffre.serialize(&mut rng).unwrap();

        let relu = LockedVault::parse(&apres).unwrap().unlock(&creds()).unwrap();
        for (id, (_, mot_de_passe)) in ids.iter().zip(&entrees) {
            let revele = relu.reveal(id).unwrap();
            prop_assert_eq!(revele.password.as_ref(), Some(mot_de_passe));
        }
    }

    /// Aucune suite d'octets ne doit faire paniquer le parseur.
    #[test]
    fn le_parseur_ne_panique_jamais(octets in prop::collection::vec(any::<u8>(), 0..2048)) {
        let _ = LockedVault::parse(&octets);
    }

    /// Le générateur respecte toujours la longueur demandée.
    #[test]
    fn longueur_de_mot_de_passe_toujours_respectee(longueur in 4usize..=256) {
        let mut rng = TestRng::new(60);
        let politique = PasswordPolicy { length: longueur, ..Default::default() };
        let mot = generate_password(&politique, &mut rng).unwrap();
        prop_assert_eq!(mot.chars().count(), longueur);
    }

    /// Le générateur de phrases respecte toujours le nombre de mots.
    ///
    /// Le séparateur par défaut de `PassphrasePolicy` est `'.'`, pas `'-'` :
    /// la liste EFF contient quatre mots à trait d'union (`drop-down`,
    /// `felt-tip`, `t-shirt`, `yo-yo`), et découper sur `-` rendrait le
    /// résultat ambigu.
    #[test]
    fn nombre_de_mots_toujours_respecte(nombre in 1usize..=32) {
        let mut rng = TestRng::new(61);
        let politique = PassphrasePolicy { word_count: nombre, ..Default::default() };
        let phrase = generate_passphrase(&politique, &mut rng).unwrap();
        prop_assert_eq!(phrase.split('.').count(), nombre);
    }
}
