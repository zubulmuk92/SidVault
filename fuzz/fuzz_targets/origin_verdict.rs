#![no_main]
//! Cible de fuzzing du comparateur d'origines (`sidvault_agent::origin`).
//!
//! Ce module *est* la défense anti-hameçonnage : c'est lui, et lui seul, qui
//! décide si un identifiant en clair part vers une page web. Son tableau
//! adverse est bon, mais un tableau ne couvre que ce que quelqu'un a imaginé —
//! d'où cette cible, qui vérifie des **invariants** plutôt qu'une liste de cas.
//!
//! # Ce qui est affirmé, au-delà de « ne panique pas »
//!
//! 1. `Allowed` implique que l'origine déclarée égale celle d'une URL
//!    enregistrée sur les **trois** composantes : schéma, hôte, port.
//! 2. `Allowed` implique un schéma `https`.
//! 3. `Allowed` implique que l'origine du cadre et celle du document de premier
//!    niveau sont la même — la règle de l'iframe tierce.
//! 4. Une origine de premier niveau vide n'est **jamais** `Allowed`.
//! 5. Le verdict est déterministe : deux appels identiques rendent le même.
//! 6. La forme canonique d'une origine analysée se réanalyse en elle-même.
//!    C'est ce qui rend fiable le `PartialEq` dérivé d'`Origin` : si deux
//!    écritures d'une même origine ne convergeaient pas vers un point fixe, la
//!    comparaison du point 1 pourrait rater une correspondance — ou en
//!    fabriquer une.
//!
//! # Le format d'entrée, et pourquoi il n'est pas des octets bruts
//!
//! Une suite d'octets aléatoire n'atteint jamais `github.com.evil.net` : elle
//! dépense son budget en bruit. L'entrée est donc lue comme du **texte, une
//! ligne par champ** :
//!
//! ```text
//! <origine déclarée par la page>
//! <origine du document de premier niveau>
//! <URL enregistrée 1>
//! <URL enregistrée 2>…
//! ```
//!
//! Dans chaque ligne, tout octet qui a sa place dans une origine se lit **tel
//! quel** — les graines du corpus s'écrivent et se relisent donc en texte clair,
//! recopiées du tableau adverse du module. Tout autre octet désigne un jeton de
//! [`JETONS`] : un seul octet suffit alors à produire `xn--`, `https://`,
//! `:8443`, un point homographe ou un caractère invisible, là où le fuzzer
//! devrait sinon fabriquer de l'UTF-8 multi-octet valide par chance.
//!
//! Deux sigils, enfin, rendent le verdict `Allowed` **atteignable** : sans eux
//! le fuzzer devrait maintenir trois lignes identiques au caractère près tout en
//! les mutant, et les invariants 1 à 3 ne seraient jamais exercés que par les
//! graines. Une ligne de sommet réduite à `=` reprend le texte du cadre à
//! l'identique, `^` le reprend avec sa casse ASCII inversée ; une ligne d'URL
//! enregistrée commençant par `=` part du texte du cadre et lui concatène le
//! reste de la ligne — un chemin légitime, ou bien `@evil.net`.

/// Outils de la cible. Regroupés dans un module pour ne porter qu'un seul
/// `cfg` : `sidvault-agent` lie Win32 sans conditionnel et ne se compile donc
/// que sous Windows.
#[cfg(windows)]
mod outils {
    use sidvault_agent::origin::{
        parse_declared_origin, parse_stored_url_origin, verdict, FillVerdict, Origin,
    };

    /// Caractères qui ont leur place dans une origine, et qui se lisent donc
    /// littéralement. `=` et `^` en sont **absents** : ils servent de sigils.
    const LITTERAUX: &str = "abcdefghijklmnopqrstuvwxyz\
                             ABCDEFGHIJKLMNOPQRSTUVWXYZ\
                             0123456789-.:/@[]?#_~%*+\\";

    /// Jetons désignés par tout octet qui n'est pas un caractère littéral.
    ///
    /// Choisis pour que le voisinage lexical d'un vrai nom de domaine soit à un
    /// octet de distance : c'est ce qui amène le fuzzer sur
    /// `github.com.evil.net` plutôt que sur du bruit.
    const JETONS: &[&str] = &[
        // Schémas, avec et sans leur séparateur.
        "https://",
        "http://",
        "ftp://",
        "javascript://",
        "://",
        // Étiquettes de nom, dont celles du tableau adverse du module.
        "github",
        "com",
        "net",
        "evil",
        "login",
        "www",
        "example",
        "xn--",
        // Ponctuation structurante.
        ".",
        "..",
        "-",
        "@",
        "/",
        "?",
        "#",
        "\\",
        "*",
        // Ports, y compris les écritures que le module doit refuser.
        ":",
        ":443",
        ":80",
        ":8443",
        ":0",
        ":00443",
        ":65536",
        // Littéraux d'adresse.
        "[",
        "]",
        "::1",
        "127.0.0.1",
        // Homographes et caractères invisibles : atteignables par un octet.
        "\u{2024}",
        "\u{ff0e}",
        "ı",
        "\u{0433}",
        "\u{200b}",
        "\u{feff}",
        // Blancs et contrôles, que le module doit refuser sans les rogner.
        " ",
        "\t",
        "\r",
        "\n",
        "\u{0}",
    ];

    /// Sigil d'une ligne de sommet valant « le texte du cadre, à l'identique ».
    /// Reconnu sur les octets **bruts**, avant toute traduction : `=` n'est pas
    /// un caractère littéral, et se traduirait donc en jeton.
    const MEME_QUE_LE_CADRE: &[u8] = b"=";
    /// Sigil d'une ligne de sommet valant « le texte du cadre, casse ASCII
    /// inversée » : deux écritures qui doivent se normaliser vers la même
    /// origine, donc autoriser le remplissage.
    const CADRE_EN_CASSE_INVERSEE: &[u8] = b"^";

    /// Borne la longueur d'un champ construit : `decouper` refuse au-delà de
    /// 2 048 octets, et fabriquer bien plus long ne teste rien de neuf.
    const MAX_CHAMP: usize = 4_096;

    /// Traduit une ligne d'octets en texte, littéral par littéral et jeton par
    /// jeton.
    fn texte(ligne: &[u8]) -> String {
        let mut sortie = String::new();
        for octet in ligne {
            if sortie.len() >= MAX_CHAMP {
                break;
            }
            match char::from(*octet) {
                c if LITTERAUX.contains(c) => sortie.push(c),
                _ => sortie.push_str(JETONS[usize::from(*octet) % JETONS.len()]),
            }
        }
        sortie
    }

    /// Découpe l'entrée en ses champs : cadre, sommet, URLs enregistrées.
    pub fn champs(donnees: &[u8]) -> (String, String, Vec<String>) {
        let mut lignes = donnees.split(|octet| *octet == b'\n');
        let cadre = texte(lignes.next().unwrap_or_default());

        let brut_sommet = lignes.next().unwrap_or_default();
        let sommet = if brut_sommet == MEME_QUE_LE_CADRE {
            cadre.clone()
        } else if brut_sommet == CADRE_EN_CASSE_INVERSEE {
            casse_inversee(&cadre)
        } else {
            texte(brut_sommet)
        };

        // Une URL enregistrée préfixée du sigil part de l'origine du cadre : le
        // reste de la ligne y est concaténé, ce qui produit les formes
        // légitimes (un chemin, une requête, un fragment) aussi bien que les
        // pièges (`@evil.net`).
        let stockees = lignes
            .map(|ligne| match ligne.strip_prefix(MEME_QUE_LE_CADRE) {
                Some(suite) => format!("{cadre}{}", texte(suite)),
                None => texte(ligne),
            })
            .collect();

        (cadre, sommet, stockees)
    }

    /// Inverse la casse ASCII, sans toucher au reste.
    fn casse_inversee(texte: &str) -> String {
        texte
            .chars()
            .map(|c| {
                if c.is_ascii_uppercase() {
                    c.to_ascii_lowercase()
                } else {
                    c.to_ascii_uppercase()
                }
            })
            .collect()
    }

    /// Les trois composantes, comparées une à une plutôt que par le `PartialEq`
    /// dérivé : c'est l'énoncé de l'invariant, et il ne doit pas dépendre de la
    /// même égalité que celle qu'il contrôle.
    fn memes(a: &Origin, b: &Origin) -> bool {
        a.scheme() == b.scheme() && a.host() == b.host() && a.port() == b.port()
    }

    /// Écriture canonique d'une origine : schéma, hôte, port toujours
    /// explicite.
    fn canonique(origine: &Origin) -> String {
        format!(
            "{}://{}:{}",
            origine.scheme(),
            origine.host(),
            origine.port()
        )
    }

    /// La forme canonique se réanalyse en la même origine (invariant 6).
    fn verifier_point_fixe(origine: &Origin, source: &str) {
        let ecriture = canonique(origine);
        let relue = parse_declared_origin(&ecriture).unwrap_or_else(|| {
            panic!("forme canonique {ecriture:?} illisible, venue de {source:?}")
        });
        assert!(
            memes(&relue, origine),
            "normalisation non idempotente : {source:?} → {ecriture:?} → \
             {}://{}:{}",
            relue.scheme(),
            relue.host(),
            relue.port()
        );
    }

    /// Applique la décision et contrôle les six invariants.
    pub fn verifier(cadre: &str, sommet: &str, stockees: &[String]) {
        let rendu = verdict(cadre, sommet, stockees);

        // Invariant 5. La fonction ne lit ni horloge, ni disque, ni
        // configuration : rien ne peut légitimement faire diverger deux appels.
        assert_eq!(
            rendu,
            verdict(cadre, sommet, stockees),
            "verdict non déterministe pour cadre={cadre:?} sommet={sommet:?}"
        );

        // Les deux analyseurs sont aussi exercés seuls : ils sont publics, donc
        // appelables sans passer par `verdict`.
        let origine_cadre = parse_declared_origin(cadre);
        let origine_sommet = parse_declared_origin(sommet);
        if let Some(origine) = &origine_cadre {
            verifier_point_fixe(origine, cadre);
        }
        if let Some(origine) = &origine_sommet {
            verifier_point_fixe(origine, sommet);
        }
        let origines_stockees: Vec<Origin> = stockees
            .iter()
            .filter_map(|url| {
                let origine = parse_stored_url_origin(url)?;
                verifier_point_fixe(&origine, url);
                Some(origine)
            })
            .collect();

        // Invariant 4.
        if sommet.is_empty() {
            assert_ne!(
                rendu,
                FillVerdict::Allowed,
                "sommet vide autorisé pour cadre={cadre:?}"
            );
        }

        if rendu != FillVerdict::Allowed {
            return;
        }

        // Invariant 2, avant tout le reste : un remplissage autorisé est un
        // remplissage HTTPS.
        let cadre_analyse =
            origine_cadre.unwrap_or_else(|| panic!("Allowed sans cadre analysable : {cadre:?}"));
        assert_eq!(
            cadre_analyse.scheme(),
            "https",
            "Allowed sur un schéma non HTTPS : {cadre:?}"
        );

        // Invariant 3.
        let sommet_analyse =
            origine_sommet.unwrap_or_else(|| panic!("Allowed sans sommet analysable : {sommet:?}"));
        assert!(
            memes(&cadre_analyse, &sommet_analyse),
            "Allowed dans une iframe tierce : cadre={cadre:?} sommet={sommet:?}"
        );

        // Invariant 1.
        assert!(
            origines_stockees
                .iter()
                .any(|stockee| memes(stockee, &cadre_analyse)),
            "Allowed sans URL enregistrée de même origine : cadre={cadre:?} \
             stockées={stockees:?}"
        );
    }
}

#[cfg(windows)]
libfuzzer_sys::fuzz_target!(|donnees: &[u8]| {
    let (cadre, sommet, stockees) = outils::champs(donnees);
    outils::verifier(&cadre, &sommet, &stockees);
});

// Hors Windows, `sidvault-agent` n'est pas dans le graphe de dépendances (voir
// `fuzz/Cargo.toml`) : la cible se construit, ne teste rien, et le dit.
#[cfg(not(windows))]
libfuzzer_sys::fuzz_target!(|_donnees: &[u8]| {});
