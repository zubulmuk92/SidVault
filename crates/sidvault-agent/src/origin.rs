//! Règles d'origine du remplissage automatique (`docs/design.md` §6.2).
//!
//! # Ce module *est* la défense anti-hameçonnage
//!
//! `docs/design.md` §6.1 est explicite : l'extension observe la page et dit
//! *quel champ* remplir, l'**agent** décide *s'il a le droit* de répondre. La
//! décision est ici, dans le processus Rust, et nulle part ailleurs. Un défaut
//! permissif dans cette fonction n'est pas un défaut parmi d'autres : c'est la
//! vulnérabilité entière, puisque le seul rempart entre une page hostile et un
//! mot de passe est la comparaison écrite plus bas.
//!
//! Toutes les règles sont donc **fermées par défaut** : ce qui n'est pas
//! reconnu est refusé, jamais toléré au bénéfice du doute.
//!
//! # Les deux côtés de la comparaison ne sont pas symétriques
//!
//! | | Origine déclarée par le client | URL enregistrée dans l'entrée |
//! |---|---|---|
//! | Provenance | une page web, par le proxy — **hostile par hypothèse** | l'utilisateur, dans son propre coffre |
//! | Forme acceptée | exactement `schéma://hôte[:port]` | une URL complète, dont seule l'origine est retenue |
//! | Chemin, requête, fragment | **refusés**, la trame n'est pas une origine | ignorés, ils ne participent à aucune comparaison |
//!
//! C'est la lecture exacte de « comparer le schéma, l'hôte et le port, jamais
//! un chemin » : côté client, la valeur *doit être* une origine — c'est ce que
//! rend `location.origin` d'un navigateur — et tolérer un chemin obligerait ce
//! module à faire de l'analyse d'URL sur une entrée hostile, donc à ouvrir la
//! porte aux différentiels d'analyse. Côté coffre, l'utilisateur enregistre
//! `https://github.com/login?next=/`, et il serait absurde de lui refuser un
//! remplissage pour cela.
//!
//! # Les six décisions prises ici, et pourquoi
//!
//! 1. **Égalité exacte de l'hôte, jamais un suffixe, jamais un joker.**
//!    `evil-github.com` ne correspond pas à `github.com`,
//!    `github.com.evil.net` non plus, et `login.github.com` non plus.
//!    C'est **plus strict** que `docs/design.md` §6.2 point 1, qui prescrit
//!    une comparaison sur le domaine enregistrable (eTLD+1) via la Public
//!    Suffix List : voir la note en fin de module.
//! 2. **HTTPS obligatoire** (§6.2 point 2). Une origine `http://` est refusée
//!    d'entrée, ce qui règle du même coup la rétrogradation de schéma : une
//!    entrée enregistrée en `https://` ne peut pas se remplir sur `http://`.
//!    Et comme les schémas se comparent ensuite terme à terme, une entrée
//!    enregistrée en `http://` ne se remplit jamais nulle part.
//! 3. **Hôte insensible à la casse ASCII, et ASCII seulement.** Tout hôte
//!    portant un octet non ASCII est refusé, des deux côtés. La comparaison
//!    opère donc toujours sur la forme punycode, comme §6.2 l'exige, sans
//!    qu'aucun code de ce dépôt n'ait à convertir de l'Unicode vers de
//!    l'ASCII — donc sans qu'aucun bogue de conversion ne puisse créer une
//!    correspondance. `xn--80ak6aa92e.com` reste `xn--80ak6aa92e.com` et
//!    n'égale jamais `apple.com` : la confusion homographe devient
//!    structurellement impossible plutôt que détectée.
//! 4. **Un point final est retiré, des deux côtés.** `github.com.` et
//!    `github.com` désignent le même nom DNS. Ce retrait ne peut jamais faire
//!    correspondre deux noms distincts — il n'unifie que la forme absolue et
//!    la forme relative du **même** nom — donc il n'affaiblit rien, là où le
//!    refuser couperait un remplissage légitime sans que l'utilisateur puisse
//!    comprendre pourquoi. Deux points finaux, en revanche, sont refusés.
//! 5. **Le port par défaut du schéma est le même port.** `https://x` et
//!    `https://x:443` sont la même origine, comme pour tout navigateur et pour
//!    la RFC 6454. Les distinguer ne protégerait de rien — c'est le même point
//!    d'accès sur le même hôte — et refuserait un remplissage à qui a
//!    enregistré le port explicitement. `https://x:8443` reste, lui, une autre
//!    origine.
//! 6. **Une entrée sans URL exploitable ne se remplit jamais.** Aucune URL,
//!    une URL vide, une URL illisible : pas de correspondance possible, donc
//!    refus. Une entrée à plusieurs URLs correspond si **l'une** d'elles a
//!    l'origine voulue, et une URL illisible parmi elles est ignorée plutôt
//!    que fatale.
//!
//! # Écart assumé avec `docs/design.md` §6.2 point 1
//!
//! Le document liant prescrit une comparaison sur le domaine enregistrable
//! (eTLD+1) par la Public Suffix List, avec pour exemple
//! `login.example.co.uk` correspondant à `example.co.uk`. Ce module compare
//! l'hôte entier. L'écart est **dans le sens restrictif** : tout ce que ce
//! module accepte, une comparaison eTLD+1 l'accepterait aussi. Il refuse en
//! revanche le remplissage sur un sous-domaine non enregistré, ce que le
//! document autoriserait.
//!
//! Trois raisons, et une conséquence à trancher ailleurs :
//!
//! - une comparaison eTLD+1 exige une Public Suffix List **embarquée**, donc
//!   un fichier de données figé au jour de la compilation dans un produit qui
//!   s'interdit tout appel réseau : une liste périmée est un risque de
//!   sécurité silencieux, du côté permissif ;
//! - accepter `login.example.co.uk` pour une entrée `example.co.uk` accorde le
//!   mot de passe à tout sous-domaine, donc à quiconque obtient un
//!   sous-domaine hébergé chez la même organisation ;
//! - le coût du choix strict est visible et réparable par l'utilisateur —
//!   ajouter l'URL exacte à son entrée — là où le coût du choix permissif
//!   serait invisible.
//!
//! `docs/design.md` §6.2 point 1 mérite donc un amendement, et ce module ne
//! peut pas le faire lui-même : voir le rapport de ce jalon.
//!
//! # 7. Aucun remplissage dans une iframe d'origine tierce
//!
//! `docs/design.md` §6.2 point 4. Le remplissage est refusé dès que l'origine
//! du cadre porteur du formulaire diffère de celle du document de premier
//! niveau — celle que l'utilisateur lit dans sa barre d'adresse.
//!
//! Ce contrôle porte sur le **contexte de la demande** et non sur le contenu
//! du coffre : il précède donc la comparaison aux URLs enregistrées, et une
//! iframe `github.com` incrustée dans une page `evil.net` est refusée bien que
//! son origine corresponde parfaitement à l'entrée. C'est précisément le cas
//! que la règle existe pour couvrir.
//!
//! Une origine de premier niveau absente est **refusée**, jamais supposée
//! égale à celle du cadre : la supposer offrirait à tout client un
//! contournement gratuit consistant à omettre le champ.
//!
//! # Ces sept règles gouvernent **deux** messages, et pas un seul
//!
//! `FillCredential` d'abord, `TotpCode` ensuite — ce dernier depuis que
//! `docs/design.md` §6.2 point 6 a été implémenté. Rien n'est spécialisé pour
//! l'un ou pour l'autre : c'est [`verdict`], le même appel avec les mêmes
//! entrées, qui décide dans les deux cas. Il n'existe **pas** de second
//! comparateur, plus permissif, réservé au code à usage unique, et il ne doit
//! jamais en exister — le nom des types de ce module (`FillVerdict`,
//! `FillRefusal`) dit d'où ils viennent, pas à quoi ils se limitent.
//!
//! La raison de cette symétrie tient en une phrase : **c'est le code, et non la
//! graine, qui sert à se connecter.** Protéger la graine — `RevealTotpConfig`
//! est fermé à la classe `Browser` — tout en distribuant les codes revenait à
//! verrouiller la porte en laissant les clés sur le palier. `ListEntries` étant
//! lui aussi ouvert à `Browser`, un client de cette classe pouvait énumérer le
//! coffre puis réclamer le second facteur vivant de chaque entrée, en continu.
//!
//! Ce que ce module ne décide pas, en revanche, c'est **quelles classes doivent
//! déclarer une origine**. Il ne connaît pas `TrustClass` et n'a pas à le
//! connaître : une origine obligatoire pour `Browser` et interdite pour
//! `Terminal` et `Renderer` (`docs/j2a-spec.md` §5.2) est une règle sur le
//! demandeur, pas sur les origines, et elle vit là où la classe est connue —
//! `crate::actor`.

/// Origine canonique : un schéma, un hôte, un port. Rien d'autre — jamais un
/// chemin, jamais une requête, jamais un fragment.
///
/// Deux origines sont égales si et seulement si leurs trois composantes le
/// sont, après la normalisation décrite en tête de module. `PartialEq` dérivé
/// **est** la règle de comparaison : il n'existe pas de seconde fonction qui
/// pourrait en diverger.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Origin {
    /// Schéma en minuscules ASCII.
    scheme: String,
    /// Hôte en minuscules ASCII, sans point final.
    host: String,
    /// Port, **toujours explicite** : le port par défaut du schéma y est
    /// inscrit plutôt que laissé absent, ce qui rend `https://x` et
    /// `https://x:443` structurellement égaux au lieu de dépendre d'une
    /// comparaison qui saurait les rapprocher.
    port: u16,
}

impl Origin {
    /// Schéma, en minuscules.
    pub fn scheme(&self) -> &str {
        &self.scheme
    }

    /// Hôte, en minuscules ASCII et sans point final.
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Port effectif.
    pub fn port(&self) -> u16 {
        self.port
    }
}

/// Raison d'un refus de remplissage.
///
/// Sert le **journal local** de l'agent, jamais la réponse au demandeur :
/// `sidvault_proto::ErrorKind::ClientNotAllowed` est la même dans les six
/// cas, pour qu'une page hostile ne cartographie pas la règle par essais
/// successifs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FillRefusal {
    /// L'origine déclarée n'est pas une origine analysable.
    UnreadableOrigin,
    /// L'origine déclarée n'est pas en HTTPS (`docs/design.md` §6.2 point 2).
    SchemeNotHttps,
    /// L'entrée ne porte aucune URL exploitable.
    NoStoredUrl,
    /// Aucune URL de l'entrée n'a cette origine.
    DifferentOrigin,
    /// Le formulaire est dans une iframe d'origine tierce
    /// (`docs/design.md` §6.2 point 4).
    ThirdPartyFrame,
    /// Le client n'a pas déclaré l'origine du document de premier niveau, donc
    /// rien ne permet de savoir si le formulaire est incrusté chez un tiers.
    ///
    /// Refusé plutôt que supposé de premier niveau : supposer offrirait à
    /// n'importe quel client un contournement de la règle précédente
    /// consistant à simplement omettre le champ.
    MissingTopOrigin,
}

impl FillRefusal {
    /// Libellé français pour le journal local. Ne contient jamais l'origine
    /// elle-même — l'appelant la journalise séparément, après assainissement.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::UnreadableOrigin => "refusé : origine déclarée illisible",
            Self::SchemeNotHttps => "refusé : origine non HTTPS",
            Self::NoStoredUrl => "refusé : entrée sans URL exploitable",
            Self::DifferentOrigin => "refusé : origine différente de celle enregistrée",
            Self::ThirdPartyFrame => "refusé : formulaire dans une iframe d'origine tierce",
            Self::MissingTopOrigin => "refusé : origine de premier niveau non déclarée",
        }
    }
}

/// Verdict d'une demande de remplissage.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FillVerdict {
    /// L'origine déclarée correspond exactement à celle d'une URL enregistrée.
    Allowed,
    /// Refus, avec sa raison à l'intention du journal local.
    Refused(FillRefusal),
}

/// Schéma imposé par `docs/design.md` §6.2 point 2.
const SCHEMA_EXIGE: &str = "https";

/// Longueur maximale d'un nom d'hôte, en octets (RFC 1035).
const MAX_HOTE: usize = 253;

/// Un remplissage est-il autorisé pour cette origine et ces URLs
/// enregistrées ?
///
/// C'est **la** fonction de décision. Elle ne lit ni horloge, ni disque, ni
/// configuration : le même couple d'entrées rend toujours le même verdict, ce
/// qui la rend exhaustivement testable — voir le tableau adverse en fin de
/// module.
pub fn verdict(
    declared_origin: &str,
    declared_top_origin: &str,
    stored_urls: &[String],
) -> FillVerdict {
    let Some(origine) = parse_declared_origin(declared_origin) else {
        return FillVerdict::Refused(FillRefusal::UnreadableOrigin);
    };

    // §6.2 point 2, vérifié séparément de l'analyse : le journal distingue
    // « je n'ai pas compris » de « j'ai compris, et c'est du HTTP ».
    if origine.scheme != SCHEMA_EXIGE {
        return FillVerdict::Refused(FillRefusal::SchemeNotHttps);
    }

    // §6.2 point 4 : aucun remplissage dans une iframe d'origine tierce.
    //
    // Le contrôle porte sur le **contexte de la demande**, pas sur le contenu
    // du coffre : il précède donc la comparaison aux URLs enregistrées, et un
    // formulaire incrusté chez un tiers est refusé même quand son origine
    // correspond parfaitement à une entrée. C'est le point : l'utilisateur lit
    // l'origine de premier niveau dans sa barre d'adresse, et c'est à celle-là
    // qu'il croit confier ses identifiants.
    //
    // Une origine de premier niveau vide signifie « client qui ne la déclare
    // pas » — refusé, jamais supposée égale à celle du cadre.
    if declared_top_origin.is_empty() {
        return FillVerdict::Refused(FillRefusal::MissingTopOrigin);
    }
    let Some(sommet) = parse_declared_origin(declared_top_origin) else {
        return FillVerdict::Refused(FillRefusal::UnreadableOrigin);
    };
    if sommet != origine {
        return FillVerdict::Refused(FillRefusal::ThirdPartyFrame);
    }

    let mut au_moins_une_url_lisible = false;
    for url in stored_urls {
        let Some(enregistree) = parse_stored_url_origin(url) else {
            continue;
        };
        au_moins_une_url_lisible = true;
        if enregistree == origine {
            return FillVerdict::Allowed;
        }
    }

    if au_moins_une_url_lisible {
        FillVerdict::Refused(FillRefusal::DifferentOrigin)
    } else {
        FillVerdict::Refused(FillRefusal::NoStoredUrl)
    }
}

/// Analyse une origine **déclarée par un client**.
///
/// N'accepte qu'exactement `schéma://hôte[:port]`. Tout le reste est refusé :
/// un chemin même réduit à `/`, une requête, un fragment, un identifiant
/// d'utilisateur, un espace, un caractère de contrôle. Voir la table
/// d'asymétrie en tête de module pour la raison de cette sévérité.
pub fn parse_declared_origin(texte: &str) -> Option<Origin> {
    let (schema, autorite, reste) = decouper(texte)?;
    if !reste.is_empty() {
        return None;
    }
    origine_depuis(schema, autorite)
}

/// Analyse une URL **enregistrée dans le coffre** et n'en retient que
/// l'origine : le chemin, la requête et le fragment sont écartés sans jamais
/// participer à une comparaison.
pub fn parse_stored_url_origin(texte: &str) -> Option<Origin> {
    let (schema, autorite, _reste) = decouper(texte.trim())?;
    origine_depuis(schema, autorite)
}

/// Une origine enregistrée est-elle « voisine » d'une origine déclarée ?
///
/// Port de `estVoisine` (`extension/src/commun/origine.js`), à l'identique :
/// un hôte est voisin d'un autre à la frontière d'une étiquette —
/// `guichet.exemple.fr` est voisine de `exemple.fr`, et
/// `exemple.fr.malveillant.net` ne l'est **pas**, parce que
/// `malveillant.net` n'est pas un suffixe d'étiquette de `exemple.fr`, et
/// l'inverse non plus. **Ce n'est pas un domaine enregistrable** : aucune
/// Public Suffix List n'est consultée ici, pas plus que côté extension (voir
/// l'écart assumé en tête de module) — `exemple.co.uk` et `autre.co.uk` ne
/// sont donc pas voisines, alors qu'un calcul eTLD+1 les rapprocherait de
/// `co.uk`.
///
/// # Ce que cette relation autorise, et ce qu'elle n'autorise pas
///
/// **Rien.** `ListEntries` (`sidvault_agent::actor::handle_list_entries`)
/// s'en sert pour **montrer** à un client `Browser` qu'une entrée a un
/// rapport visible avec la page courante, jamais pour la lui **remplir** :
/// [`verdict`] reste seul à décider d'un remplissage, et il n'appelle jamais
/// cette fonction — l'égalité exacte de [`Origin`], via `PartialEq`, y
/// suffit toujours.
///
/// # Pourquoi elle prend deux [`Origin`] déjà analysées
///
/// Toute la sévérité de l'analyse — y compris l'absence, volontaire, d'un
/// filtre HTTPS ici : contrairement à [`verdict`], `ListEntries` ne restreint
/// pas à un schéma, puisqu'il ne s'agit que de montrer une entrée, jamais de
/// remplir un secret — vit dans [`parse_declared_origin`] et
/// [`parse_stored_url_origin`], une fois pour toutes. Cette fonction ne
/// réanalyse rien : elle compare deux hôtes déjà normalisés (minuscules
/// ASCII, sans point final), ce qui la rend aussi simple à lire que triviale
/// à tester.
///
/// # Le cas d'un hôte identique mais d'un schéma ou d'un port différent
///
/// Compte comme voisin, pas comme égal — exactement le comportement de
/// `estVoisine`, qui exclut de ce panier la seule origine **entièrement**
/// égale et range tout le reste, hôte identique compris, dans « voisine » dès
/// lors qu'il ne s'agit pas de la même origine. L'égalité complète (schéma et
/// port compris) est une question à part, que l'appelant tranche par ailleurs
/// — typiquement avant même d'appeler cette fonction, pour ne rapporter une
/// entrée qu'une fois. Une entrée `http://x` ou `https://x:8443` n'est donc
/// jamais confondue avec `https://x`, mais reste signalée comme apparentée.
pub fn est_voisine(origine_declaree: &Origin, stockee: &Origin) -> bool {
    hotes_apparentes(origine_declaree.host(), stockee.host())
}

/// Un hôte est-il, à la frontière d'une étiquette, un suffixe de l'autre —
/// ou le même hôte ?
///
/// **Pas une comparaison de sous-chaîne.** `a.ends_with(b)` sans la frontière
/// de point confondrait `malveillant-exemple.fr` avec un suffixe de
/// `exemple.fr` ; le point ajouté devant le suffixe est ce qui empêche cette
/// confusion — `exemple.fr.malveillant.net` ne se termine ni par
/// `.exemple.fr`, ni `exemple.fr` par `.malveillant.net`, donc aucun des deux
/// n'est voisin de l'autre.
fn hotes_apparentes(a: &str, b: &str) -> bool {
    a == b || a.ends_with(&format!(".{b}")) || b.ends_with(&format!(".{a}"))
}

/// Découpe `schéma://autorité<reste>`, où `<reste>` commence au premier `/`,
/// `?` ou `#` et vaut la chaîne vide s'il n'y en a aucun.
///
/// Refuse tout ce qui n'a pas exactement cette forme : pas de `://`, schéma
/// vide, schéma non conforme à la RFC 3986, ou moindre espace ou caractère de
/// contrôle où que ce soit.
fn decouper(texte: &str) -> Option<(&str, &str, &str)> {
    if texte.is_empty() || texte.len() > 2_048 {
        return None;
    }
    // Un blanc ou un caractère de contrôle n'a pas sa place dans une URL, et
    // le tolérer par un rognage silencieux fabriquerait un différentiel entre
    // ce que ce module lit et ce que le navigateur a montré à l'utilisateur.
    if texte
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || c == '\u{feff}')
    {
        return None;
    }

    let separateur = texte.find("://")?;
    let schema = texte.get(..separateur)?;
    let apres = texte.get(separateur + 3..)?;

    if schema.is_empty() {
        return None;
    }
    // RFC 3986 : commence par une lettre, puis lettres, chiffres, `+`, `-`,
    // `.`. Un schéma non ASCII est donc refusé par construction.
    let mut caracteres = schema.chars();
    if !caracteres.next().is_some_and(|c| c.is_ascii_alphabetic()) {
        return None;
    }
    if !caracteres.all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '-' || c == '.') {
        return None;
    }

    let fin = apres.find(['/', '?', '#']).unwrap_or(apres.len());
    let autorite = apres.get(..fin)?;
    let reste = apres.get(fin..)?;
    Some((schema, autorite, reste))
}

/// Construit une origine canonique depuis un schéma et une autorité déjà
/// isolés. Rend `None` pour tout ce qui n'est pas un couple hôte/port
/// indiscutable.
fn origine_depuis(schema: &str, autorite: &str) -> Option<Origin> {
    let schema = schema.to_ascii_lowercase();
    // Énumération fermée : `ftp`, `file`, `android`, `chrome-extension` et
    // tout autre schéma n'ont pas de port par défaut connu ici, et un schéma
    // dont on ne sait pas normaliser le port ne peut pas être comparé.
    let port_par_defaut = match schema.as_str() {
        "https" => 443u16,
        "http" => 80u16,
        _ => return None,
    };

    if autorite.is_empty() {
        return None;
    }
    // `https://github.com@evil.net` : l'hôte réel est `evil.net`, et c'est la
    // confusion la plus ancienne du métier. Refusé net plutôt qu'analysé.
    if autorite.contains('@') {
        return None;
    }

    let (hote_brut, port_brut) = separer_hote_et_port(autorite)?;
    let hote = normaliser_hote(hote_brut)?;
    let port = match port_brut {
        None => port_par_defaut,
        Some(texte) => analyser_port(texte)?,
    };

    Some(Origin {
        scheme: schema,
        host: hote,
        port,
    })
}

/// Sépare l'hôte du port. Traite le littéral IPv6 entre crochets, où les
/// deux-points font partie de l'hôte.
fn separer_hote_et_port(autorite: &str) -> Option<(&str, Option<&str>)> {
    if let Some(reste) = autorite.strip_prefix('[') {
        let fin = reste.find(']')?;
        let hote = autorite.get(..fin + 2)?; // crochets compris
        let apres = autorite.get(fin + 2..)?;
        return match apres {
            "" => Some((hote, None)),
            _ => Some((hote, Some(apres.strip_prefix(':')?))),
        };
    }

    match autorite.split_once(':') {
        // Un second `:` hors crochets n'est ni un port ni un IPv6 valide.
        Some((_, port)) if port.contains(':') => None,
        Some((hote, port)) => Some((hote, Some(port))),
        None => Some((autorite, None)),
    }
}

/// Normalise un hôte : ASCII seulement, minuscules, un point final au plus,
/// aucune étiquette vide, jeu de caractères clos.
fn normaliser_hote(brut: &str) -> Option<String> {
    if !brut.is_ascii() || brut.is_empty() || brut.len() > MAX_HOTE {
        return None;
    }
    let minuscule = brut.to_ascii_lowercase();

    if let Some(interieur) = minuscule
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
    {
        // Littéral IPv6 : jeu de caractères clos, jamais un nom.
        if interieur.is_empty()
            || !interieur
                .chars()
                .all(|c| c.is_ascii_hexdigit() || c == ':' || c == '.')
        {
            return None;
        }
        return Some(minuscule);
    }

    // Point final unique : forme absolue du même nom DNS (décision 4 en tête
    // de module). Deux points finaux, en revanche, laissent une étiquette vide
    // et sont refusés par le contrôle qui suit.
    let sans_point_final = minuscule.strip_suffix('.').unwrap_or(&minuscule);
    if sans_point_final.is_empty() {
        return None;
    }
    if sans_point_final
        .split('.')
        .any(|etiquette| etiquette.is_empty() || etiquette.len() > 63)
    {
        return None;
    }
    if !sans_point_final
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.')
    {
        return None;
    }

    Some(sans_point_final.to_owned())
}

/// Analyse un port : chiffres ASCII, aucun zéro de tête, dans `1..=65535`.
///
/// Les zéros de tête sont refusés plutôt que tolérés : `:0443` et `:443`
/// désignant alors la même chose, deux écritures de la même origine
/// existeraient, et c'est exactement le genre de différentiel dont vit une
/// attaque par confusion.
fn analyser_port(texte: &str) -> Option<u16> {
    if texte.is_empty() || texte.len() > 5 || !texte.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if texte.len() > 1 && texte.starts_with('0') {
        return None;
    }
    match texte.parse::<u16>() {
        Ok(0) | Err(_) => None,
        Ok(p) => Some(p),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn urls(liste: &[&str]) -> Vec<String> {
        liste.iter().map(|s| (*s).to_owned()).collect()
    }

    /// Cas du document de premier niveau : le cadre porteur du formulaire
    /// **est** le document principal, donc son origine et celle du sommet
    /// coïncident. C'est ce que testent toutes les lignes qui n'évoquent pas
    /// d'iframe ; la règle du §6.2 point 4 a ses propres tests plus bas.
    fn autorise(origine: &str, stockees: &[&str]) -> bool {
        verdict(origine, origine, &urls(stockees)) == FillVerdict::Allowed
    }

    /// Verdict d'un formulaire situé dans un cadre distinct du document de
    /// premier niveau.
    fn verdict_en_cadre(cadre: &str, sommet: &str, stockees: &[&str]) -> FillVerdict {
        verdict(cadre, sommet, &urls(stockees))
    }

    /// `docs/design.md` §6.2 point 4. Le formulaire est bien celui de
    /// `github.com`, l'entrée est bien celle de `github.com` — et pourtant le
    /// remplissage est refusé, parce que la page que l'utilisateur regarde est
    /// celle d'un tiers. C'est exactement le cas que la règle existe pour
    /// couvrir : l'utilisateur lit `evil.net` dans sa barre d'adresse et
    /// n'imagine pas livrer ses identifiants GitHub.
    #[test]
    fn une_iframe_tierce_ne_remplit_pas_meme_avec_la_bonne_origine() {
        const ENREGISTREE: &[&str] = &["https://github.com"];

        assert_eq!(
            verdict_en_cadre("https://github.com", "https://evil.net", ENREGISTREE),
            FillVerdict::Refused(FillRefusal::ThirdPartyFrame)
        );
        // Un sous-domaine du site lui-même reste un tiers pour cette règle :
        // le comparateur d'origines n'accorde rien par parenté de nom.
        assert_eq!(
            verdict_en_cadre(
                "https://github.com",
                "https://pages.github.com",
                ENREGISTREE
            ),
            FillVerdict::Refused(FillRefusal::ThirdPartyFrame)
        );
        // Symétrie : un cadre tiers dans la page légitime est refusé aussi. Ce
        // sens-là est celui de la publicité ou du composant embarqué qui
        // réclamerait des identifiants au nom du site hôte.
        assert_eq!(
            verdict_en_cadre("https://evil.net", "https://github.com", ENREGISTREE),
            FillVerdict::Refused(FillRefusal::ThirdPartyFrame)
        );
        // Le cadre de premier niveau, lui, remplit.
        assert_eq!(
            verdict_en_cadre("https://github.com", "https://github.com", ENREGISTREE),
            FillVerdict::Allowed
        );
    }

    /// Un client qui n'annonce pas l'origine de premier niveau est refusé, et
    /// non supposé de premier niveau : sans ce refus, omettre le champ serait
    /// un contournement gratuit de la règle précédente.
    #[test]
    fn une_origine_de_premier_niveau_absente_ou_illisible_refuse() {
        const ENREGISTREE: &[&str] = &["https://github.com"];

        assert_eq!(
            verdict_en_cadre("https://github.com", "", ENREGISTREE),
            FillVerdict::Refused(FillRefusal::MissingTopOrigin)
        );
        for illisible in [
            "https://github.com/",
            "github.com",
            "https://github.com@evil.net",
            "   ",
            "://",
        ] {
            assert_eq!(
                verdict_en_cadre("https://github.com", illisible, ENREGISTREE),
                FillVerdict::Refused(FillRefusal::UnreadableOrigin),
                "sommet={illisible:?}"
            );
        }
    }

    /// **Le test qui compte.** Une origine contrôlée par l'attaquant contre
    /// l'URL enregistrée d'une entrée légitime : chaque ligne doit être
    /// refusée. Un défaut permissif ici est la vulnérabilité entière, donc ce
    /// tableau est volontairement long et sa croissance est encouragée.
    #[test]
    fn aucune_origine_hostile_ne_remplit_une_entree_github() {
        const ENREGISTREE: &[&str] = &["https://github.com"];
        let hostiles = [
            // Voisinage lexical : le cœur du hameçonnage par nom de domaine.
            "https://evil-github.com",
            "https://github-com.evil.net",
            "https://github.com.evil.net",
            "https://githubb.com",
            "https://githu.com",
            "https://github.co",
            "https://github.como",
            "https://notgithub.com",
            "https://github.net",
            "https://xn--github-8va.com",
            // Aucun suffixe, aucun joker, dans les deux sens.
            "https://login.github.com",
            "https://a.b.github.com",
            "https://*.github.com",
            "https://.github.com",
            "https://com",
            // Rétrogradation de schéma et schémas hors périmètre.
            "http://github.com",
            "HTTP://github.com",
            "ftp://github.com",
            "file://github.com",
            "javascript://github.com",
            "data://github.com",
            "chrome-extension://github.com",
            "//github.com",
            "github.com",
            "https:/github.com",
            "https:github.com",
            // Confusion par identifiant d'utilisateur : l'hôte réel est le
            // dernier, jamais le premier.
            "https://github.com@evil.net",
            "https://github.com:443@evil.net",
            "https://evil.net@github.com",
            // Ce n'est pas une origine : un chemin, une requête, un fragment.
            "https://github.com/",
            "https://github.com/login",
            "https://github.com?x=1",
            "https://github.com#a",
            "https://github.com/@evil.net",
            "https://github.com\\@evil.net",
            // Ports : un port explicite différent est une autre origine.
            "https://github.com:80",
            "https://github.com:8443",
            "https://github.com:0",
            "https://github.com:00443",
            "https://github.com:0443",
            "https://github.com:65536",
            "https://github.com:99999",
            "https://github.com:",
            "https://github.com:443:443",
            "https://github.com: 443",
            // Homographes et Unicode : refusés des deux côtés, donc la
            // comparaison n'opère jamais que sur du punycode déjà écrit.
            "https://gıthub.com",
            "https://github\u{2024}com",
            "https://github.com\u{200b}",
            "https://\u{0433}ithub.com",
            "https://github\u{ff0e}com",
            // Blancs, contrôles, vides : jamais rognés en silence.
            "",
            " ",
            "https://",
            "https://github.com ",
            " https://github.com",
            "https://git hub.com",
            "https://github.com\n",
            "https://github.com\t",
            "https://github.com\u{feff}",
            "\u{feff}https://github.com",
            // Points finaux surnuméraires et étiquettes vides.
            "https://github.com..",
            "https://github..com",
            "https://..github.com",
            "https://.",
            "https://..",
        ];

        for hostile in hostiles {
            assert!(
                !autorise(hostile, ENREGISTREE),
                "origine hostile acceptée : {hostile:?}"
            );
        }
    }

    /// **Le même tableau, lu du point de vue du code TOTP** (`docs/design.md`
    /// §6.2 point 6).
    ///
    /// Il n'y a **rien à spécialiser** : `TotpCode` est arbitré par le même
    /// [`verdict`], et ce test le prouve en réclamant, pour chaque cas hostile,
    /// une égalité **avec le verdict du remplissage** plutôt qu'un simple refus.
    /// C'est ce qui le rend utile plutôt que redondant : le jour où quelqu'un
    /// écrirait un second comparateur pour le code — plus permissif, « parce
    /// qu'un code périme en trente secondes » — cette égalité tomberait.
    ///
    /// Le nom des cas est celui de la consigne de ce jalon, et deux d'entre eux
    /// ne sont **pas** des refus : un point final unique et une variation de
    /// casse désignent le **même** nom DNS et la même origine (décisions 3 et 4
    /// en tête de module). Ils figurent ici parce que le code doit se comporter
    /// exactement comme le mot de passe — refuser ce que le mot de passe refuse,
    /// **et servir ce qu'il sert**. Un matcher qui refuserait tout serait « sûr »
    /// et inutilisable.
    #[test]
    fn le_code_totp_est_arbitre_par_le_meme_verdict_que_le_mot_de_passe() {
        const ENREGISTREE: &[&str] = &["https://github.com"];
        const SOMMET: &str = "https://github.com";

        // Chaque ligne : cadre, sommet, URLs de l'entrée, verdict attendu.
        let cas: &[(&str, &str, &[&str], FillVerdict)] = &[
            // Voisinage lexical : le cœur du hameçonnage par nom de domaine.
            (
                "https://evil-github.com",
                "https://evil-github.com",
                ENREGISTREE,
                FillVerdict::Refused(FillRefusal::DifferentOrigin),
            ),
            (
                "https://github.com.evil.net",
                "https://github.com.evil.net",
                ENREGISTREE,
                FillVerdict::Refused(FillRefusal::DifferentOrigin),
            ),
            // Point final : **un** est la forme absolue du même nom, donc servi ;
            // **deux** laissent une étiquette vide, donc refusés.
            (
                "https://github.com.",
                "https://github.com.",
                ENREGISTREE,
                FillVerdict::Allowed,
            ),
            (
                "https://github.com..",
                "https://github.com..",
                ENREGISTREE,
                FillVerdict::Refused(FillRefusal::UnreadableOrigin),
            ),
            // Variation de casse : la même origine, servie.
            (
                "https://GitHub.CoM",
                "https://GITHUB.com",
                ENREGISTREE,
                FillVerdict::Allowed,
            ),
            // Rétrogradation de schéma contre une entrée en https.
            (
                "http://github.com",
                "http://github.com",
                ENREGISTREE,
                FillVerdict::Refused(FillRefusal::SchemeNotHttps),
            ),
            // Cadre tiers dont l'origine correspond pourtant à l'entrée : le
            // contrôle porte sur le contexte de la demande, et précède la
            // comparaison au coffre.
            (
                "https://github.com",
                "https://evil.net",
                ENREGISTREE,
                FillVerdict::Refused(FillRefusal::ThirdPartyFrame),
            ),
            // Origine de premier niveau absente : refusée, jamais supposée.
            (
                "https://github.com",
                "",
                ENREGISTREE,
                FillVerdict::Refused(FillRefusal::MissingTopOrigin),
            ),
            // Entrée sans URL exploitable : aucun code, jamais.
            (
                "https://github.com",
                SOMMET,
                &[],
                FillVerdict::Refused(FillRefusal::NoStoredUrl),
            ),
            // Aucune origine du tout — le cas du client compilé avant ces
            // champs, ou de celui qui les omet exprès.
            (
                "",
                "",
                ENREGISTREE,
                FillVerdict::Refused(FillRefusal::UnreadableOrigin),
            ),
            // Et le cas qui doit marcher, sans quoi le reste ne prouverait rien.
            (
                "https://github.com",
                SOMMET,
                ENREGISTREE,
                FillVerdict::Allowed,
            ),
        ];

        for (cadre, sommet, stockees, attendu) in cas {
            let rendu = verdict(cadre, sommet, &urls(stockees));
            assert_eq!(
                rendu, *attendu,
                "cadre={cadre:?} sommet={sommet:?} stockées={stockees:?}"
            );
        }
    }

    /// Le pendant du test ci-dessus : les formes qui **doivent** remplir. Un
    /// matcher qui refuse tout serait « sûr » et inutilisable, et ce test
    /// est ce qui empêche d'y arriver par excès de zèle.
    #[test]
    fn les_formes_legitimes_remplissent() {
        const ENREGISTREE: &[&str] = &["https://github.com"];
        for legitime in [
            "https://github.com",
            // Casse ASCII, schéma comme hôte.
            "https://GitHub.com",
            "https://GITHUB.COM",
            "HTTPS://github.com",
            "HtTpS://GitHub.CoM",
            // Port par défaut, explicite ou non : la même origine.
            "https://github.com:443",
            // Forme absolue du même nom DNS.
            "https://github.com.",
            "https://GitHub.Com.",
        ] {
            assert!(
                autorise(legitime, ENREGISTREE),
                "origine légitime refusée : {legitime:?}"
            );
        }
    }

    /// L'URL enregistrée, elle, est une URL complète : son chemin, sa requête
    /// et son fragment ne participent à aucune comparaison.
    #[test]
    fn le_chemin_d_une_url_enregistree_est_sans_effet() {
        for enregistree in [
            "https://github.com",
            "https://github.com/",
            "https://github.com/login",
            "https://github.com/login?next=%2F#form",
            "https://github.com:443/login",
            "https://GitHub.COM/Login",
            "https://github.com./login",
            "  https://github.com/login  ",
        ] {
            assert!(
                autorise("https://github.com", &[enregistree]),
                "URL enregistrée rejetée à tort : {enregistree:?}"
            );
        }
    }

    /// La symétrie du point 2 : une entrée enregistrée en clair ne se remplit
    /// nulle part, pas même sur la même machine en HTTPS.
    #[test]
    fn une_entree_enregistree_en_http_ne_se_remplit_jamais() {
        assert_eq!(
            verdict(
                "https://intranet.local",
                "https://intranet.local",
                &urls(&["http://intranet.local"])
            ),
            FillVerdict::Refused(FillRefusal::DifferentOrigin)
        );
        assert_eq!(
            verdict(
                "http://intranet.local",
                "http://intranet.local",
                &urls(&["http://intranet.local"])
            ),
            FillVerdict::Refused(FillRefusal::SchemeNotHttps)
        );
    }

    #[test]
    fn le_port_par_defaut_est_le_meme_port_dans_les_deux_sens() {
        assert!(autorise("https://x.example", &["https://x.example:443"]));
        assert!(autorise("https://x.example:443", &["https://x.example"]));
        assert!(autorise(
            "https://x.example:8443",
            &["https://x.example:8443"]
        ));
        // Et un port non par défaut reste une origine distincte.
        assert!(!autorise("https://x.example", &["https://x.example:8443"]));
        assert!(!autorise("https://x.example:8443", &["https://x.example"]));
        assert!(!autorise("https://x.example:80", &["https://x.example"]));
    }

    #[test]
    fn une_entree_sans_url_exploitable_ne_se_remplit_jamais() {
        for stockees in [
            vec![],
            vec![""],
            vec!["   "],
            vec!["pas une url"],
            vec!["github.com"],
            vec!["otpauth://totp/GitHub"],
            vec!["", "   ", "://"],
        ] {
            assert_eq!(
                verdict("https://github.com", "https://github.com", &urls(&stockees)),
                FillVerdict::Refused(FillRefusal::NoStoredUrl),
                "stockées={stockees:?}"
            );
        }
    }

    /// Plusieurs URLs sur une entrée : l'une suffit, et une URL illisible
    /// n'empêche pas la bonne de correspondre.
    #[test]
    fn une_url_correcte_parmi_plusieurs_suffit() {
        let stockees = urls(&[
            "pas une url",
            "otpauth://totp/GitHub",
            "http://github.com",
            "https://github.com/login",
        ]);
        assert_eq!(
            verdict("https://github.com", "https://github.com", &stockees),
            FillVerdict::Allowed
        );
        assert_eq!(
            verdict("https://gitlab.com", "https://gitlab.com", &stockees),
            FillVerdict::Refused(FillRefusal::DifferentOrigin)
        );
    }

    /// Les littéraux IPv6 se comparent comme les noms : même forme, même
    /// origine, et rien de créatif.
    #[test]
    fn les_litteraux_ip_se_comparent_terme_a_terme() {
        assert!(autorise("https://[::1]", &["https://[::1]/admin"]));
        assert!(autorise("https://[::1]:443", &["https://[::1]"]));
        assert!(!autorise("https://[::1]", &["https://[::2]"]));
        assert!(!autorise("https://[::1]:8443", &["https://[::1]"]));
        assert!(autorise("https://127.0.0.1", &["https://127.0.0.1/x"]));
        assert!(!autorise("https://127.0.0.1", &["https://127.0.0.2"]));
        // Crochets non refermés, contenu hors jeu : refusés.
        assert!(!autorise("https://[::1", &["https://[::1]"]));
        assert!(!autorise("https://[]", &["https://[]"]));
        assert!(!autorise("https://[zz::1]", &["https://[zz::1]"]));
    }

    /// Aucune entrée, aussi tordue soit-elle, ne doit faire paniquer ce
    /// module : `panic = "abort"` (`docs/design.md` §8) transformerait une
    /// panique en arrêt de l'agent, donc en déni de service déclenchable
    /// depuis une page web.
    #[test]
    fn aucune_entree_ne_panique() {
        let tordues = [
            String::new(),
            "https://".to_owned(),
            ":".repeat(64),
            "https://".to_owned() + &"a".repeat(4_000),
            "https://".to_owned() + &"a.".repeat(2_000),
            "https://[".to_owned() + &":".repeat(300) + "]",
            "\u{0}\u{1}\u{2}".to_owned(),
            "\u{1f600}://\u{1f600}".to_owned(),
            "https://\u{1f600}".to_owned(),
            "://".to_owned(),
            "a://".to_owned(),
            "https://:443".to_owned(),
            "https://x:".to_owned() + &"9".repeat(40),
        ];
        for tordue in &tordues {
            let _ = parse_declared_origin(tordue);
            let _ = parse_stored_url_origin(tordue);
            for autre in &tordues {
                let _ = verdict(tordue, autre, std::slice::from_ref(autre));
                let _ = verdict(tordue, tordue, std::slice::from_ref(autre));
            }
        }
    }

    /// L'égalité d'origine doit être une relation d'équivalence sur ce que le
    /// module accepte : réflexive, symétrique, et cohérente avec la
    /// normalisation. Vérifiée sur les formes équivalentes connues.
    #[test]
    fn l_egalite_d_origine_est_coherente() {
        let equivalentes = [
            "https://github.com",
            "https://GITHUB.COM",
            "HTTPS://github.com.",
            "https://github.com:443",
        ];
        let attendue = parse_declared_origin(equivalentes[0]).unwrap();
        for forme in equivalentes {
            let origine = parse_declared_origin(forme).expect(forme);
            assert_eq!(origine, attendue, "{forme}");
            assert_eq!(origine.scheme(), "https");
            assert_eq!(origine.host(), "github.com");
            assert_eq!(origine.port(), 443);
        }
    }

    #[test]
    fn chaque_raison_de_refus_a_un_libelle_sans_origine() {
        for raison in [
            FillRefusal::UnreadableOrigin,
            FillRefusal::SchemeNotHttps,
            FillRefusal::NoStoredUrl,
            FillRefusal::DifferentOrigin,
            FillRefusal::ThirdPartyFrame,
            FillRefusal::MissingTopOrigin,
        ] {
            let libelle = raison.as_str();
            assert!(libelle.starts_with("refusé"), "{libelle}");
            // Le libellé qualifie la règle, jamais la valeur qui l'a
            // déclenchée : l'origine est journalisée à part, assainie.
            assert!(!libelle.contains("://"), "{libelle}");
        }
    }

    /// Petits constructeurs pour les tests de [`est_voisine`] : ces tests-ci ne
    /// portent que sur cette fonction, pas sur l'analyse — déjà couverte plus
    /// haut — donc paniquer sur une origine attendue lisible fait apparaître
    /// une erreur de test plutôt qu'un faux « pas voisine ».
    fn origine(texte: &str) -> Origin {
        parse_declared_origin(texte).unwrap_or_else(|| panic!("origine attendue lisible : {texte}"))
    }

    fn stockee(texte: &str) -> Origin {
        parse_stored_url_origin(texte)
            .unwrap_or_else(|| panic!("URL stockée attendue lisible : {texte}"))
    }

    /// **Le test qui compte pour `est_voisine`**, miroir de celui qui compte
    /// pour [`verdict`] : la frontière d'étiquette gouverne, jamais une
    /// sous-chaîne. Ce sont les mêmes cas que `extension/tests/origine.test.js`
    /// couvre pour `estVoisine`, tenus ici à la même exigence — un défaut
    /// permissif ici ferait passer pour « apparentée » une entrée qui n'a rien
    /// à voir avec la page.
    #[test]
    fn la_frontiere_d_etiquette_gouverne_le_voisinage_pas_la_sous_chaine() {
        let page = origine("https://exemple.fr");

        // Un sous-domaine, dans les deux sens.
        assert!(est_voisine(&page, &stockee("https://guichet.exemple.fr")));
        assert!(est_voisine(
            &origine("https://guichet.exemple.fr"),
            &stockee("https://exemple.fr")
        ));

        // Le cœur du hameçonnage par nom de domaine : ni un nom qui engloberait
        // `exemple.fr` comme préfixe d'un autre domaine, ni l'inverse.
        assert!(!est_voisine(
            &page,
            &stockee("https://exemple.fr.malveillant.net")
        ));
        assert!(!est_voisine(&page, &stockee("https://malveillant.net")));

        // Une simple concaténation lexicale n'est pas une frontière
        // d'étiquette : `malveillant-exemple.fr` ne se termine pas par
        // `.exemple.fr`.
        assert!(!est_voisine(
            &page,
            &stockee("https://malveillant-exemple.fr")
        ));

        // Deux hôtes sans rapport.
        assert!(!est_voisine(&page, &stockee("https://autre.test")));
    }

    /// Un hôte identique, sans que l'origine complète le soit (schéma ou port
    /// différent), reste signalé comme voisin — jamais comme sans rapport.
    /// C'est le comportement exact de `estVoisine` : seule l'égalité
    /// **complète** est exclue de ce panier, et elle l'est par l'appelant, pas
    /// par cette fonction (voir sa doc).
    #[test]
    fn un_hote_identique_a_schema_ou_port_different_reste_voisin() {
        let page = origine("https://exemple.fr");
        let port_different = stockee("https://exemple.fr:8443");
        assert_ne!(
            page, port_different,
            "prémisse : ce cas doit être une origine différente"
        );
        assert!(est_voisine(&page, &port_different));

        let schema_different = stockee("http://exemple.fr");
        assert_ne!(page, schema_different);
        assert!(est_voisine(&page, &schema_different));
    }

    /// Le port par défaut du schéma normalise à la même origine
    /// (`origine_depuis`) : `https://exemple.fr` et `https://exemple.fr:443`
    /// sont **égales**, pas seulement voisines. `est_voisine` ne sait comparer
    /// que des hôtes ; deux hôtes identiques la rendent donc vraie ici aussi,
    /// et c'est sans conséquence puisque l'appelant aura déjà classé la paire
    /// comme exacte avant de songer à consulter cette fonction.
    #[test]
    fn le_port_par_defaut_ne_cree_aucune_origine_distincte() {
        let a = origine("https://exemple.fr");
        let b = stockee("https://exemple.fr:443");
        assert_eq!(a, b);
        assert!(est_voisine(&a, &b));
    }

    /// Un point final unique désigne le même nom DNS (décision 4 en tête de
    /// module) : le voisinage n'y voit donc aucune différence de préfixe.
    #[test]
    fn un_point_final_unique_ne_change_rien_au_voisinage() {
        assert!(est_voisine(
            &origine("https://exemple.fr"),
            &stockee("https://guichet.exemple.fr.")
        ));
    }

    /// Une URL stockée sans schéma explicite est refusée par
    /// `parse_stored_url_origin` avant même d'atteindre `est_voisine` : aucune
    /// entrée de ce genre ne peut donc jamais être rapportée comme voisine,
    /// seulement absente — la même règle, et la même raison, que pour une
    /// correspondance exacte.
    #[test]
    fn une_url_stockee_sans_schema_n_est_jamais_analysable() {
        assert_eq!(parse_stored_url_origin("exemple.fr"), None);
        assert_eq!(parse_stored_url_origin("guichet.exemple.fr"), None);
    }

    /// Une origine exactement égale a, par construction, un hôte égal : posée
    /// à `est_voisine`, elle rendrait donc vrai elle aussi. **C'est voulu, et
    /// c'est à l'appelant de ne jamais poser la question** : une entrée classée
    /// exacte ne doit jamais être reclassée voisine — le même choix que
    /// `classerEntrees` (`extension/src/commun/origine.js`), qui écarte
    /// `correspondExactement` avant de tenter `estVoisine`. Ce test épingle la
    /// prémisse dont dépend cet ordre, pas le comportement de l'appelant —
    /// voir `sidvault_agent::actor::handle_list_entries` et ses propres tests
    /// pour la garantie que les deux catégories ne se recouvrent jamais en
    /// pratique.
    #[test]
    fn une_origine_exactement_egale_serait_aussi_techniquement_voisine() {
        let a = origine("https://exemple.fr");
        let b = stockee("https://exemple.fr");
        assert_eq!(a, b, "prémisse : ces deux origines sont bien égales");
        assert!(
            est_voisine(&a, &b),
            "est_voisine n'exclut pas elle-même l'égalité complète — c'est le rôle de l'appelant"
        );
    }

    /// Même discipline que pour [`verdict`] : aucune paire d'entrées, aussi
    /// tordue soit-elle, ne doit faire paniquer `est_voisine`
    /// (`docs/design.md` §8, `panic = "abort"`).
    #[test]
    fn aucune_entree_ne_fait_paniquer_est_voisine() {
        let tordues = [
            String::new(),
            "https://".to_owned(),
            "https://.".to_owned(),
            "https://".to_owned() + &"a".repeat(4_000),
            "https://[".to_owned() + &":".repeat(300) + "]",
            "https://exemple.fr".to_owned(),
        ];
        for a in &tordues {
            for b in &tordues {
                if let (Some(origine_a), Some(origine_b)) =
                    (parse_declared_origin(a), parse_stored_url_origin(b))
                {
                    let _ = est_voisine(&origine_a, &origine_b);
                }
            }
        }
    }
}
