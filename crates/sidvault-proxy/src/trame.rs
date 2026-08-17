//! Trame de native messaging, du côté hostile du relais.
//!
//! ```text
//! [ u32 LE : N, longueur en octets du JSON qui suit ]
//! [ N octets : JSON en UTF-8 ]
//! ```
//!
//! C'est le format imposé par Chrome et Edge, pas un choix
//! (`docs/extension.md` §3). Ce module est le seul endroit du relais qui lise
//! des octets écrits par le navigateur, donc **par une extension, donc en
//! dernière analyse par une page web**. Il est écrit dans cette hypothèse.
//!
//! # Les quatre octets de préfixe sont une prétention, pas une instruction
//!
//! Une longueur annoncée par un pair non fiable ne dit pas combien allouer ;
//! elle dit ce que ce pair **prétend** vouloir envoyer. Elle est donc
//! confrontée à [`MAX_MESSAGE_LEN`] avant qu'une seule allocation dépendante
//! d'elle n'ait lieu : un préfixe annonçant 4 Gio est refusé sans qu'un octet
//! soit réservé. C'est la même discipline que
//! `sidvault_proto::codec::FrameDecoder` applique au pipe, pour la même
//! raison, et elle est ici doublement nécessaire : `panic = "abort"` en
//! profil `release` fait de toute panique la mort du processus.
//!
//! # Ce module ne recopie jamais ce qu'il a lu dans une erreur
//!
//! [`ErreurTrame`] ne porte aucune donnée. En particulier l'erreur de
//! `serde_json` est **écartée**, pas propagée : son texte cite volontiers ce
//! qu'elle n'a pas su lire, et ce qu'elle n'a pas su lire peut être un mot de
//! passe mal encadré. Une erreur de ce module nomme une catégorie, jamais un
//! contenu.

use std::io::{self, Read, Write};

use zeroize::Zeroizing;

/// Plafond d'un message, dans les **deux** sens : 1 Mio.
///
/// Chrome refuse au-delà d'un mégaoctet un message venu de l'extension. Le
/// relais applique la même borne de son propre chef, et l'applique aussi à ce
/// qu'il écrit : un plafond que l'on tient soi-même reste vrai quand la
/// version du navigateur change, et surtout quand ce n'est pas un navigateur
/// qui a lancé ce processus.
pub const MAX_MESSAGE_LEN: usize = 1024 * 1024;

/// Échec de lecture ou d'écriture d'une trame. **Ne porte aucune donnée.**
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErreurTrame {
    /// Le flux s'est terminé au milieu des quatre octets de longueur.
    PrefixeTronque,
    /// Longueur annoncée nulle : il n'existe aucun message vide en JSON.
    LongueurNulle,
    /// Longueur annoncée au-delà de [`MAX_MESSAGE_LEN`]. **Refusée avant
    /// toute allocation.**
    LongueurHorsBornes,
    /// Le flux s'est terminé avant la fin du corps annoncé.
    CorpsTronque,
    /// Le corps n'est pas de l'UTF-8.
    PasDUtf8,
    /// Le message à écrire dépasse [`MAX_MESSAGE_LEN`].
    ReponseTropGrande,
    /// Erreur d'entrée-sortie sur le flux lui-même.
    Transport,
}

impl core::fmt::Display for ErreurTrame {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::PrefixeTronque => "préfixe de longueur tronqué",
            Self::LongueurNulle => "longueur annoncée nulle",
            Self::LongueurHorsBornes => "longueur annoncée hors bornes",
            Self::CorpsTronque => "corps de message tronqué",
            Self::PasDUtf8 => "corps de message non UTF-8",
            Self::ReponseTropGrande => "réponse trop grande pour le native messaging",
            Self::Transport => "erreur d'entrée-sortie sur le flux",
        })
    }
}

impl std::error::Error for ErreurTrame {}

/// Issue d'une lecture de longueur fixe.
pub(crate) enum Lecture {
    /// Les octets demandés sont tous là.
    Complete,
    /// Fin de flux **propre**, avant le premier octet demandé.
    Fin,
    /// Fin de flux au milieu des octets demandés.
    Partielle,
}

/// Lit exactement `cible.len()` octets, en autant de lectures qu'il en faut.
///
/// Un message peut arriver en plusieurs morceaux — c'est le cas ordinaire
/// d'un tube, pas un cas limite — et rien ne garantit que le préfixe et le
/// corps arrivent ensemble. Une seule lecture qui se contenterait de ce
/// qu'elle obtient produirait des trames tronquées sous charge, donc de façon
/// intermittente.
///
/// Partagé avec [`crate::agent`], qui lit les trames du pipe avec la même
/// discipline : deux implémentations de la même boucle finiraient par
/// diverger, et c'est le genre de divergence qui ne se voit que sous charge.
pub(crate) fn lire_exactement<R: Read>(
    source: &mut R,
    cible: &mut [u8],
) -> Result<Lecture, ErreurTrame> {
    let mut recus = 0usize;
    while recus < cible.len() {
        match source.read(&mut cible[recus..]) {
            Ok(0) => {
                return Ok(if recus == 0 {
                    Lecture::Fin
                } else {
                    Lecture::Partielle
                })
            }
            Ok(n) => recus += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(ErreurTrame::Transport),
        }
    }
    Ok(Lecture::Complete)
}

/// Lit un message complet.
///
/// - `Ok(None)` : le pair a fermé proprement son écriture — pour le relais,
///   c'est le signal d'arrêt normal, le navigateur s'étant fermé.
/// - `Ok(Some(octets))` : un message complet, dans un tampon qui **s'effacera
///   à sa destruction** — une requête peut porter un mot de passe qu'un
///   utilisateur vient de saisir sur une page (`CreateEntry`).
/// - `Err(_)` : violation de trame. L'appelant doit s'arrêter : il n'y a aucun
///   moyen de se resynchroniser sur un flux dont on ne sait plus où commence
///   le prochain message.
pub fn lire_message<R: Read>(source: &mut R) -> Result<Option<Zeroizing<Vec<u8>>>, ErreurTrame> {
    let mut prefixe = [0u8; 4];
    match lire_exactement(source, &mut prefixe)? {
        Lecture::Fin => return Ok(None),
        Lecture::Partielle => return Err(ErreurTrame::PrefixeTronque),
        Lecture::Complete => {}
    }

    let annoncee = u32::from_le_bytes(prefixe);
    if annoncee == 0 {
        return Err(ErreurTrame::LongueurNulle);
    }
    // `as usize` après cette borne, et pas avant : sur une cible 32 bits,
    // `u32::MAX` tiendrait dans un `usize` sans déborder, et le refus ne doit
    // pas dépendre de la largeur du pointeur.
    if annoncee as u64 > MAX_MESSAGE_LEN as u64 {
        return Err(ErreurTrame::LongueurHorsBornes);
    }

    // La longueur est bornée : l'allocation qui suit est la première, et elle
    // vaut au plus 1 Mio.
    let mut corps = Zeroizing::new(vec![0u8; annoncee as usize]);
    match lire_exactement(source, &mut corps[..])? {
        Lecture::Complete => Ok(Some(corps)),
        Lecture::Fin | Lecture::Partielle => Err(ErreurTrame::CorpsTronque),
    }
}

/// Lit le corps d'un message comme du texte UTF-8, sans l'interpréter.
///
/// Séparé de l'analyse JSON ([`crate::pont::requete_du_json`]) pour deux
/// raisons. D'abord parce que « ce ne sont pas des caractères » et « ce texte
/// n'est pas du JSON » ne se corrigent pas de la même façon, et qu'un
/// diagnostic qui les confond n'aide personne. Ensuite parce que rendre une
/// tranche **emprunte** le tampon d'origine, qui s'efface à sa destruction :
/// une analyse en `serde_json::Value` en recopierait chaque chaîne dans des
/// allocations que ce crate ne saurait plus effacer.
pub fn texte_du_message(octets: &[u8]) -> Result<&str, ErreurTrame> {
    core::str::from_utf8(octets).map_err(|_| ErreurTrame::PasDUtf8)
}

/// Écrit un message et vide le tampon de sortie.
///
/// Le plafond est vérifié **avant** d'écrire quoi que ce soit : écrire un
/// préfixe puis renoncer laisserait le navigateur attendre un corps qui ne
/// viendra pas, ce qui est pire qu'un refus.
pub fn ecrire_message<W: Write + ?Sized>(
    destination: &mut W,
    corps: &[u8],
) -> Result<(), ErreurTrame> {
    if corps.len() > MAX_MESSAGE_LEN {
        return Err(ErreurTrame::ReponseTropGrande);
    }
    // Un seul `write_all` pour le préfixe et le corps : deux écritures
    // séparées sur une sortie tamponnée sont correctes, mais une seule évite
    // qu'une erreur survienne entre les deux.
    let mut trame = Vec::with_capacity(4 + corps.len());
    trame.extend_from_slice(&(corps.len() as u32).to_le_bytes());
    trame.extend_from_slice(corps);
    destination
        .write_all(&trame)
        .map_err(|_| ErreurTrame::Transport)?;
    destination.flush().map_err(|_| ErreurTrame::Transport)?;
    // Le corps recopié ici a pu porter un mot de passe : ce tampon-là est à
    // nous, il s'efface avant d'être rendu à l'allocateur.
    zeroize::Zeroize::zeroize(&mut trame);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Encode un message comme le navigateur le fait.
    fn trame(corps: &[u8]) -> Vec<u8> {
        let mut octets = (corps.len() as u32).to_le_bytes().to_vec();
        octets.extend_from_slice(corps);
        octets
    }

    /// Source qui ne rend qu'un octet par lecture : c'est ainsi qu'un tube se
    /// comporte réellement quand l'écrivain est plus lent que le lecteur.
    struct UnOctetALaFois<'a> {
        reste: &'a [u8],
    }

    impl Read for UnOctetALaFois<'_> {
        fn read(&mut self, cible: &mut [u8]) -> io::Result<usize> {
            if self.reste.is_empty() || cible.is_empty() {
                return Ok(0);
            }
            cible[0] = self.reste[0];
            self.reste = &self.reste[1..];
            Ok(1)
        }
    }

    /// Source qui échoue une fois par `Interrupted` avant de servir : un
    /// signal reçu au mauvais moment ne doit pas tronquer un message.
    struct InterrompuUneFois<'a> {
        reste: &'a [u8],
        deja: bool,
    }

    impl Read for InterrompuUneFois<'_> {
        fn read(&mut self, cible: &mut [u8]) -> io::Result<usize> {
            if !self.deja {
                self.deja = true;
                return Err(io::Error::from(io::ErrorKind::Interrupted));
            }
            let n = self.reste.len().min(cible.len());
            cible[..n].copy_from_slice(&self.reste[..n]);
            self.reste = &self.reste[n..];
            Ok(n)
        }
    }

    #[test]
    fn un_message_complet_se_lit() {
        let octets = trame(br#"{"kind":"Status"}"#);
        let mut source = &octets[..];
        let lu = lire_message(&mut source).unwrap().unwrap();
        assert_eq!(&lu[..], br#"{"kind":"Status"}"#);
        // Le flux est épuisé : fin propre, pas une erreur.
        assert!(lire_message(&mut source).unwrap().is_none());
    }

    #[test]
    fn un_flux_vide_est_une_fin_propre_et_non_une_erreur() {
        let mut source: &[u8] = &[];
        assert!(lire_message(&mut source).unwrap().is_none());
    }

    #[test]
    fn un_prefixe_tronque_est_refuse_a_chaque_longueur() {
        for coupe in 1..4usize {
            let octets = trame(b"{}");
            let mut source = &octets[..coupe];
            assert_eq!(
                lire_message(&mut source).err(),
                Some(ErreurTrame::PrefixeTronque),
                "coupe = {coupe}"
            );
        }
    }

    #[test]
    fn une_longueur_nulle_est_refusee() {
        let octets = [0u8, 0, 0, 0];
        let mut source = &octets[..];
        assert_eq!(
            lire_message(&mut source).err(),
            Some(ErreurTrame::LongueurNulle)
        );
    }

    #[test]
    fn une_longueur_au_dela_du_plafond_est_refusee_sans_rien_allouer() {
        // Chaque préfixe ci-dessous annonce plus que le plafond, et le flux ne
        // contient **que** ces quatre octets : si la fonction allouait ce qui
        // est annoncé, elle tenterait de réserver jusqu'à 4 Gio avant de
        // constater que rien ne suit.
        for annoncee in [
            MAX_MESSAGE_LEN as u32 + 1,
            2 * MAX_MESSAGE_LEN as u32,
            u32::MAX,
            u32::MAX / 2,
        ] {
            let octets = annoncee.to_le_bytes();
            let mut source = &octets[..];
            assert_eq!(
                lire_message(&mut source).err(),
                Some(ErreurTrame::LongueurHorsBornes),
                "annoncée = {annoncee}"
            );
        }
    }

    #[test]
    fn le_plafond_lui_meme_reste_acceptable() {
        // La borne est inclusive : un message d'exactement 1 Mio passe, et ce
        // test existe pour qu'un durcissement futur de la borne se voie.
        let corps = vec![b' '; MAX_MESSAGE_LEN];
        let octets = trame(&corps);
        let mut source = &octets[..];
        let lu = lire_message(&mut source).unwrap().unwrap();
        assert_eq!(lu.len(), MAX_MESSAGE_LEN);
    }

    #[test]
    fn un_corps_tronque_est_refuse() {
        let octets = trame(br#"{"kind":"Status"}"#);
        for coupe in 4..octets.len() {
            let mut source = &octets[..coupe];
            assert_eq!(
                lire_message(&mut source).err(),
                Some(ErreurTrame::CorpsTronque),
                "coupe = {coupe}"
            );
        }
    }

    #[test]
    fn un_message_reparti_sur_plusieurs_lectures_se_reassemble() {
        let attendu = br#"{"pont":1,"id":7,"kind":"Status","args":{}}"#;
        let octets = trame(attendu);
        let mut source = UnOctetALaFois { reste: &octets };
        let lu = lire_message(&mut source).unwrap().unwrap();
        assert_eq!(&lu[..], attendu);
        assert!(lire_message(&mut source).unwrap().is_none());
    }

    #[test]
    fn deux_messages_dos_a_dos_se_lisent_dans_l_ordre() {
        let mut octets = trame(b"{\"id\":1}");
        octets.extend_from_slice(&trame(b"{\"id\":2}"));
        let mut source = UnOctetALaFois { reste: &octets };
        assert_eq!(
            &lire_message(&mut source).unwrap().unwrap()[..],
            b"{\"id\":1}"
        );
        assert_eq!(
            &lire_message(&mut source).unwrap().unwrap()[..],
            b"{\"id\":2}"
        );
        assert!(lire_message(&mut source).unwrap().is_none());
    }

    #[test]
    fn une_lecture_interrompue_est_reprise_et_non_tronquee() {
        let octets = trame(b"{\"id\":1}");
        let mut source = InterrompuUneFois {
            reste: &octets,
            deja: false,
        };
        assert_eq!(
            &lire_message(&mut source).unwrap().unwrap()[..],
            b"{\"id\":1}"
        );
    }

    #[test]
    fn un_corps_qui_n_est_pas_de_l_utf8_est_refuse() {
        // 0xFF n'apparaît dans aucune séquence UTF-8 valide.
        assert_eq!(
            texte_du_message(&[0x7B, 0xFF, 0x7D]),
            Err(ErreurTrame::PasDUtf8)
        );
        // Une paire de substitution encodée en UTF-8 (CESU-8) : de l'UTF-8
        // presque valide, refusé aussi.
        assert_eq!(
            texte_du_message(&[0xED, 0xA0, 0x80]),
            Err(ErreurTrame::PasDUtf8)
        );
        // Une séquence tronquée en fin de tampon, cas d'un message coupé sur
        // une frontière de caractère.
        assert_eq!(texte_du_message(&[0xC3]), Err(ErreurTrame::PasDUtf8));
    }

    #[test]
    fn un_corps_utf8_est_rendu_tel_quel_sans_etre_interprete() {
        // Ni JSON valide, ni forme attendue : ce module ne juge que l'encodage.
        // C'est `pont::requete_du_json` qui refuse ensuite, et le distinguer
        // évite de confondre « illisible » et « inattendu ».
        assert_eq!(texte_du_message(b"pas du json"), Ok("pas du json"));
        assert_eq!(texte_du_message("accentué".as_bytes()), Ok("accentué"));
    }

    #[test]
    fn l_ecriture_produit_le_prefixe_attendu() {
        let mut sortie = Vec::new();
        ecrire_message(&mut sortie, b"{\"ok\":true}").unwrap();
        assert_eq!(&sortie[..4], &11u32.to_le_bytes());
        assert_eq!(&sortie[4..], b"{\"ok\":true}");
    }

    #[test]
    fn une_reponse_trop_grande_est_refusee_avant_le_premier_octet() {
        let corps = vec![b'x'; MAX_MESSAGE_LEN + 1];
        let mut sortie = Vec::new();
        assert_eq!(
            ecrire_message(&mut sortie, &corps),
            Err(ErreurTrame::ReponseTropGrande)
        );
        assert!(
            sortie.is_empty(),
            "aucun octet ne doit partir quand la réponse est refusée"
        );
    }

    #[test]
    fn chaque_erreur_a_un_texte_francais_sans_donnee() {
        for erreur in [
            ErreurTrame::PrefixeTronque,
            ErreurTrame::LongueurNulle,
            ErreurTrame::LongueurHorsBornes,
            ErreurTrame::CorpsTronque,
            ErreurTrame::PasDUtf8,
            ErreurTrame::ReponseTropGrande,
            ErreurTrame::Transport,
        ] {
            let texte = erreur.to_string();
            assert!(!texte.is_empty(), "{erreur:?}");
            assert!(!texte.contains('{'), "aucune interpolation : {texte}");
        }
    }
}
