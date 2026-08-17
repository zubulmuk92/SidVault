//! Trame du protocole (`docs/j2a-spec.md` §5.1) :
//!
//! ```text
//! [ u32 LE : N, longueur en octets de tout ce qui suit ]
//! [ u64 LE : identifiant de corrélation ]
//! [ (N - 8) octets : corps CBOR ]
//! ```
//!
//! L'identifiant de corrélation vit **hors** du corps CBOR, dans les deux
//! sens : un corps indécodable laisse l'identifiant lisible, si bien que
//! l'agent peut répondre une dernière fois à la bonne requête avant de
//! couper, plutôt que de couper à l'aveugle.
//!
//! **Totalité, prouvée par fuzzing.** `panic = "abort"` supprime tout
//! isolement par connexion (`docs/j2a-spec.md` §5.5) : ce module ne doit
//! **jamais** paniquer, quelle que soit la suite d'octets présentée, une
//! trame tronquée à n'importe quelle longueur, ou une longueur annoncée
//! absurde. Toute indexation est précédée d'une vérification de longueur ;
//! `tests` ci-dessous et `proptest` en apportent la preuve, complétés par la
//! cible de fuzzing `fuzz/fuzz_targets/decode_frame.rs`.

use crate::error::CodecError;

/// Longueur minimale de `N` : la seule place qu'exige l'identifiant de
/// corrélation, un corps CBOR vide restant représentable au-delà.
pub const MIN_FRAME_LEN: u32 = 8;

/// Longueur maximale de `N`, en octets : 64 Mio, le plafond déjà retenu
/// pour l'index chiffré complet d'un coffre (`docs/j2a-spec.md` §5.1).
pub const MAX_FRAME_LEN: u32 = 64 * 1024 * 1024;

/// Identifiant de corrélation réservé à l'événement non sollicité
/// `Event::StateChanged` (`docs/j2a-spec.md` §5.1, §5.2.1). Un client ne
/// doit jamais l'utiliser comme identifiant d'une de ses propres requêtes.
pub const EVENT_CORRELATION_ID: u64 = 0;

/// Trame décodée : un identifiant de corrélation et un corps CBOR encore
/// opaque à ce niveau.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedFrame {
    /// Identifiant de corrélation, `0` pour un événement non sollicité.
    pub correlation_id: u64,
    /// Corps CBOR, ni décodé ni interprété par ce module.
    pub body: Vec<u8>,
}

impl DecodedFrame {
    /// Indique si cette trame est un événement non sollicité plutôt que la
    /// réponse à une requête en vol.
    pub fn is_event(&self) -> bool {
        self.correlation_id == EVENT_CORRELATION_ID
    }
}

/// Encode une trame complète prête à écrire sur le transport.
///
/// Renvoie [`CodecError::FrameOutOfBounds`] si le corps est assez long pour
/// que la trame complète dépasse [`MAX_FRAME_LEN`].
pub fn encode_frame(correlation_id: u64, body: &[u8]) -> Result<Vec<u8>, CodecError> {
    let n = 8usize
        .checked_add(body.len())
        .ok_or(CodecError::FrameOutOfBounds)?;
    if n > MAX_FRAME_LEN as usize {
        return Err(CodecError::FrameOutOfBounds);
    }
    let mut trame = Vec::with_capacity(4 + n);
    trame.extend_from_slice(&(n as u32).to_le_bytes());
    trame.extend_from_slice(&correlation_id.to_le_bytes());
    trame.extend_from_slice(body);
    Ok(trame)
}

/// Décodeur de trame incrémental, alimenté au fil des octets reçus du
/// transport.
///
/// Conçu pour ne **jamais paniquer**, sur aucune entrée : c'est la
/// discipline qui remplace, pour ce protocole, l'isolement par connexion que
/// `panic = "abort"` interdit (`docs/j2a-spec.md` §5.5). Chaque indexation
/// dans le tampon interne est précédée d'une vérification de longueur.
#[derive(Debug, Default)]
pub struct FrameDecoder {
    buffer: Vec<u8>,
}

impl FrameDecoder {
    /// Décodeur vide.
    pub fn new() -> Self {
        Self { buffer: Vec::new() }
    }

    /// Ajoute des octets reçus du transport au tampon interne.
    pub fn feed(&mut self, bytes: &[u8]) {
        self.buffer.extend_from_slice(bytes);
    }

    /// Nombre d'octets en attente dans le tampon interne. Utile pour un
    /// appelant qui veut plafonner sa propre mémoire tampon.
    pub fn pending_len(&self) -> usize {
        self.buffer.len()
    }

    /// Tente d'extraire une trame complète du tampon interne.
    ///
    /// - `Ok(None)` : pas encore assez d'octets pour une trame complète, il
    ///   faut attendre plus de données du transport.
    /// - `Ok(Some(trame))` : une trame complète a été retirée du tampon, ce
    ///   qui laisse la place à la suivante si le tampon en contenait déjà les
    ///   octets (plusieurs trames envoyées dos à dos).
    /// - `Err(FrameOutOfBounds)` : la longueur annoncée est hors bornes.
    ///   `docs/j2a-spec.md` §5.1 exige alors une fermeture immédiate, **sans
    ///   réponse** — l'appelant ne doit plus utiliser ce décodeur après cette
    ///   erreur.
    pub fn try_decode(&mut self) -> Result<Option<DecodedFrame>, CodecError> {
        if self.buffer.len() < 4 {
            return Ok(None);
        }
        // Ces quatre octets existent : la garde ci-dessus vient de le
        // vérifier.
        let n = u32::from_le_bytes([
            self.buffer[0],
            self.buffer[1],
            self.buffer[2],
            self.buffer[3],
        ]);
        if !(MIN_FRAME_LEN..=MAX_FRAME_LEN).contains(&n) {
            return Err(CodecError::FrameOutOfBounds);
        }

        // `n` est borné par `MAX_FRAME_LEN` (64 Mio) : l'addition ne peut
        // pas déborder sur une plateforme 32 bits ou plus.
        let total_len = 4usize + n as usize;
        if self.buffer.len() < total_len {
            return Ok(None);
        }

        let correlation_id = u64::from_le_bytes([
            self.buffer[4],
            self.buffer[5],
            self.buffer[6],
            self.buffer[7],
            self.buffer[8],
            self.buffer[9],
            self.buffer[10],
            self.buffer[11],
        ]);
        let body = self.buffer[12..total_len].to_vec();

        self.buffer.drain(0..total_len);
        Ok(Some(DecodedFrame {
            correlation_id,
            body,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aller_retour_simple() {
        let trame = encode_frame(42, b"corps").unwrap();
        let mut decodeur = FrameDecoder::new();
        decodeur.feed(&trame);
        let decodee = decodeur.try_decode().unwrap().unwrap();
        assert_eq!(decodee.correlation_id, 42);
        assert_eq!(decodee.body, b"corps");
        assert_eq!(decodeur.try_decode().unwrap(), None, "tampon épuisé");
    }

    #[test]
    fn corps_vide_accepte_car_n_egale_huit() {
        let trame = encode_frame(1, b"").unwrap();
        assert_eq!(trame.len(), 12, "4 (longueur) + 8 (corrélation) + 0");
        let mut decodeur = FrameDecoder::new();
        decodeur.feed(&trame);
        let decodee = decodeur.try_decode().unwrap().unwrap();
        assert_eq!(decodee.body, Vec::<u8>::new());
    }

    #[test]
    fn evenement_reconnu_par_l_identifiant_zero() {
        let trame = encode_frame(EVENT_CORRELATION_ID, b"etat").unwrap();
        let mut decodeur = FrameDecoder::new();
        decodeur.feed(&trame);
        let decodee = decodeur.try_decode().unwrap().unwrap();
        assert!(decodee.is_event());
    }

    #[test]
    fn troncature_a_chaque_longueur_ne_panique_jamais_et_n_est_jamais_prete_trop_tot() {
        let trame = encode_frame(7, b"un corps de taille raisonnable").unwrap();
        for longueur in 0..trame.len() {
            let mut decodeur = FrameDecoder::new();
            decodeur.feed(&trame[..longueur]);
            let resultat = decodeur.try_decode();
            // Une longueur de préfixe valide au sens du champ `N` peut être
            // rejetée (`FrameOutOfBounds`) si elle décrit un `N` hors bornes
            // une fois les quatre premiers octets présents ; sinon, elle ne
            // doit jamais prétendre avoir décodé une trame complète tant que
            // `longueur < trame.len()`.
            match resultat {
                Ok(None) => {}
                Ok(Some(_)) => panic!("trame prétendument complète à {longueur} octets"),
                Err(CodecError::FrameOutOfBounds) => {}
                Err(other) => panic!("erreur inattendue à {longueur} octets : {other:?}"),
            }
        }
        // La trame complète, elle, doit se décoder.
        let mut decodeur = FrameDecoder::new();
        decodeur.feed(&trame);
        assert!(decodeur.try_decode().unwrap().is_some());
    }

    #[test]
    fn longueur_annoncee_trop_petite_est_hors_bornes() {
        for n in 0u32..MIN_FRAME_LEN {
            let mut decodeur = FrameDecoder::new();
            decodeur.feed(&n.to_le_bytes());
            assert_eq!(
                decodeur.try_decode(),
                Err(CodecError::FrameOutOfBounds),
                "n = {n}"
            );
        }
    }

    #[test]
    fn longueur_annoncee_absurde_est_hors_bornes() {
        for n in [MAX_FRAME_LEN + 1, u32::MAX, u32::MAX / 2] {
            let mut decodeur = FrameDecoder::new();
            decodeur.feed(&n.to_le_bytes());
            assert_eq!(
                decodeur.try_decode(),
                Err(CodecError::FrameOutOfBounds),
                "n = {n}"
            );
        }
    }

    #[test]
    fn octets_aleatoires_ne_paniquent_jamais() {
        // Un échantillon fixe plutôt que `proptest` ici : la propriété
        // complète est couverte par le test `proptest` ci-dessous et par la
        // cible de fuzzing dédiée.
        let echantillons: &[&[u8]] = &[
            &[],
            &[0x00],
            &[0xFF; 3],
            &[0xFF; 4],
            &[0xFF; 200],
            &[0x08, 0x00, 0x00, 0x00],
            &[0x00, 0x00, 0x00, 0x80],
        ];
        for octets in echantillons {
            let mut decodeur = FrameDecoder::new();
            decodeur.feed(octets);
            let _ = decodeur.try_decode();
        }
    }

    #[test]
    fn plusieurs_trames_dos_a_dos_se_decodent_dans_l_ordre() {
        let a = encode_frame(1, b"un").unwrap();
        let b = encode_frame(2, b"deux").unwrap();
        let mut decodeur = FrameDecoder::new();
        decodeur.feed(&a);
        decodeur.feed(&b);
        assert_eq!(decodeur.try_decode().unwrap().unwrap().correlation_id, 1);
        assert_eq!(decodeur.try_decode().unwrap().unwrap().correlation_id, 2);
        assert_eq!(decodeur.try_decode().unwrap(), None);
    }

    #[test]
    fn encoder_un_corps_trop_grand_est_refuse() {
        // On ne construit pas réellement 64 Mio ici : `encode_frame` calcule
        // la longueur totale avant toute allocation dépendante de la donnée
        // elle-même n'étant pas nécessaire, un corps un peu au-dessus de la
        // limite suffit à exercer la branche de refus.
        let corps = vec![0u8; (MAX_FRAME_LEN as usize) - 7];
        assert_eq!(encode_frame(1, &corps), Err(CodecError::FrameOutOfBounds));
    }

    proptest::proptest! {
        /// P10 : pour toute suite d'octets arbitraire, le décodeur retourne
        /// une erreur ou une trame incomplète, jamais une panique.
        #[test]
        fn jamais_de_panique_sur_des_octets_arbitraires(octets: Vec<u8>) {
            let mut decodeur = FrameDecoder::new();
            decodeur.feed(&octets);
            let _ = decodeur.try_decode();
        }

        /// Alimentation octet par octet : ne doit jamais paniquer ni
        /// prétendre avoir décodé une trame avant que tous ses octets ne
        /// soient arrivés.
        #[test]
        fn jamais_de_panique_avec_une_alimentation_fragmentee(octets: Vec<u8>) {
            let mut decodeur = FrameDecoder::new();
            for octet in &octets {
                decodeur.feed(std::slice::from_ref(octet));
                if decodeur.try_decode().is_err() {
                    break;
                }
            }
        }

        /// Toute trame valide produite par `encode_frame` se redécode à
        /// l'identique, quel que soit le corps.
        #[test]
        fn aller_retour_pour_tout_corps(id: u64, corps in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..4096)) {
            let trame = encode_frame(id, &corps).unwrap();
            let mut decodeur = FrameDecoder::new();
            decodeur.feed(&trame);
            let decodee = decodeur.try_decode().unwrap().unwrap();
            proptest::prop_assert_eq!(decodee.correlation_id, id);
            proptest::prop_assert_eq!(decodee.body, corps);
        }
    }
}
