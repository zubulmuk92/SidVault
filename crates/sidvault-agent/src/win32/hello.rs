//! Windows Hello par NCrypt, et chiffrement RSA par BCrypt.
//!
//! # Pourquoi le fournisseur Passport, et pas `MS_PLATFORM_CRYPTO_PROVIDER`
//!
//! Une clé du fournisseur de plateforme (TPM) protégée par
//! `NCRYPT_UI_POLICY_PROPERTY` demande un **mot de passe de clé**, pas un geste
//! Windows Hello. Le fournisseur « Microsoft Passport Key Storage Provider »
//! range la clé dans le conteneur Windows Hello de l'utilisateur, adossé au TPM
//! quand il existe, et chaque usage de la clé privée passe par l'invite Hello
//! (empreinte, visage, ou PIN Windows). C'est le seul chemin documenté qui
//! **déchiffre** derrière un geste Hello (`docs/design.md` §4.3).
//!
//! # Pourquoi le chiffrement passe par BCrypt
//!
//! Sceller n'a besoin que de la clé publique. La passer par la clé Hello
//! pourrait, selon les versions de Windows, déclencher une invite au moment où
//! l'agent rescelle le secret après un déverrouillage par mot de passe, c'est
//! à dire sans que l'utilisateur ait rien demandé. Importer la clé publique
//! exportée dans BCrypt rend cette opération muette par construction.

use std::collections::HashMap;
use std::ptr;
use std::sync::Mutex;

use windows_sys::Win32::Security::Cryptography::{
    BCryptCloseAlgorithmProvider, BCryptDecrypt, BCryptDestroyKey, BCryptEncrypt,
    BCryptExportKey, BCryptFinalizeKeyPair, BCryptGenerateKeyPair, BCryptImportKeyPair,
    BCryptOpenAlgorithmProvider, NCryptCreatePersistedKey, NCryptDecrypt, NCryptDeleteKey,
    NCryptExportKey, NCryptFinalizeKey, NCryptFreeObject, NCryptOpenKey,
    NCryptOpenStorageProvider, NCryptSetProperty, BCRYPT_ALG_HANDLE, BCRYPT_KEY_HANDLE,
    BCRYPT_PAD_PKCS1, BCRYPT_RSAFULLPRIVATE_BLOB, BCRYPT_RSAPUBLIC_BLOB, BCRYPT_RSA_ALGORITHM,
    MS_NGC_KEY_STORAGE_PROVIDER, NCRYPT_ALLOW_ALL_USAGES, NCRYPT_KEY_HANDLE,
    NCRYPT_KEY_USAGE_PROPERTY, NCRYPT_LENGTH_PROPERTY, NCRYPT_OVERWRITE_KEY_FLAG,
    NCRYPT_PAD_PKCS1_FLAG, NCRYPT_PROV_HANDLE, NCRYPT_USE_CONTEXT_PROPERTY,
    NCRYPT_WINDOW_HANDLE_PROPERTY,
};
use zeroize::Zeroizing;

use super::to_wide_null;
use crate::hello::{CoffreHello, ErreurHello};
use crate::journal;

/// Taille des clés RSA créées : celle qu'impose le fournisseur Passport.
const BITS_RSA: u32 = 2048;

/// Taille maximale d'un bloc RSA 2048 bits, en octets.
const OCTETS_BLOC: usize = (BITS_RSA / 8) as usize;

/// Texte affiché dans l'invite Windows Hello.
const CONTEXTE: &str = "Déverrouiller le coffre SidVault";

/// Nom de la propriété qui force un geste à **chaque** usage de la clé
/// (`NCRYPT_NGC_CACHE_TYPE_PROPERTY`), et son ancien nom d'avant Windows 10
/// 1607. Absents de `windows-sys` 0.59, d'où ces deux constantes.
const CACHE_NGC: &str = "NgcCacheType";
const CACHE_NGC_ANCIEN: &str = "NgcCacheTypeProperty_Deprecated";
/// `NCRYPT_NGC_CACHE_TYPE_PROPERTY_AUTH_MANDATORY_FLAG`.
const CACHE_NGC_GESTE_OBLIGATOIRE: u32 = 1;

// Codes d'échec reconnus. Annulation : par l'utilisateur dans l'invite
// (`NTE_USER_CANCELLED`) ou par le système (`HRESULT_FROM_WIN32(ERROR_CANCELLED)`).
// Clé absente : le conteneur Hello a été réinitialisé, ou la clé supprimée.
const NTE_USER_CANCELLED: i32 = 0x8009_0036_u32 as i32;
const HRESULT_ERROR_CANCELLED: i32 = 0x8007_04C7_u32 as i32;
const NTE_BAD_KEYSET: i32 = 0x8009_0016_u32 as i32;
const NTE_NO_KEY: i32 = 0x8009_000D_u32 as i32;
const NTE_NOT_FOUND: i32 = 0x8009_0011_u32 as i32;

fn classer(code: i32, operation: &str) -> ErreurHello {
    match code {
        NTE_USER_CANCELLED | HRESULT_ERROR_CANCELLED => ErreurHello::Annule,
        NTE_BAD_KEYSET | NTE_NO_KEY | NTE_NOT_FOUND => ErreurHello::CleAbsente,
        _ => {
            journal::warn(&format!(
                "Windows Hello : {operation} a échoué (0x{:08X})",
                code as u32
            ));
            ErreurHello::Indisponible
        }
    }
}

fn verifier(code: i32, operation: &str) -> Result<(), ErreurHello> {
    if code >= 0 {
        Ok(())
    } else {
        Err(classer(code, operation))
    }
}

/// Poignée NCrypt libérée à la sortie de portée, sur tous les chemins.
struct Objet(usize);

impl Drop for Objet {
    fn drop(&mut self) {
        if self.0 != 0 {
            // SAFETY: la poignée a été obtenue d'une fonction NCrypt réussie
            // et n'est libérée qu'ici, une seule fois.
            unsafe { NCryptFreeObject(self.0) };
        }
    }
}

fn ouvrir_fournisseur() -> Result<Objet, ErreurHello> {
    let mut fournisseur: NCRYPT_PROV_HANDLE = 0;
    // SAFETY: pointeur valide vers la poignée de sortie ; nom de fournisseur
    // constant terminé par un zéro.
    let code =
        unsafe { NCryptOpenStorageProvider(&mut fournisseur, MS_NGC_KEY_STORAGE_PROVIDER, 0) };
    verifier(code, "l'ouverture du fournisseur Passport")?;
    Ok(Objet(fournisseur))
}

fn poser(objet: usize, nom: &str, valeur: &[u8]) -> i32 {
    let nom = to_wide_null(nom);
    // SAFETY: `objet` est une poignée NCrypt valide ; `nom` et `valeur`
    // restent vivants pendant l'appel.
    unsafe {
        NCryptSetProperty(
            objet,
            nom.as_ptr(),
            valeur.as_ptr(),
            valeur.len() as u32,
            0,
        )
    }
}

fn poser_constante(objet: usize, nom: *const u16, valeur: &[u8]) -> i32 {
    // SAFETY: `nom` est une constante `w!` terminée par un zéro ; voir `poser`.
    unsafe { NCryptSetProperty(objet, nom, valeur.as_ptr(), valeur.len() as u32, 0) }
}

/// Rattache l'invite à `fenetre` et y affiche [`CONTEXTE`]. Un échec ici ne
/// bloque rien : l'invite apparaîtra simplement sans parent, ou sans texte.
fn preparer_invite(cle: usize, fenetre: isize) {
    if fenetre != 0 {
        poser_constante(cle, NCRYPT_WINDOW_HANDLE_PROPERTY, &fenetre.to_ne_bytes());
    }
    let contexte = to_wide_null(CONTEXTE);
    let octets: Vec<u8> = contexte.iter().flat_map(|u| u.to_le_bytes()).collect();
    poser_constante(cle, NCRYPT_USE_CONTEXT_PROPERTY, &octets);
}

/// Accès réel à Windows Hello, pour l'utilisateur courant.
pub struct HelloWindows {
    sid: String,
}

impl HelloWindows {
    /// `sid` : SID textuel de l'utilisateur, que le fournisseur Passport exige
    /// en tête de tout nom de clé.
    pub fn new(sid: String) -> Self {
        Self { sid }
    }

    fn nom_de_cle(&self, label_id: u64) -> Vec<u16> {
        to_wide_null(&format!("{}//SidVault//{label_id:016x}", self.sid))
    }

    fn ouvrir_cle(&self, fournisseur: &Objet, label_id: u64) -> Result<Objet, ErreurHello> {
        let nom = self.nom_de_cle(label_id);
        let mut cle: NCRYPT_KEY_HANDLE = 0;
        // SAFETY: fournisseur valide, nom terminé par un zéro, sortie valide.
        let code = unsafe { NCryptOpenKey(fournisseur.0, &mut cle, nom.as_ptr(), 0, 0) };
        verifier(code, "l'ouverture de la clé")?;
        Ok(Objet(cle))
    }
}

impl CoffreHello for HelloWindows {
    fn creer_cle(&self, label_id: u64, fenetre: isize) -> Result<Vec<u8>, ErreurHello> {
        let fournisseur = ouvrir_fournisseur()?;
        let nom = self.nom_de_cle(label_id);
        let mut brute: NCRYPT_KEY_HANDLE = 0;
        // SAFETY: fournisseur valide, constantes et nom terminés par un zéro.
        let code = unsafe {
            NCryptCreatePersistedKey(
                fournisseur.0,
                &mut brute,
                BCRYPT_RSA_ALGORITHM,
                nom.as_ptr(),
                0,
                NCRYPT_OVERWRITE_KEY_FLAG,
            )
        };
        verifier(code, "la création de la clé")?;
        let cle = Objet(brute);

        verifier(
            poser_constante(cle.0, NCRYPT_LENGTH_PROPERTY, &BITS_RSA.to_le_bytes()),
            "le réglage de la longueur",
        )?;
        verifier(
            poser_constante(
                cle.0,
                NCRYPT_KEY_USAGE_PROPERTY,
                &NCRYPT_ALLOW_ALL_USAGES.to_le_bytes(),
            ),
            "le réglage des usages",
        )?;
        // Sans cette propriété, Windows peut réutiliser un geste récent sans
        // redemander : on veut une invite à chaque déverrouillage.
        let geste = CACHE_NGC_GESTE_OBLIGATOIRE.to_le_bytes();
        if poser(cle.0, CACHE_NGC, &geste) < 0 && poser(cle.0, CACHE_NGC_ANCIEN, &geste) < 0 {
            journal::warn("Windows Hello : impossible d'exiger un geste à chaque usage");
        }
        preparer_invite(cle.0, fenetre);

        // SAFETY: clé valide, pas encore finalisée. C'est ici que l'invite
        // Windows Hello apparaît.
        let code = unsafe { NCryptFinalizeKey(cle.0, 0) };
        verifier(code, "la finalisation de la clé")?;

        let mut taille: u32 = 0;
        // SAFETY: premier appel sans tampon pour connaître la taille.
        let code = unsafe {
            NCryptExportKey(
                cle.0,
                0,
                BCRYPT_RSAPUBLIC_BLOB,
                ptr::null(),
                ptr::null_mut(),
                0,
                &mut taille,
                0,
            )
        };
        verifier(code, "l'export de la clé publique")?;
        let mut publique = vec![0u8; taille as usize];
        // SAFETY: tampon de la taille annoncée par l'appel précédent.
        let code = unsafe {
            NCryptExportKey(
                cle.0,
                0,
                BCRYPT_RSAPUBLIC_BLOB,
                ptr::null(),
                publique.as_mut_ptr(),
                taille,
                &mut taille,
                0,
            )
        };
        verifier(code, "l'export de la clé publique")?;
        publique.truncate(taille as usize);
        Ok(publique)
    }

    fn dechiffrer(
        &self,
        label_id: u64,
        fenetre: isize,
        chiffre: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, ErreurHello> {
        let fournisseur = ouvrir_fournisseur()?;
        let cle = self.ouvrir_cle(&fournisseur, label_id)?;
        preparer_invite(cle.0, fenetre);

        let mut clair = Zeroizing::new(vec![0u8; OCTETS_BLOC]);
        let mut taille: u32 = 0;
        // SAFETY: clé valide ; tampon de sortie de la taille d'un bloc RSA,
        // borne haute de tout clair PKCS#1. L'invite apparaît ici.
        let code = unsafe {
            NCryptDecrypt(
                cle.0,
                chiffre.as_ptr(),
                chiffre.len() as u32,
                ptr::null(),
                clair.as_mut_ptr(),
                clair.len() as u32,
                &mut taille,
                NCRYPT_PAD_PKCS1_FLAG,
            )
        };
        verifier(code, "le déchiffrement")?;
        clair.truncate(taille as usize);
        Ok(clair)
    }

    fn supprimer_cle(&self, label_id: u64) {
        let Ok(fournisseur) = ouvrir_fournisseur() else {
            return;
        };
        let Ok(mut cle) = self.ouvrir_cle(&fournisseur, label_id) else {
            return;
        };
        // SAFETY: clé valide. En cas de succès, `NCryptDeleteKey` libère
        // aussi la poignée : elle ne doit plus l'être par `Drop`.
        let code = unsafe { NCryptDeleteKey(cle.0, 0) };
        if code >= 0 {
            cle.0 = 0;
        } else {
            journal::warn(&format!(
                "Windows Hello : la clé n'a pas pu être supprimée (0x{:08X})",
                code as u32
            ));
        }
    }
}

/// Fenêtre au premier plan, pour y rattacher l'invite d'activation : c'est
/// celle de l'application où l'utilisateur vient de cliquer. `0` si aucune.
pub fn fenetre_au_premier_plan() -> isize {
    // SAFETY: aucun argument ; la valeur n'est que transmise à NCrypt, qui
    // l'ignore si elle n'est plus valide.
    unsafe { windows_sys::Win32::UI::WindowsAndMessaging::GetForegroundWindow() as isize }
}

/// Algorithme RSA de BCrypt, fermé à la sortie de portée.
struct Algorithme(BCRYPT_ALG_HANDLE);

impl Drop for Algorithme {
    fn drop(&mut self) {
        // SAFETY: poignée obtenue d'un `BCryptOpenAlgorithmProvider` réussi.
        unsafe { BCryptCloseAlgorithmProvider(self.0, 0) };
    }
}

/// Clé BCrypt, détruite à la sortie de portée.
struct CleBcrypt(BCRYPT_KEY_HANDLE);

impl Drop for CleBcrypt {
    fn drop(&mut self) {
        // SAFETY: poignée obtenue d'un import ou d'une génération réussis.
        unsafe { BCryptDestroyKey(self.0) };
    }
}

fn ntstatus(code: i32, operation: &str) -> Result<(), ErreurHello> {
    if code >= 0 {
        Ok(())
    } else {
        journal::warn(&format!(
            "BCrypt : {operation} a échoué (0x{:08X})",
            code as u32
        ));
        Err(ErreurHello::Indisponible)
    }
}

fn rsa() -> Result<Algorithme, ErreurHello> {
    let mut alg: BCRYPT_ALG_HANDLE = ptr::null_mut();
    // SAFETY: sortie valide, identifiant d'algorithme constant.
    let code =
        unsafe { BCryptOpenAlgorithmProvider(&mut alg, BCRYPT_RSA_ALGORITHM, ptr::null(), 0) };
    ntstatus(code, "l'ouverture de RSA")?;
    Ok(Algorithme(alg))
}

fn importer(alg: &Algorithme, type_blob: *const u16, blob: &[u8]) -> Result<CleBcrypt, ErreurHello> {
    let mut cle: BCRYPT_KEY_HANDLE = ptr::null_mut();
    // SAFETY: algorithme valide ; `blob` vivant pendant l'appel. Un blob
    // falsifié est rejeté par BCrypt, jamais lu hors de ses bornes.
    let code = unsafe {
        BCryptImportKeyPair(
            alg.0,
            ptr::null_mut(),
            type_blob,
            &mut cle,
            blob.as_ptr(),
            blob.len() as u32,
            0,
        )
    };
    ntstatus(code, "l'import de la clé")?;
    Ok(CleBcrypt(cle))
}

/// Chiffre `clair` par la clé publique `cle_publique` (`BCRYPT_RSAPUBLIC_BLOB`),
/// remplissage PKCS#1 v1.5. Jamais d'invite : voir l'en-tête du module.
pub fn sceller(cle_publique: &[u8], clair: &[u8]) -> Result<Vec<u8>, ErreurHello> {
    let alg = rsa()?;
    let cle = importer(&alg, BCRYPT_RSAPUBLIC_BLOB, cle_publique)?;
    let mut sortie = vec![0u8; OCTETS_BLOC];
    let mut taille: u32 = 0;
    // SAFETY: clé valide ; tampon de la taille d'un bloc RSA 2048 bits, que
    // BCrypt refuse proprement si la clé importée est plus grande.
    let code = unsafe {
        BCryptEncrypt(
            cle.0,
            clair.as_ptr(),
            clair.len() as u32,
            ptr::null(),
            ptr::null_mut(),
            0,
            sortie.as_mut_ptr(),
            sortie.len() as u32,
            &mut taille,
            BCRYPT_PAD_PKCS1,
        )
    };
    ntstatus(code, "le chiffrement")?;
    sortie.truncate(taille as usize);
    Ok(sortie)
}

/// Windows Hello simulé par des clés RSA logicielles, pour les tests.
///
/// Mêmes formats que le vrai (clé publique `BCRYPT_RSAPUBLIC_BLOB`, PKCS#1
/// v1.5), donc [`sceller`] et le reste de l'agent sont exercés tels quels :
/// seule l'invite manque, et elle ne peut pas être automatisée.
#[derive(Default)]
pub struct HelloLogiciel {
    cles: Mutex<HashMap<u64, Zeroizing<Vec<u8>>>>,
    annuler: Mutex<bool>,
}

impl HelloLogiciel {
    /// Simule une invite que l'utilisateur ferme sans geste.
    pub fn annuler_les_invites(&self, oui: bool) {
        *self.annuler.lock().unwrap_or_else(|e| e.into_inner()) = oui;
    }

    /// Simule une réinitialisation de Windows Hello : toutes les clés
    /// disparaissent.
    pub fn oublier_les_cles(&self) {
        self.cles.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }

    /// Nombre de clés détenues.
    pub fn nombre_de_cles(&self) -> usize {
        self.cles.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    fn annule(&self) -> bool {
        *self.annuler.lock().unwrap_or_else(|e| e.into_inner())
    }
}

fn exporter(cle: &CleBcrypt, type_blob: *const u16) -> Result<Vec<u8>, ErreurHello> {
    let mut taille: u32 = 0;
    // SAFETY: clé valide ; premier appel sans tampon pour connaître la taille.
    let code = unsafe {
        BCryptExportKey(
            cle.0,
            ptr::null_mut(),
            type_blob,
            ptr::null_mut(),
            0,
            &mut taille,
            0,
        )
    };
    ntstatus(code, "l'export")?;
    let mut blob = vec![0u8; taille as usize];
    // SAFETY: tampon de la taille annoncée.
    let code = unsafe {
        BCryptExportKey(
            cle.0,
            ptr::null_mut(),
            type_blob,
            blob.as_mut_ptr(),
            taille,
            &mut taille,
            0,
        )
    };
    ntstatus(code, "l'export")?;
    blob.truncate(taille as usize);
    Ok(blob)
}

impl CoffreHello for HelloLogiciel {
    fn creer_cle(&self, label_id: u64, _fenetre: isize) -> Result<Vec<u8>, ErreurHello> {
        if self.annule() {
            return Err(ErreurHello::Annule);
        }
        let alg = rsa()?;
        let mut brute: BCRYPT_KEY_HANDLE = ptr::null_mut();
        // SAFETY: algorithme valide, sortie valide.
        let code = unsafe { BCryptGenerateKeyPair(alg.0, &mut brute, BITS_RSA, 0) };
        ntstatus(code, "la génération")?;
        let cle = CleBcrypt(brute);
        // SAFETY: clé générée, pas encore finalisée.
        ntstatus(unsafe { BCryptFinalizeKeyPair(cle.0, 0) }, "la finalisation")?;
        let privee = Zeroizing::new(exporter(&cle, BCRYPT_RSAFULLPRIVATE_BLOB)?);
        let publique = exporter(&cle, BCRYPT_RSAPUBLIC_BLOB)?;
        self.cles
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(label_id, privee);
        Ok(publique)
    }

    fn dechiffrer(
        &self,
        label_id: u64,
        _fenetre: isize,
        chiffre: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, ErreurHello> {
        let privee = self
            .cles
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&label_id)
            .cloned()
            .ok_or(ErreurHello::CleAbsente)?;
        if self.annule() {
            return Err(ErreurHello::Annule);
        }
        let alg = rsa()?;
        let cle = importer(&alg, BCRYPT_RSAFULLPRIVATE_BLOB, &privee)?;
        let mut clair = Zeroizing::new(vec![0u8; OCTETS_BLOC]);
        let mut taille: u32 = 0;
        // SAFETY: clé valide, tampon de la taille d'un bloc.
        let code = unsafe {
            BCryptDecrypt(
                cle.0,
                chiffre.as_ptr(),
                chiffre.len() as u32,
                ptr::null(),
                ptr::null_mut(),
                0,
                clair.as_mut_ptr(),
                clair.len() as u32,
                &mut taille,
                BCRYPT_PAD_PKCS1,
            )
        };
        ntstatus(code, "le déchiffrement")?;
        clair.truncate(taille as usize);
        Ok(clair)
    }

    fn supprimer_cle(&self, label_id: u64) {
        self.cles
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&label_id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn un_clair_scelle_se_dechiffre_par_la_cle_privee_correspondante() {
        let hello = HelloLogiciel::default();
        let publique = hello.creer_cle(9, 0).unwrap();
        let chiffre = sceller(&publique, b"quarante octets de secret et d'echeance").unwrap();
        assert_eq!(chiffre.len(), OCTETS_BLOC);
        let clair = hello.dechiffrer(9, 0, &chiffre).unwrap();
        assert_eq!(&clair[..], b"quarante octets de secret et d'echeance");
    }

    #[test]
    fn une_cle_publique_falsifiee_est_refusee_sans_panique() {
        assert_eq!(sceller(&[1, 2, 3], b"x"), Err(ErreurHello::Indisponible));
    }

    #[test]
    fn une_cle_oubliee_ou_une_invite_annulee_donnent_l_issue_attendue() {
        let hello = HelloLogiciel::default();
        let publique = hello.creer_cle(1, 0).unwrap();
        let chiffre = sceller(&publique, b"s").unwrap();
        hello.annuler_les_invites(true);
        assert_eq!(hello.dechiffrer(1, 0, &chiffre).unwrap_err(), ErreurHello::Annule);
        hello.annuler_les_invites(false);
        hello.oublier_les_cles();
        assert_eq!(
            hello.dechiffrer(1, 0, &chiffre).unwrap_err(),
            ErreurHello::CleAbsente
        );
    }

    #[test]
    fn le_nom_de_cle_commence_par_le_sid() {
        let hello = HelloWindows::new("S-1-5-21-1".to_owned());
        let nom = String::from_utf16(&hello.nom_de_cle(0xAB)).unwrap();
        assert_eq!(nom, "S-1-5-21-1//SidVault//00000000000000ab\0");
    }
}
