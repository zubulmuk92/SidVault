#!/usr/bin/env python3
"""Lecteur de référence, autonome, pour le format de fichier .svault de SidVault.

Ce script existe pour honorer un engagement du projet (docs/design.md §12) :
« Personne ne doit dépendre du binaire du projet pour récupérer ses propres
mots de passe. » Il ne dépend d'aucun code de SidVault : uniquement de
bibliothèques Python tierces, largement maintenues, pour les primitives
cryptographiques elles-mêmes.

La disposition binaire complète, le calcul des données associées (AAD) et
les schémas CBOR sont documentés dans docs/format-svault.md. Ce script en
est l'implémentation miroir : lisez le document si un passage de ce fichier
n'est pas clair, et inversement.

--------------------------------------------------------------------------
Dépendances tierces (aucune n'est fournie par la bibliothèque standard) :

    pip install cbor2 pycryptodome argon2-cffi

  - cbor2         : décodage CBOR (index et corps d'entrée en clair).
  - pycryptodome  : XChaCha20-Poly1305 (nonce de 24 octets). La bibliothèque
                    `cryptography` (PyCA), plus répandue, N'IMPLÉMENTE PAS
                    cette variante à nonce étendu : son ChaCha20Poly1305
                    n'accepte qu'un nonce de 12 octets. PyCryptodome accepte
                    un nonce de 24 octets et applique alors automatiquement
                    la construction XChaCha20-Poly1305 (HChaCha20 puis
                    ChaCha20-Poly1305 IETF) — exactement celle utilisée par
                    la crate Rust `chacha20poly1305` de SidVault.
  - argon2-cffi   : Argon2id. Son API publique de haut niveau
                    (`argon2.low_level.hash_secret_raw`) ne permet PAS de
                    fournir le paramètre `secret` (le poivre, ici le
                    fichier-clé ou le secret machine) séparément du mot de
                    passe. Ce script accède donc directement aux liaisons
                    cffi bas niveau (`argon2.low_level.ffi` / `.lib`) que le
                    paquet expose publiquement à cet effet, pour construire
                    un contexte Argon2 C (struct Argon2_Context) où
                    `secret`/`secretlen` sont réellement renseignés. Cette
                    approche a été vérifiée : pour les mêmes mot de passe,
                    sel, poivre et paramètres de coût, elle produit un
                    résultat identique, octet pour octet, à celui du code
                    Rust (`argon2::Argon2::new_with_secret`).

  HKDF-SHA256 (utilisé uniquement pour le keyslot de récupération) est
  disponible dans PyCryptodome (`Crypto.Protocol.KDF.HKDF`) : aucune
  dépendance supplémentaire n'est nécessaire pour cette partie.

  Aucune primitive cryptographique n'est réimplémentée à la main dans ce
  script : seules l'analyse binaire (struct.unpack) et l'encodage Base32 de
  la clé de récupération (bibliothèque standard `base64`) le sont, ce qui
  ne constitue pas une primitive cryptographique.

--------------------------------------------------------------------------
Usage :

    python reference-reader.py COFFRE.svault --keyfile FICHIER_CLE
    python reference-reader.py COFFRE.svault --recovery-key

Le mot de passe maître est toujours demandé de façon interactive (jamais en
argument de ligne de commande, pour ne pas finir dans l'historique du
shell). Idem pour la clé de récupération si `--recovery-key` est donné sans
valeur.
"""

from __future__ import annotations

import argparse
import getpass
import hashlib
import struct
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

try:
    import cbor2
except ImportError:
    sys.exit("dépendance manquante : pip install cbor2")

try:
    from Crypto.Cipher import ChaCha20_Poly1305
    from Crypto.Hash import SHA256 as PC_SHA256
    from Crypto.Protocol.KDF import HKDF
except ImportError:
    sys.exit("dépendance manquante : pip install pycryptodome")

try:
    from argon2.low_level import ffi as _ffi
    from argon2.low_level import lib as _lib
except ImportError:
    sys.exit("dépendance manquante : pip install argon2-cffi")


# ==========================================================================
# Constantes du format — voir docs/format-svault.md, Annexe A.
# ==========================================================================

MAGIC = b"SIDVAULT"
FORMAT_VERSION = 1

HEADER_PREFIX_LEN = 88
KEYSLOT_RECORD_LEN = 128
NONCE_LEN = 24
TAG_LEN = 16
WRAPPED_LEN = 48  # 32 octets de clé de coffre + 16 octets de balise.
MAX_KEYSLOTS = 32
MAX_INDEX_LEN = 64 * 1024 * 1024
MAX_ENTRY_COUNT = 100_000
MAX_ENTRY_CIPHERTEXT_LEN = 1024 * 1024
ENTRY_PREFIX_LEN = 16 + NONCE_LEN + 4  # id, nonce, longueur.

ARGON2_M_KIB_MIN, ARGON2_M_KIB_MAX = 8_192, 4_194_304
ARGON2_T_MIN, ARGON2_T_MAX = 1, 16
ARGON2_P_MIN, ARGON2_P_MAX = 1, 16

RECOVERY_HKDF_INFO = b"sidvault-recovery-v1"

KEYSLOT_KIND_PASSWORD_KEYFILE = 0
KEYSLOT_KIND_RECOVERY = 1
KEYSLOT_KIND_MACHINE = 2
# Secret scellé par Windows Hello (HKDF, étiquette `sidvault-hello-v1`). Ce
# script le reconnaît pour ne pas rejeter un coffre où l'option est active,
# mais ne l'ouvre pas : le secret ne sort du TPM que par un geste Hello.
KEYSLOT_KIND_HELLO = 4

RECOVERY_KEY_CHARS = 56  # 8 groupes de 7 caractères Base32.


class FormatError(ValueError):
    """Le fichier ne respecte pas le format .svault — voir le message."""


def _read_secret(prompt: str) -> str:
    """Lit une donnée sensible (mot de passe, clé de récupération).

    Sur un terminal interactif réel, utilise `getpass` (saisie sans écho).
    Si l'entrée standard n'est pas un terminal (script de vérification
    automatisé, redirection), lit une ligne sur `stdin` : sous Windows,
    `getpass.getpass` lit directement la console et ignore silencieusement
    toute redirection de `stdin`, ce qui bloquerait indéfiniment un appel
    non interactif plutôt que d'échouer proprement.
    """
    if sys.stdin.isatty():
        return getpass.getpass(prompt)
    print(prompt, end="", file=sys.stderr, flush=True)
    ligne = sys.stdin.readline()
    if not ligne:
        raise FormatError("entrée attendue sur stdin, aucune donnée reçue")
    return ligne.rstrip("\r\n")


# ==========================================================================
# Primitives cryptographiques
# ==========================================================================


def xchacha20poly1305_open(key: bytes, nonce: bytes, aad: bytes, ciphertext: bytes) -> bytes:
    """Déchiffre et authentifie `ciphertext` (balise Poly1305 en 16 derniers octets).

    Lève `ValueError` si l'authentification échoue — clé, nonce, AAD ou
    texte chiffré incorrects, ou fichier falsifié : indistinguable par
    construction, comme dans l'implémentation Rust.
    """
    if len(nonce) != NONCE_LEN:
        raise FormatError(f"nonce de {len(nonce)} octets, {NONCE_LEN} attendus")
    if len(ciphertext) < TAG_LEN:
        raise FormatError("texte chiffré plus court que la balise d'authentification")
    body, tag = ciphertext[:-TAG_LEN], ciphertext[-TAG_LEN:]
    cipher = ChaCha20_Poly1305.new(key=key, nonce=nonce)
    cipher.update(aad)
    try:
        return cipher.decrypt_and_verify(body, tag)
    except ValueError as exc:
        raise FormatError(
            "échec d'authentification : le coffre a été modifié ou endommagé, "
            "ou les identifiants fournis sont incorrects"
        ) from exc


def argon2id_raw(
    password: bytes,
    salt: bytes,
    secret: Optional[bytes],
    t_cost: int,
    m_cost: int,
    parallelism: int,
    hash_len: int = 32,
) -> bytes:
    """Argon2id, version 0x13 (19), avec le paramètre `secret` natif d'Argon2.

    `secret` reçoit le poivre (fichier-clé ou secret machine) — jamais
    concaténé au mot de passe ni mélangé au sel, exactement comme
    `argon2::Argon2::new_with_secret` côté Rust. C'est ce paramètre que
    `argon2.low_level.hash_secret_raw` (l'API publique haut niveau du
    paquet) ne permet pas de renseigner : on construit donc directement un
    contexte C Argon2 (`struct Argon2_Context`) via les liaisons cffi bas
    niveau publiquement exposées par argon2-cffi (`argon2.low_level.ffi` et
    `.lib`), pour appeler `argon2_ctx` avec `secret`/`secretlen` peuplés.
    """
    out = _ffi.new("uint8_t[]", hash_len)
    pwd_buf = _ffi.new("uint8_t[]", password) if password else _ffi.NULL
    salt_buf = _ffi.new("uint8_t[]", salt)
    if secret:
        secret_buf = _ffi.new("uint8_t[]", secret)
        secret_len = len(secret)
    else:
        secret_buf = _ffi.NULL
        secret_len = 0

    ctx = _ffi.new("struct Argon2_Context*")
    ctx.out = out
    ctx.outlen = hash_len
    ctx.pwd = pwd_buf
    ctx.pwdlen = len(password)
    ctx.salt = salt_buf
    ctx.saltlen = len(salt)
    ctx.secret = secret_buf
    ctx.secretlen = secret_len
    ctx.ad = _ffi.NULL
    ctx.adlen = 0
    ctx.t_cost = t_cost
    ctx.m_cost = m_cost
    ctx.lanes = parallelism
    ctx.threads = parallelism
    ctx.version = _lib.ARGON2_VERSION_13
    ctx.allocate_cbk = _ffi.NULL
    ctx.free_cbk = _ffi.NULL
    ctx.flags = _lib.ARGON2_DEFAULT_FLAGS

    rc = _lib.argon2_ctx(ctx, _lib.Argon2_id)
    if rc != _lib.ARGON2_OK:
        message = _ffi.string(_lib.argon2_error_message(rc)).decode("ascii", "replace")
        raise FormatError(f"échec Argon2id : {message}")
    return bytes(_ffi.buffer(out, hash_len))


def hkdf_sha256_recovery(recovery_key: bytes, salt: bytes) -> bytes:
    """HKDF-SHA256 (extraction puis expansion), pour le keyslot de récupération."""
    return HKDF(
        master=recovery_key,
        key_len=32,
        salt=salt,
        hashmod=PC_SHA256,
        context=RECOVERY_HKDF_INFO,
    )


# ==========================================================================
# Clé de récupération imprimée — encodage et analyse (spec §9)
# ==========================================================================

_BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"


def _base32_decode_nopad(s: str) -> bytes:
    """Décode du Base32 RFC 4648 standard, sans remplissage."""
    if any(c not in _BASE32_ALPHABET for c in s):
        raise FormatError("caractère hors de l'alphabet Base32 standard (A-Z, 2-7)")
    # `base64.b32decode` exige un multiple de 8 caractères ; on complète
    # avec le caractère de remplissage standard avant de décoder.
    import base64

    padded = s + "=" * ((8 - len(s) % 8) % 8)
    try:
        return base64.b32decode(padded)
    except Exception as exc:  # binascii.Error notamment
        raise FormatError("Base32 invalide") from exc


def parse_recovery_key(saisie: str) -> bytes:
    """Analyse une clé de récupération recopiée à la main.

    Tolère minuscules, espaces et absence de tirets. Rejette toute saisie
    dont l'empreinte ne correspond pas : une faute de frappe non détectée
    dériverait silencieusement une mauvaise clé d'enveloppe.
    """
    normalise = "".join(c.upper() for c in saisie if not c.isspace() and c != "-")
    if len(normalise) != RECOVERY_KEY_CHARS:
        raise FormatError(
            f"clé de récupération malformée : {len(normalise)} caractères utiles, "
            f"{RECOVERY_KEY_CHARS} attendus"
        )
    charge = _base32_decode_nopad(normalise)
    if len(charge) != 32 + 3:
        raise FormatError("clé de récupération malformée : longueur décodée incorrecte")
    key, empreinte = charge[:32], charge[32:]
    if hashlib.sha256(key).digest()[:3] != empreinte:
        raise FormatError("clé de récupération malformée : empreinte incorrecte (faute de frappe ?)")
    return key


# ==========================================================================
# Analyse binaire du fichier .svault (spec §1 à §7)
# ==========================================================================


@dataclass
class Keyslot:
    kind: int
    m_kib: int
    t: int
    p: int
    salt: bytes
    nonce: bytes
    wrapped: bytes
    label_id: int
    aad_prefix: bytes  # octets [0..72) du record : ce qui entre dans l'AAD.


@dataclass
class Header:
    vault_id: bytes
    index_nonce: bytes
    index_len: int
    entry_count: int
    generation: int
    keyslots: list[Keyslot]
    header_len: int

    @property
    def aad_core(self) -> bytes:
        """AAD_CORE = magic ‖ format_version(LE) ‖ vault_id — spec §6.1.

        Ne dépend délibérément pas de `generation` : voir `aad_index`.
        """
        return MAGIC + struct.pack("<H", FORMAT_VERSION) + self.vault_id

    @property
    def aad_index(self) -> bytes:
        """AAD_index = AAD_CORE ‖ generation(LE, 4 octets) — spec §6.3.

        L'index est déjà entièrement rescellé à chaque sauvegarde du coffre :
        y lier le compteur de génération ne coûte rien. Le corps d'une
        entrée, lui, reste lié à `AAD_CORE ‖ id` seul (voir `open_entry`
        ci-dessous) — le lier aussi à la génération forcerait un
        rechiffrement de chaque entrée à chaque sauvegarde.
        """
        return self.aad_core + struct.pack("<I", self.generation)


@dataclass
class EntryRecord:
    entry_id: bytes
    nonce: bytes
    ciphertext: bytes


def _parse_keyslot(record: bytes) -> Keyslot:
    if len(record) != KEYSLOT_RECORD_LEN:
        raise FormatError("enregistrement de keyslot de taille incorrecte")
    kind = record[0]
    if kind not in (KEYSLOT_KIND_PASSWORD_KEYFILE, KEYSLOT_KIND_RECOVERY, KEYSLOT_KIND_MACHINE,
                    KEYSLOT_KIND_HELLO):
        raise FormatError(f"type de keyslot inconnu : {kind}")
    if record[1:4] != b"\x00\x00\x00":
        raise FormatError("champ réservé non nul dans un enregistrement de keyslot")

    m_kib, t, p = struct.unpack_from("<III", record, 4)
    if kind in (KEYSLOT_KIND_RECOVERY, KEYSLOT_KIND_HELLO):
        if (m_kib, t, p) != (0, 0, 0):
            raise FormatError("un keyslot HKDF (récupération, Hello) ne doit porter aucun paramètre Argon2")
    else:
        if not (ARGON2_M_KIB_MIN <= m_kib <= ARGON2_M_KIB_MAX):
            raise FormatError(f"argon2_m_kib hors bornes : {m_kib}")
        if not (ARGON2_T_MIN <= t <= ARGON2_T_MAX):
            raise FormatError(f"argon2_t hors bornes : {t}")
        if not (ARGON2_P_MIN <= p <= ARGON2_P_MAX):
            raise FormatError(f"argon2_p hors bornes : {p}")

    salt = record[16:48]
    nonce = record[48:72]
    wrapped = record[72:120]
    (label_id,) = struct.unpack_from("<Q", record, 120)
    if kind not in (KEYSLOT_KIND_MACHINE, KEYSLOT_KIND_HELLO) and label_id != 0:
        raise FormatError("label_id non nul sur un keyslot qui n'est ni Machine ni Hello")

    return Keyslot(
        kind=kind, m_kib=m_kib, t=t, p=p, salt=salt, nonce=nonce,
        wrapped=wrapped, label_id=label_id, aad_prefix=record[:72],
    )


def parse_header(data: bytes) -> Header:
    if len(data) < HEADER_PREFIX_LEN:
        raise FormatError("fichier trop court pour contenir un en-tête")
    if data[0:8] != MAGIC:
        raise FormatError("magic incorrect : ce n'est pas un coffre SidVault")

    (version,) = struct.unpack_from("<H", data, 8)
    if version != FORMAT_VERSION:
        raise FormatError(f"version de format non prise en charge : {version}")

    (header_len,) = struct.unpack_from("<H", data, 10)
    keyslot_count = data[12]
    if data[13:16] != b"\x00\x00\x00":
        raise FormatError("champ réservé non nul (offset 13) dans l'en-tête")
    # Les octets 84..88 ne sont plus réservés : ils portent `generation`
    # (u32 LE), lu plus bas. N'importe quelle valeur y est valide.

    if not (1 <= keyslot_count <= MAX_KEYSLOTS):
        raise FormatError(f"nombre de keyslots hors bornes : {keyslot_count}")
    if header_len != HEADER_PREFIX_LEN + keyslot_count * KEYSLOT_RECORD_LEN:
        raise FormatError("header_len incohérent avec keyslot_count")
    if len(data) < header_len:
        raise FormatError("fichier tronqué avant la fin de l'en-tête")

    vault_id = data[16:48]
    index_nonce = data[48:72]
    (index_len,) = struct.unpack_from("<Q", data, 72)
    if index_len > MAX_INDEX_LEN:
        raise FormatError(f"index_len démesuré : {index_len}")
    (entry_count,) = struct.unpack_from("<I", data, 80)
    if entry_count > MAX_ENTRY_COUNT:
        raise FormatError(f"entry_count démesuré : {entry_count}")

    (generation,) = struct.unpack_from("<I", data, 84)

    keyslots = []
    for i in range(keyslot_count):
        start = HEADER_PREFIX_LEN + i * KEYSLOT_RECORD_LEN
        keyslots.append(_parse_keyslot(data[start:start + KEYSLOT_RECORD_LEN]))

    return Header(
        vault_id=vault_id, index_nonce=index_nonce, index_len=index_len,
        entry_count=entry_count, generation=generation, keyslots=keyslots,
        header_len=header_len,
    )


def parse_entry_records(data: bytes, count: int) -> list[EntryRecord]:
    """Analyse exactement `count` enregistrements consécutifs, sans reste."""
    records = []
    pos = 0
    for _ in range(count):
        if len(data) - pos < ENTRY_PREFIX_LEN:
            raise FormatError("enregistrement d'entrée tronqué")
        entry_id = data[pos:pos + 16]
        nonce = data[pos + 16:pos + 16 + NONCE_LEN]
        (length,) = struct.unpack_from("<I", data, pos + 16 + NONCE_LEN)
        if length < TAG_LEN or length > MAX_ENTRY_CIPHERTEXT_LEN:
            raise FormatError(f"longueur de texte chiffré d'entrée hors bornes : {length}")
        ct_start = pos + ENTRY_PREFIX_LEN
        ct_end = ct_start + length
        if ct_end > len(data):
            raise FormatError("texte chiffré d'entrée tronqué")
        records.append(EntryRecord(entry_id=entry_id, nonce=nonce, ciphertext=data[ct_start:ct_end]))
        pos = ct_end
    if pos != len(data):
        raise FormatError(
            f"{len(data) - pos} octet(s) résiduel(s) après le dernier enregistrement d'entrée"
        )
    return records


def parse_vault_file(data: bytes) -> tuple[Header, bytes, list[EntryRecord]]:
    header = parse_header(data)
    if header.index_len == 0:
        if header.entry_count != 0:
            raise FormatError("index vide annonçant pourtant des entrées")
    elif header.index_len < TAG_LEN:
        raise FormatError("index_len structurellement impossible pour un texte chiffré AEAD")

    index_start = header.header_len
    index_end = index_start + header.index_len
    if index_end > len(data):
        raise FormatError("blob d'index tronqué")

    index_ciphertext = data[index_start:index_end]
    records = parse_entry_records(data[index_end:], header.entry_count)
    return header, index_ciphertext, records


# ==========================================================================
# Déverrouillage
# ==========================================================================


def _derive_wrapping_key(slot: Keyslot, password: Optional[bytes], pepper: Optional[bytes],
                          recovery_key: Optional[bytes]) -> bytes:
    if slot.kind == KEYSLOT_KIND_RECOVERY:
        if recovery_key is None:
            raise FormatError("ce keyslot exige la clé de récupération")
        return hkdf_sha256_recovery(recovery_key, slot.salt)
    # PasswordKeyfile ou Machine : Argon2id avec mot de passe + poivre.
    if password is None:
        raise FormatError("ce keyslot exige le mot de passe maître")
    return argon2id_raw(password, slot.salt, pepper, slot.t, slot.m_kib, slot.p)


def unlock_vault_key(
    header: Header,
    *,
    password: Optional[bytes] = None,
    pepper: Optional[bytes] = None,
    recovery_key: Optional[bytes] = None,
) -> bytes:
    """Essaie chaque keyslot du type correspondant aux identifiants fournis.

    Reproduit `LockedVault::unlock` : ne distingue jamais « mauvais mot de
    passe » de « aucun keyslot de ce type » — les deux lèvent la même
    erreur, pour ne rien révéler à l'appelant.
    """
    wanted_kind = KEYSLOT_KIND_RECOVERY if recovery_key is not None else KEYSLOT_KIND_PASSWORD_KEYFILE
    candidats = [s for s in header.keyslots if s.kind == wanted_kind]
    # Un keyslot Machine se déverrouille avec les mêmes facteurs
    # (mot de passe + secret) qu'un PasswordKeyfile ; ce script ne gère pas
    # le secret TPM (spécifique à Windows Hello), donc seul PasswordKeyfile
    # est proposé en pratique via --keyfile.
    for slot in candidats:
        try:
            wrapping_key = _derive_wrapping_key(slot, password, pepper, recovery_key)
            aad = header.aad_core + slot.aad_prefix
            vault_key = xchacha20poly1305_open(wrapping_key, slot.nonce, aad, slot.wrapped)
        except FormatError:
            continue
        if len(vault_key) != 32:
            continue
        return vault_key
    raise FormatError("aucun keyslot ne correspond aux identifiants fournis")


def open_index(header: Header, vault_key: bytes, index_ciphertext: bytes) -> list[dict]:
    if header.index_len == 0:
        return []
    plain = xchacha20poly1305_open(vault_key, header.index_nonce, header.aad_index, index_ciphertext)
    metas = cbor2.loads(plain)
    if not isinstance(metas, list):
        raise FormatError("l'index déchiffré n'est pas un tableau CBOR")
    return metas


def open_entry(header: Header, vault_key: bytes, record: EntryRecord) -> dict:
    aad = header.aad_core + record.entry_id
    plain = xchacha20poly1305_open(vault_key, record.nonce, aad, record.ciphertext)
    secret = cbor2.loads(plain)
    if not isinstance(secret, dict):
        raise FormatError("le corps d'entrée déchiffré n'est pas une map CBOR")
    return secret


def check_index_entry_consistency(metas: list[dict], records: list[EntryRecord]) -> None:
    """Spec §10, règle 15 : l'index et les corps sur disque doivent décrire
    exactement le même ensemble d'identifiants, sans doublon ni écart."""
    meta_ids = [bytes(m["id"]) for m in metas]
    record_ids = [r.entry_id for r in records]
    if len(set(meta_ids)) != len(meta_ids) or len(set(record_ids)) != len(record_ids):
        raise FormatError("identifiants d'entrée dupliqués : coffre incohérent")
    if set(meta_ids) != set(record_ids):
        raise FormatError("l'index et les corps d'entrées ne décrivent pas le même ensemble")


# ==========================================================================
# Programme principal
# ==========================================================================


def _format_entry(meta: dict, secret: dict) -> str:
    lignes = [f"— {meta.get('title', '(sans titre)')} [{meta.get('kind')}]"]
    if meta.get("username"):
        lignes.append(f"    utilisateur : {meta['username']}")
    if meta.get("urls"):
        lignes.append(f"    urls        : {', '.join(meta['urls'])}")
    if meta.get("folder"):
        lignes.append(f"    dossier     : {meta['folder']}")
    if meta.get("tags"):
        lignes.append(f"    étiquettes  : {', '.join(meta['tags'])}")
    if secret.get("password") is not None:
        lignes.append(f"    mot de passe: {secret['password']}")
    if secret.get("note") is not None:
        lignes.append(f"    note        : {secret['note']}")
    totp = secret.get("totp")
    if totp is not None:
        algo = totp.get("algorithm", "Sha1")
        digits = totp.get("digits", 6)
        period = totp.get("period_secs", 30)
        secret_bytes = bytes(totp["secret"])
        code = _totp_code(secret_bytes, algo, digits, period)
        lignes.append(
            f"    TOTP        : {code} (algorithme {algo}, {digits} chiffres, période {period}s)"
        )
    return "\n".join(lignes)


def _totp_code(secret: bytes, algorithm: str, digits: int, period_secs: int) -> str:
    """RFC 6238 / RFC 4226 — composition d'un HMAC standard, pas une primitive
    à part entière : implémentée directement avec `hmac`/`hashlib` de la
    bibliothèque standard, sans dépendance supplémentaire. Fournie à titre
    d'information ; ne fait pas partie du format de fichier lui-même."""
    import hmac
    import time

    hashmod = {"Sha1": hashlib.sha1, "Sha256": hashlib.sha256, "Sha512": hashlib.sha512}.get(
        algorithm, hashlib.sha1
    )
    compteur = int(time.time()) // period_secs
    condense = hmac.new(secret, struct.pack(">Q", compteur), hashmod).digest()
    decalage = condense[-1] & 0x0F
    binaire = struct.unpack(">I", condense[decalage:decalage + 4])[0] & 0x7FFFFFFF
    return str(binaire % (10 ** digits)).zfill(digits)


def main() -> int:
    # Force une sortie UTF-8 : la page de code par défaut d'une console
    # Windows n'est pas UTF-8, ce qui altérerait les accents français
    # affichés ci-dessous sans cela.
    for flux in (sys.stdout, sys.stderr):
        if hasattr(flux, "reconfigure"):
            flux.reconfigure(encoding="utf-8")

    parser = argparse.ArgumentParser(
        description="Lecteur de référence autonome pour un fichier .svault de SidVault.",
    )
    parser.add_argument("coffre", type=Path, help="chemin du fichier .svault à ouvrir")
    groupe = parser.add_mutually_exclusive_group(required=True)
    groupe.add_argument(
        "--keyfile", type=Path, metavar="FICHIER",
        help="chemin du fichier-clé ; le mot de passe maître sera demandé de façon interactive",
    )
    groupe.add_argument(
        "--recovery-key", action="store_true",
        help="déverrouiller avec la clé de récupération (demandée de façon interactive)",
    )
    args = parser.parse_args()

    try:
        data = args.coffre.read_bytes()
    except OSError as exc:
        print(f"erreur : impossible de lire {args.coffre} : {exc}", file=sys.stderr)
        return 1

    try:
        header, index_ciphertext, records = parse_vault_file(data)

        if args.recovery_key:
            saisie = _read_secret("Clé de récupération (kit papier) : ")
            recovery_key = parse_recovery_key(saisie)
            vault_key = unlock_vault_key(header, recovery_key=recovery_key)
        else:
            pepper = args.keyfile.read_bytes()
            if len(pepper) == 0:
                raise FormatError("le fichier-clé est vide")
            password = _read_secret("Mot de passe maître : ").encode("utf-8")
            vault_key = unlock_vault_key(header, password=password, pepper=pepper)

        metas = open_index(header, vault_key, index_ciphertext)
        check_index_entry_consistency(metas, records)

        records_by_id = {r.entry_id: r for r in records}
        print(f"Coffre déverrouillé : {len(metas)} entrée(s).\n")
        for meta in metas:
            record = records_by_id[bytes(meta["id"])]
            secret = open_entry(header, vault_key, record)
            print(_format_entry(meta, secret))
            print()

    except FormatError as exc:
        print(f"erreur : {exc}", file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
