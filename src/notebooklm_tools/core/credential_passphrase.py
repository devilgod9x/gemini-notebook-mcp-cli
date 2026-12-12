"""Optional passphrase layer for Protected mode (credentials.enc envelope v2).

A passphrase-protected profile encrypts its credentials with a key that needs
BOTH the per-profile random key in the OS keystore AND a passphrase:

    stretched = scrypt(NFKC(passphrase), salt, n, r, p)            (32 bytes)
    aes_key   = HKDF-SHA256(keystore_key || stretched,
                            salt=HKDF_SALT,
                            info="nlm-cred-v2|<installation>|<profile>|<key_id>")

The keystore value of such a profile is ``nlmpp1:<key_id>:<base64 key>``. The
prefix is the policy pin: it lives outside the replaceable credentials.enc, so
an old v1 envelope copied back over a v2 one is refused, and a save cannot
silently fall back to an unprotected envelope. Every enable, change or removal
of the passphrase replaces the keystore key (a new key_id), so an envelope
written before the change can no longer be decrypted.

Prompting is never done here. A process registers a passphrase provider (the
CLI asks on its terminal); a process without one (the MCP server, cron) gets a
``PassphraseRequiredError`` instead of blocking. Only the scrypt output is
kept in memory for the life of the process, never the passphrase itself.
"""

from __future__ import annotations

import base64
import binascii
import json
import re
import threading
import unicodedata
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from notebooklm_tools.core.credential_store import (
    KEY_BYTES,
    CorruptCiphertextError,
    PassphrasePolicyError,
    PassphraseRequiredError,
)

PASSPHRASE_ENVELOPE_VERSION = 2
KEY_VALUE_PREFIX = "nlmpp1"
KDF_NAME = "scrypt"
SALT_BYTES = 16
SCRYPT_R = 8
SCRYPT_P = 1
DEFAULT_SCRYPT_N = 2**17  # about 128 MiB and 0.5 s per derivation
# Only these work factors are accepted from an envelope. The header is read
# before anything authenticates it, so an unbounded n would let a modified file
# exhaust memory before the GCM tag check.
ALLOWED_SCRYPT_N = frozenset({2**15, 2**16, 2**17, 2**18})
MIN_PASSPHRASE_LENGTH = 8
MAX_PASSPHRASE_LENGTH = 1024
MAX_UNLOCK_ATTEMPTS = 3
HKDF_SALT = b"notebooklm-mcp-cli/credentials.enc/v2"
V2_ENVELOPE_FIELDS = frozenset({"version", "revision", "key_id", "kdf", "nonce", "ciphertext"})
_KEY_ID_RE = re.compile(r"[0-9a-f]{16}")

# (profile_name, attempt) -> passphrase, or None when the user cancelled.
PassphraseProvider = Callable[[str, int], "str | None"]


@dataclass(frozen=True)
class KdfParams:
    """scrypt parameters stored in the v2 envelope header."""

    salt: bytes
    n: int
    r: int = SCRYPT_R
    p: int = SCRYPT_P

    def to_json(self) -> dict[str, Any]:
        return {
            "name": KDF_NAME,
            "salt": base64.b64encode(self.salt).decode("ascii"),
            "n": self.n,
            "r": self.r,
            "p": self.p,
        }


@dataclass(frozen=True)
class KeystoreKey:
    """A parsed keystore value: the raw key, and its key_id for a passphrase key."""

    raw: bytes
    key_id: str | None  # None: a plain (v1) Protected-mode key

    @property
    def requires_passphrase(self) -> bool:
        return self.key_id is not None


def new_kdf_params(n: int | None = None) -> KdfParams:
    import secrets

    return KdfParams(salt=secrets.token_bytes(SALT_BYTES), n=n or DEFAULT_SCRYPT_N)


def parse_kdf(obj: Any) -> KdfParams:
    """Validate an envelope's kdf block against the allowlist. Never derives."""
    if not isinstance(obj, dict) or set(obj) != {"name", "salt", "n", "r", "p"}:
        raise PassphrasePolicyError("Envelope kdf block is missing or malformed")
    if obj["name"] != KDF_NAME:
        raise PassphrasePolicyError(f"Unsupported key derivation: {obj['name']!r}")
    n, r, p = obj["n"], obj["r"], obj["p"]
    for value in (n, r, p):
        if not isinstance(value, int) or isinstance(value, bool):
            raise PassphrasePolicyError("Envelope kdf parameters must be integers")
    if n not in ALLOWED_SCRYPT_N or r != SCRYPT_R or p != SCRYPT_P:
        raise PassphrasePolicyError(f"Refusing unsupported scrypt parameters (n={n}, r={r}, p={p})")
    salt_b64 = obj["salt"]
    if not isinstance(salt_b64, str):
        raise PassphrasePolicyError("Envelope kdf salt must be a string")
    try:
        salt = base64.b64decode(salt_b64, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise PassphrasePolicyError("Envelope kdf salt is not valid base64") from exc
    if len(salt) != SALT_BYTES or base64.b64encode(salt).decode("ascii") != salt_b64:
        raise PassphrasePolicyError("Envelope kdf salt has the wrong length or encoding")
    return KdfParams(salt=salt, n=n, r=r, p=p)


def parse_key_id(value: Any) -> str:
    if not isinstance(value, str) or not _KEY_ID_RE.fullmatch(value):
        raise PassphrasePolicyError("Envelope key_id is missing or malformed")
    return value


def new_key_id() -> str:
    import secrets

    return secrets.token_hex(8)


def parse_keystore_value(value: str) -> KeystoreKey:
    """Parse a keystore value: a plain base64 key, or ``nlmpp1:<key_id>:<base64>``."""
    key_id: str | None = None
    key_b64 = value
    if ":" in value and not value.startswith(KEY_VALUE_PREFIX + ":"):
        # A policy error, never "corrupt": it must not make anything discardable.
        raise PassphrasePolicyError("Unsupported key format in keystore (newer nlm version?)")
    if value.startswith(KEY_VALUE_PREFIX + ":"):
        parts = value.split(":")
        if len(parts) != 3 or not _KEY_ID_RE.fullmatch(parts[1]):
            raise CorruptCiphertextError("Invalid passphrase key format in keystore")
        key_id, key_b64 = parts[1], parts[2]
    try:
        raw = base64.b64decode(key_b64, validate=key_id is not None)
    except (binascii.Error, ValueError) as exc:
        raise CorruptCiphertextError("Invalid base64 key in keystore") from exc
    if len(raw) != KEY_BYTES:
        raise CorruptCiphertextError("Invalid key length in keystore")
    return KeystoreKey(raw=raw, key_id=key_id)


def format_keystore_value(raw: bytes, key_id: str | None) -> str:
    key_b64 = base64.b64encode(raw).decode("ascii")
    if key_id is None:
        return key_b64
    return f"{KEY_VALUE_PREFIX}:{key_id}:{key_b64}"


def check_new_passphrase(passphrase: str) -> None:
    """Reject passphrases that are too short or too long. Never trims."""
    length = len(unicodedata.normalize("NFKC", passphrase))
    if length < MIN_PASSPHRASE_LENGTH:
        raise ValueError(f"The passphrase must have at least {MIN_PASSPHRASE_LENGTH} characters.")
    if length > MAX_PASSPHRASE_LENGTH:
        raise ValueError(f"The passphrase must have at most {MAX_PASSPHRASE_LENGTH} characters.")


def stretch_passphrase(passphrase: str, kdf: KdfParams) -> bytes:
    """scrypt(NFKC(passphrase)). cryptography's Scrypt has no 32 MiB cap like hashlib's."""
    from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

    normalized = unicodedata.normalize("NFKC", passphrase).encode("utf-8")
    return Scrypt(salt=kdf.salt, length=KEY_BYTES, n=kdf.n, r=kdf.r, p=kdf.p).derive(normalized)


def derive_v2_key(
    keystore_raw: bytes,
    stretched: bytes,
    installation_id: str,
    profile_name: str,
    key_id: str,
) -> bytes:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF

    info = f"nlm-cred-v2|{installation_id}|{profile_name}|{key_id}".encode()
    return HKDF(algorithm=hashes.SHA256(), length=KEY_BYTES, salt=HKDF_SALT, info=info).derive(
        keystore_raw + stretched
    )


def v2_aad(
    revision: str, installation_id: str, profile_name: str, key_id: str, kdf: KdfParams
) -> bytes:
    """Canonical encoding of the whole v2 header, authenticated by AES-GCM."""
    header = {
        "version": PASSPHRASE_ENVELOPE_VERSION,
        "revision": revision,
        "installation_id": installation_id,
        "profile": profile_name,
        "key_id": key_id,
        "kdf": kdf.to_json(),
    }
    return json.dumps(header, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


# ---- process-local provider and unlock cache --------------------------------

_provider: PassphraseProvider | None = None
_PROVIDER_LOCK = threading.Lock()
_UNLOCKED: dict[tuple[str, str, str, str, str, int], bytes] = {}
_UNLOCKED_LOCK = threading.Lock()
_PROMPT_LOCK = threading.Lock()  # one prompt at a time per process


def set_passphrase_provider(provider: PassphraseProvider | None) -> None:
    """Register how this process asks for a passphrase (None: it cannot ask)."""
    global _provider
    with _PROVIDER_LOCK:
        _provider = provider


def get_passphrase_provider() -> PassphraseProvider | None:
    with _PROVIDER_LOCK:
        return _provider


def unlock_cache_key(
    storage_root: str, installation_id: str, profile_name: str, key_id: str, kdf: KdfParams
) -> tuple[str, str, str, str, str, int]:
    salt_b64 = base64.b64encode(kdf.salt).decode("ascii")
    return (storage_root, installation_id, profile_name, key_id, salt_b64, kdf.n)


def get_unlocked(key: tuple[str, str, str, str, str, int]) -> bytes | None:
    with _UNLOCKED_LOCK:
        return _UNLOCKED.get(key)


def put_unlocked(key: tuple[str, str, str, str, str, int], stretched: bytes) -> None:
    with _UNLOCKED_LOCK:
        _UNLOCKED[key] = stretched


def forget_unlocked(profile_name: str | None = None, key: tuple | None = None) -> None:
    """Drop cached scrypt outputs: one entry, one profile, or all (no arguments)."""
    with _UNLOCKED_LOCK:
        if key is not None:
            _UNLOCKED.pop(key, None)
        elif profile_name is not None:
            for k in [k for k in _UNLOCKED if k[2] == profile_name]:
                _UNLOCKED.pop(k, None)
        else:
            _UNLOCKED.clear()


def ask_passphrase(profile_name: str, attempt: int) -> str:
    """Ask the registered provider. Raises PassphraseRequiredError if it cannot."""
    provider = get_passphrase_provider()
    if provider is None:
        raise PassphraseRequiredError(
            f"Profile '{profile_name}' is protected by a passphrase, and this process "
            "cannot ask for it (MCP server, or no interactive terminal). Use the nlm CLI "
            "in a terminal, or a profile without a passphrase for MCP and unattended use."
        )
    passphrase = provider(profile_name, attempt)
    if passphrase is None:
        raise PassphraseRequiredError(
            f"Passphrase entry for profile '{profile_name}' was cancelled."
        )
    return passphrase
