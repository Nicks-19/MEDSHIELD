"""Cryptographic engine for MEDSHIELD: Diffie-Hellman (P5) + AES-256-CBC (P3) + HMAC-SHA256 (P8)."""

import base64
from dataclasses import dataclass
import hashlib
import hmac
import json
import os
import time
from typing import Any

from cryptography.hazmat.primitives import hashes, padding
from cryptography.hazmat.primitives.asymmetric import dh
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

# RFC 3526 Group 14 (2048-bit MODP, generator g = 2) standard Diffie-Hellman parameters
_RFC3526_GROUP14_P_HEX = (
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
    "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
    "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
    "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
    "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9"
    "DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
    "15728E5A8AACAA68FFFFFFFFFFFFFFFF"
)
_DH_PARAMETERS = dh.DHParameterNumbers(int(_RFC3526_GROUP14_P_HEX, 16), 2).parameters()
_HKDF_SALT = b"medshield-dh-hkdf-salt-v1"

# Server-side state sealing keys for stateless serverless deployments (set MEDSHIELD_STATE_SECRET in prod)
_STATE_SECRET = os.environ.get("MEDSHIELD_STATE_SECRET", "medshield-serverless-state-2026").encode("utf-8")
_STATE_ENC_KEY = hashlib.sha256(b"enc:" + _STATE_SECRET).digest()
_STATE_MAC_KEY = hashlib.sha256(b"mac:" + _STATE_SECRET).digest()


def _hex_preview(raw_bytes: bytes, head: int = 6, tail: int = 6) -> str:
    h = raw_bytes.hex()
    return f"{h[:head]}...{h[-tail:]}"


def _int_preview(value: int, head: int = 6, tail: int = 6) -> str:
    h = format(value, "x")
    return f"{h[:head]}...{h[-tail:]}"


@dataclass
class SessionState:
    """Immutable snapshot of a Diffie-Hellman negotiated session."""

    session_id: int
    clinic_pub_preview: str
    hospital_pub_preview: str
    shared_secret_preview: str
    enc_key: bytes
    mac_key: bytes

    def info(self) -> dict[str, Any]:
        """Return safe UI previews for the active DH session and derived keys."""
        return {
            "session_id": self.session_id,
            "dh_group": "DH-2048 (RFC 3526)",
            "clinic_pub_preview": self.clinic_pub_preview,
            "hospital_pub_preview": self.hospital_pub_preview,
            "shared_secret_preview": self.shared_secret_preview,
            "enc_key_preview": _hex_preview(self.enc_key, 8, 8),
            "mac_key_preview": _hex_preview(self.mac_key, 8, 8),
        }


def negotiate_dh_session(session_id: int = 1) -> SessionState:
    """Run a fresh 2048-bit Diffie-Hellman handshake and derive K_enc & K_mac."""
    clinic_private = _DH_PARAMETERS.generate_private_key()
    hospital_private = _DH_PARAMETERS.generate_private_key()

    clinic_y = clinic_private.public_key().public_numbers().y
    hospital_y = hospital_private.public_key().public_numbers().y

    # Both sides independently compute the identical shared secret S
    clinic_shared = clinic_private.exchange(hospital_private.public_key())
    hospital_shared = hospital_private.exchange(clinic_private.public_key())
    if not hmac.compare_digest(clinic_shared, hospital_shared):
        raise RuntimeError("Diffie-Hellman shared secret mismatch.")

    # Derive independent 256-bit keys for AES-256-CBC and HMAC-SHA256
    enc_key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=_HKDF_SALT,
        info=b"medshield-aes-256-cbc-encryption",
    ).derive(clinic_shared)

    mac_key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=_HKDF_SALT,
        info=b"medshield-hmac-sha256-authentication",
    ).derive(clinic_shared)

    return SessionState(
        session_id=session_id,
        clinic_pub_preview=_int_preview(clinic_y),
        hospital_pub_preview=_int_preview(hospital_y),
        shared_secret_preview=_hex_preview(hashlib.sha256(clinic_shared).digest()),
        enc_key=enc_key,
        mac_key=mac_key,
    )


def seal_json(data: dict[str, Any]) -> str:
    """Encrypt and HMAC-authenticate a small server state object for stateless cookie storage."""
    raw = json.dumps(data, separators=(",", ":")).encode("utf-8")
    padder = padding.PKCS7(128).padder()
    padded = padder.update(raw) + padder.finalize()
    iv = os.urandom(16)
    ct = Cipher(algorithms.AES(_STATE_ENC_KEY), modes.CBC(iv)).encryptor()
    ciphertext = ct.update(padded) + ct.finalize()
    tag = hmac.new(_STATE_MAC_KEY, iv + ciphertext, hashlib.sha256).digest()
    return base64.urlsafe_b64encode(iv + tag + ciphertext).decode("ascii")


def unseal_json(token: str) -> dict[str, Any] | None:
    """Verify and decrypt a server-sealed state cookie; returns None if invalid."""
    if not token:
        return None
    try:
        blob = base64.urlsafe_b64decode(token.encode("ascii"))
        if len(blob) < 16 + 32 + 16:
            return None
        iv, tag, ciphertext = blob[:16], blob[16:48], blob[48:]
        expected = hmac.new(_STATE_MAC_KEY, iv + ciphertext, hashlib.sha256).digest()
        if not hmac.compare_digest(expected, tag):
            return None
        dec = Cipher(algorithms.AES(_STATE_ENC_KEY), modes.CBC(iv)).decryptor()
        padded = dec.update(ciphertext) + dec.finalize()
        unpadder = padding.PKCS7(128).unpadder()
        raw = unpadder.update(padded) + unpadder.finalize()
        return json.loads(raw.decode("utf-8"))
    except Exception:
        return None


def session_to_token(session: SessionState) -> str:
    """Serialize and seal a SessionState into an opaque cookie token."""
    return seal_json(
        {
            "session_id": session.session_id,
            "clinic_pub_preview": session.clinic_pub_preview,
            "hospital_pub_preview": session.hospital_pub_preview,
            "shared_secret_preview": session.shared_secret_preview,
            "enc_key": session.enc_key.hex(),
            "mac_key": session.mac_key.hex(),
        }
    )


def session_from_token(token: str) -> SessionState | None:
    """Restore a SessionState from a sealed cookie token."""
    data = unseal_json(token)
    if not data:
        return None
    try:
        return SessionState(
            session_id=int(data["session_id"]),
            clinic_pub_preview=str(data["clinic_pub_preview"]),
            hospital_pub_preview=str(data["hospital_pub_preview"]),
            shared_secret_preview=str(data["shared_secret_preview"]),
            enc_key=bytes.fromhex(data["enc_key"]),
            mac_key=bytes.fromhex(data["mac_key"]),
        )
    except Exception:
        return None


# Default session for direct library usage / unit tests
ACTIVE_SESSION = negotiate_dh_session(session_id=1)


def get_session_info() -> dict[str, Any]:
    """Return active Diffie-Hellman session metadata and key previews."""
    return ACTIVE_SESSION.info()


def establish_new_session() -> dict[str, Any]:
    """Negotiate a fresh Diffie-Hellman session (new K_enc and K_mac)."""
    global ACTIVE_SESSION
    ACTIVE_SESSION = negotiate_dh_session(session_id=ACTIVE_SESSION.session_id + 1)
    return ACTIVE_SESSION.info()


def encrypt_and_sign(
    record: dict[str, Any], session: SessionState | None = None
) -> dict[str, Any]:
    """Encrypt a medical record with AES-256-CBC and sign IV || Ciphertext with HMAC-SHA256."""
    active = session or ACTIVE_SESSION
    nonce = os.urandom(12).hex()
    timestamp = int(time.time())

    payload = {
        "patient_id": str(record.get("patient_id", "")).strip(),
        "patient_name": str(record.get("patient_name", "")).strip(),
        "blood_group": str(record.get("blood_group", "")).strip(),
        "diagnosis": str(record.get("diagnosis", "")).strip(),
        "prescription": str(record.get("prescription", "")).strip(),
        "timestamp": timestamp,
        "nonce": nonce,
        "session_id": active.session_id,
    }
    plaintext_bytes = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")

    padder = padding.PKCS7(128).padder()
    padded_data = padder.update(plaintext_bytes) + padder.finalize()

    iv = os.urandom(16)
    cipher = Cipher(algorithms.AES(active.enc_key), modes.CBC(iv))
    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(padded_data) + encryptor.finalize()

    mac_tag = hmac.new(active.mac_key, iv + ciphertext, hashlib.sha256).hexdigest()

    return {
        "iv": iv.hex(),
        "ciphertext": ciphertext.hex(),
        "hmac": mac_tag,
        "nonce": nonce,
        "timestamp": timestamp,
        "session_id": active.session_id,
    }


def verify_and_decrypt(
    iv_hex: str,
    ciphertext_hex: str,
    received_hmac: str,
    seen_nonces: set[str],
    max_age_seconds: int = 3600,
    session: SessionState | None = None,
) -> dict[str, Any]:
    """Verify HMAC-SHA256 first, decrypt AES-256-CBC, and enforce replay protection."""
    active = session or ACTIVE_SESSION
    result: dict[str, Any] = {
        "authenticated": False,
        "hmac_valid": False,
        "replay_valid": None,
        "decryption_valid": False,
        "expected_hmac": "",
        "received_hmac": (received_hmac or "").strip().lower(),
        "error": "",
        "record": None,
    }

    try:
        iv = bytes.fromhex((iv_hex or "").strip())
        ciphertext = bytes.fromhex((ciphertext_hex or "").strip())
    except ValueError:
        result["error"] = "Malformed hexadecimal payload (IV or Ciphertext is invalid hex)."
        return result

    if len(iv) != 16 or len(ciphertext) == 0 or len(ciphertext) % 16 != 0:
        expected = hmac.new(active.mac_key, iv + ciphertext, hashlib.sha256).hexdigest()
        result["expected_hmac"] = expected
        result["error"] = "Authentication failed: payload length or HMAC is invalid."
        return result

    # Step 1: Constant-time HMAC-SHA256 verification BEFORE decryption
    expected_hmac = hmac.new(active.mac_key, iv + ciphertext, hashlib.sha256).hexdigest()
    result["expected_hmac"] = expected_hmac

    if not hmac.compare_digest(expected_hmac, result["received_hmac"]):
        result["error"] = "Authentication failed: HMAC-SHA256 mismatch (tampered or wrong session key)."
        return result

    result["hmac_valid"] = True

    # Step 2: Decrypt AES-256-CBC
    try:
        cipher = Cipher(algorithms.AES(active.enc_key), modes.CBC(iv))
        decryptor = cipher.decryptor()
        padded_plaintext = decryptor.update(ciphertext) + decryptor.finalize()

        unpadder = padding.PKCS7(128).unpadder()
        plaintext_bytes = unpadder.update(padded_plaintext) + unpadder.finalize()
        payload = json.loads(plaintext_bytes.decode("utf-8"))
    except Exception:
        result["error"] = "Decryption failed: corrupted padding or payload."
        return result

    # Step 3: Replay protection (nonce + timestamp freshness)
    nonce = payload.get("nonce", "")
    ts = payload.get("timestamp", 0)
    now = int(time.time())

    if not nonce or nonce in seen_nonces:
        result["replay_valid"] = False
        result["error"] = "Replay attack blocked: this packet nonce has already been processed."
        return result

    if abs(now - ts) > max_age_seconds:
        result["replay_valid"] = False
        result["error"] = "Replay attack blocked: packet timestamp has expired."
        return result

    seen_nonces.add(nonce)
    result["replay_valid"] = True
    result["decryption_valid"] = True
    result["authenticated"] = True
    result["record"] = payload
    return result
