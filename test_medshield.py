"""Automated security and integration test suite for MEDSHIELD (P3 + P5 + P8)."""

import unittest

from app import app
import crypto_engine
from crypto_engine import (
    encrypt_and_sign,
    establish_new_session,
    verify_and_decrypt,
)

SAMPLE_RECORD = {
    "patient_id": "PT-1042",
    "patient_name": "Rahul Verma",
    "blood_group": "O+",
    "diagnosis": "Acute Appendicitis",
    "prescription": "Amoxicillin 500mg twice daily",
}


class TestMedshieldCrypto(unittest.TestCase):
    def setUp(self):
        self.seen_nonces = set()

    def test_dh_key_separation_256_bit(self):
        """DH-derived encryption and MAC keys must be distinct 256-bit (32-byte) keys."""
        self.assertEqual(len(crypto_engine.ACTIVE_SESSION.enc_key), 32)
        self.assertEqual(len(crypto_engine.ACTIVE_SESSION.mac_key), 32)
        self.assertNotEqual(crypto_engine.ACTIVE_SESSION.enc_key, crypto_engine.ACTIVE_SESSION.mac_key)

    def test_new_dh_session_rotates_keys(self):
        """Negotiating a new Diffie-Hellman session must produce fresh keys."""
        old_enc = crypto_engine.ACTIVE_SESSION.enc_key
        old_mac = crypto_engine.ACTIVE_SESSION.mac_key
        old_id = crypto_engine.ACTIVE_SESSION.session_id

        new_info = establish_new_session()

        self.assertEqual(new_info["session_id"], old_id + 1)
        self.assertNotEqual(crypto_engine.ACTIVE_SESSION.enc_key, old_enc)
        self.assertNotEqual(crypto_engine.ACTIVE_SESSION.mac_key, old_mac)

    def test_old_session_packet_rejected_after_dh_rekey(self):
        """Packets from a previous DH session must fail authentication after re-keying."""
        old_packet = encrypt_and_sign(SAMPLE_RECORD)
        establish_new_session()

        result = verify_and_decrypt(
            old_packet["iv"],
            old_packet["ciphertext"],
            old_packet["hmac"],
            self.seen_nonces,
        )
        self.assertFalse(result["authenticated"])
        self.assertFalse(result["hmac_valid"])
        self.assertIsNone(result["record"])

    def test_valid_encryption_and_decryption(self):
        """Unmodified packet passes HMAC, replay check, and decrypts accurately."""
        packet = encrypt_and_sign(SAMPLE_RECORD)
        result = verify_and_decrypt(
            packet["iv"], packet["ciphertext"], packet["hmac"], self.seen_nonces
        )

        self.assertTrue(result["authenticated"])
        self.assertTrue(result["hmac_valid"])
        self.assertTrue(result["replay_valid"])
        self.assertTrue(result["decryption_valid"])
        self.assertEqual(result["record"]["patient_name"], "Rahul Verma")
        self.assertEqual(result["record"]["blood_group"], "O+")

    def test_fresh_iv_produces_different_ciphertext(self):
        """Encrypting the same record twice must produce different IVs and ciphertexts."""
        p1 = encrypt_and_sign(SAMPLE_RECORD)
        p2 = encrypt_and_sign(SAMPLE_RECORD)

        self.assertNotEqual(p1["iv"], p2["iv"])
        self.assertNotEqual(p1["ciphertext"], p2["ciphertext"])
        self.assertNotEqual(p1["hmac"], p2["hmac"])

    def test_tamper_ciphertext_one_char_fails_authentication(self):
        """Modifying even 1 hex character in ciphertext must fail HMAC verification."""
        packet = encrypt_and_sign(SAMPLE_RECORD)
        ct = packet["ciphertext"]
        flipped = "0" if ct[0] != "0" else "f"
        tampered_ct = flipped + ct[1:]

        result = verify_and_decrypt(
            packet["iv"], tampered_ct, packet["hmac"], self.seen_nonces
        )

        self.assertFalse(result["authenticated"])
        self.assertFalse(result["hmac_valid"])
        self.assertIsNone(result["record"])
        self.assertIn("HMAC-SHA256 mismatch", result["error"])

    def test_tamper_iv_fails_authentication(self):
        """Modifying the IV must also fail HMAC verification (Encrypt-then-MAC covers IV)."""
        packet = encrypt_and_sign(SAMPLE_RECORD)
        iv = packet["iv"]
        flipped = "0" if iv[0] != "0" else "f"
        tampered_iv = flipped + iv[1:]

        result = verify_and_decrypt(
            tampered_iv, packet["ciphertext"], packet["hmac"], self.seen_nonces
        )

        self.assertFalse(result["authenticated"])
        self.assertFalse(result["hmac_valid"])
        self.assertIsNone(result["record"])

    def test_forged_hmac_fails_authentication(self):
        """A forged or corrupted HMAC tag must be rejected."""
        packet = encrypt_and_sign(SAMPLE_RECORD)
        forged_hmac = "a" * 64

        result = verify_and_decrypt(
            packet["iv"], packet["ciphertext"], forged_hmac, self.seen_nonces
        )

        self.assertFalse(result["authenticated"])
        self.assertFalse(result["hmac_valid"])
        self.assertIsNone(result["record"])

    def test_replay_attack_blocked(self):
        """Re-sending a previously accepted valid packet must be blocked as a replay."""
        packet = encrypt_and_sign(SAMPLE_RECORD)

        first = verify_and_decrypt(
            packet["iv"], packet["ciphertext"], packet["hmac"], self.seen_nonces
        )
        self.assertTrue(first["authenticated"])

        replay = verify_and_decrypt(
            packet["iv"], packet["ciphertext"], packet["hmac"], self.seen_nonces
        )
        self.assertFalse(replay["authenticated"])
        self.assertTrue(replay["hmac_valid"])
        self.assertFalse(replay["replay_valid"])
        self.assertIn("Replay attack blocked", replay["error"])


class TestMedshieldAPI(unittest.TestCase):
    def setUp(self):
        self.client = app.test_client()

    def test_homepage_loads(self):
        res = self.client.get("/")
        self.assertEqual(res.status_code, 200)
        self.assertIn(b"MEDSHIELD", res.data)
        self.assertIn(b"DH-2048", res.data)

    def test_dh_handshake_endpoint(self):
        res = self.client.post("/api/dh/handshake")
        self.assertEqual(res.status_code, 200)
        session = res.get_json()["session"]
        self.assertIn("clinic_pub_preview", session)
        self.assertIn("hospital_pub_preview", session)
        self.assertIn("shared_secret_preview", session)

    def test_encrypt_rejects_missing_fields(self):
        res = self.client.post("/api/encrypt", json={"patient_id": "PT-1"})
        self.assertEqual(res.status_code, 400)
        self.assertIn("error", res.get_json())

    def test_end_to_end_stateless_flow_and_replay(self):
        """Browser-like cookie flow handles encrypt, deliver, and replay across requests."""
        self.client.get("/")
        enc_res = self.client.post("/api/encrypt", json=SAMPLE_RECORD)
        self.assertEqual(enc_res.status_code, 200)
        packet = enc_res.get_json()["packet"]

        deliv_res = self.client.post("/api/deliver", json=packet)
        self.assertEqual(deliv_res.status_code, 200)
        body = deliv_res.get_json()
        self.assertTrue(body["authenticated"])
        self.assertEqual(body["record"]["diagnosis"], "Acute Appendicitis")

        replay_res = self.client.post("/api/deliver", json=packet)
        replay_body = replay_res.get_json()
        self.assertFalse(replay_body["authenticated"])
        self.assertTrue(replay_body["hmac_valid"])
        self.assertFalse(replay_body["replay_valid"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
