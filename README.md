# MEDSHIELD — Secure Medical Data Exchange

Interactive cybersecurity simulator demonstrating **Diffie-Hellman Key Exchange (P5)**, **AES-256-CBC Encryption (P3)**, and **HMAC-SHA256 Message Authentication (P8)** using an **Encrypt-then-MAC** architecture.

## Security Architecture
1. **Key Exchange (Diffie-Hellman):** City Clinic and Apollo Hospital negotiate a shared secret over an insecure network using RFC 3526 2048-bit MODP parameters (`g = 2`), then derive distinct 256-bit `K_enc` and `K_mac` keys via **HKDF-SHA256**.
2. **Confidentiality (AES-256-CBC):** Medical records are padded (PKCS7) and encrypted with a fresh random 16-byte IV per transmission.
3. **Integrity & Authenticity (HMAC-SHA256):** `IV || Ciphertext` is authenticated with HMAC-SHA256 and verified in constant time (`hmac.compare_digest`) **before** attempting decryption.
4. **Replay Protection:** Each encrypted payload carries a unique 96-bit `nonce` and `timestamp`; duplicate packets are rejected.

## Local Setup & Demo
```bash
pip install -r requirements.txt
python app.py
```
Open `http://127.0.0.1:5000` in your browser.

## Run Automated Tests
```bash
python -m unittest -v test_medshield.py
```
