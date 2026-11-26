"""Flask web application for MEDSHIELD — Secure Medical Data Exchange."""

from flask import Flask, jsonify, make_response, render_template, request

from crypto_engine import (
    SessionState,
    encrypt_and_sign,
    negotiate_dh_session,
    seal_json,
    session_from_token,
    session_to_token,
    unseal_json,
    verify_and_decrypt,
)

app = Flask(__name__)

_SESSION_COOKIE = "medshield_session"
_NONCES_COOKIE = "medshield_nonces"
_MAX_STORED_NONCES = 50


def _get_or_create_session() -> tuple[SessionState, bool]:
    """Restore the DH session from the sealed cookie, or negotiate a fresh one."""
    token = request.cookies.get(_SESSION_COOKIE, "")
    restored = session_from_token(token)
    if restored is not None:
        return restored, False
    return negotiate_dh_session(session_id=1), True


def _get_seen_nonces() -> list[str]:
    """Restore previously processed nonces from the sealed cookie."""
    token = request.cookies.get(_NONCES_COOKIE, "")
    data = unseal_json(token)
    if data and isinstance(data.get("nonces"), list):
        return [str(n) for n in data["nonces"]]
    return []


def _set_session_cookie(resp, session: SessionState) -> None:
    resp.set_cookie(
        _SESSION_COOKIE,
        session_to_token(session),
        httponly=True,
        samesite="Lax",
        path="/",
    )


def _set_nonces_cookie(resp, nonces: list[str]) -> None:
    trimmed = nonces[-_MAX_STORED_NONCES:]
    resp.set_cookie(
        _NONCES_COOKIE,
        seal_json({"nonces": trimmed}),
        httponly=True,
        samesite="Lax",
        path="/",
    )


@app.route("/")
def index():
    """Render the MEDSHIELD live simulator."""
    session, is_new = _get_or_create_session()
    resp = make_response(render_template("index.html", session=session.info()))
    if is_new:
        _set_session_cookie(resp, session)
    return resp


@app.route("/api/dh/handshake", methods=["POST"])
def api_dh_handshake():
    """Run a fresh Diffie-Hellman key exchange and store the new sealed session cookie."""
    current, _ = _get_or_create_session()
    new_session = negotiate_dh_session(session_id=current.session_id + 1)
    resp = make_response(jsonify({"session": new_session.info()}))
    _set_session_cookie(resp, new_session)
    return resp


@app.route("/api/encrypt", methods=["POST"])
def api_encrypt():
    """Encrypt and sign a medical record using the active DH session keys."""
    data = request.get_json(silent=True) or {}
    required = ["patient_id", "patient_name", "blood_group", "diagnosis", "prescription"]
    missing = [field for field in required if not str(data.get(field, "")).strip()]
    if missing:
        return jsonify({"error": f"Please fill in all fields ({', '.join(missing)})."}), 400

    session, is_new = _get_or_create_session()
    packet = encrypt_and_sign(data, session=session)
    resp = make_response(jsonify({"packet": packet}))
    if is_new:
        _set_session_cookie(resp, session)
    return resp


@app.route("/api/deliver", methods=["POST"])
def api_deliver():
    """Verify HMAC-SHA256, check replay protection, and decrypt if authentic."""
    data = request.get_json(silent=True) or {}
    session, is_new = _get_or_create_session()
    nonce_list = _get_seen_nonces()
    seen_set = set(nonce_list)

    result = verify_and_decrypt(
        iv_hex=data.get("iv", ""),
        ciphertext_hex=data.get("ciphertext", ""),
        received_hmac=data.get("hmac", ""),
        seen_nonces=seen_set,
        session=session,
    )

    resp = make_response(jsonify(result))
    if is_new:
        _set_session_cookie(resp, session)
    if result["authenticated"] and result["record"]:
        nonce_list.append(result["record"]["nonce"])
        _set_nonces_cookie(resp, nonce_list)
    return resp


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
