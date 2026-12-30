"""Flask dashboard and JSON API for PQC-Git-Signer."""

from __future__ import annotations

import base64
import json
from pathlib import Path

from flask import Flask, jsonify, render_template, request

from core.git_helper import (
    attach_signature,
    commit_payload,
    ensure_repo,
    head,
    list_commits,
    parse_signature,
    payload_digest,
    verify_commit,
    run_git,
)
from core.pqc_engine import DEFAULT_KEY_PATH, decrypt_private_key, fingerprint, generate_keypair, sign_digest


app = Flask(__name__)
TRUSTED_KEYS = Path(__file__).with_name("trusted_pqc_keys.json")


def trusted_keys() -> list[dict]:
    value = json.loads(TRUSTED_KEYS.read_text(encoding="utf-8"))
    return value if isinstance(value, list) else []


@app.get("/")
def index():
    return render_template("index.html")


@app.post("/api/keygen")
def api_keygen():
    data = request.get_json(force=True)
    result = generate_keypair(data.get("passphrase", ""), data.get("key_path", str(DEFAULT_KEY_PATH)))
    return jsonify(result)


@app.get("/api/public-key")
def api_public_key():
    from core.pqc_engine import load_key_record
    record = load_key_record(request.args.get("key_path", str(DEFAULT_KEY_PATH)))
    return jsonify({"algorithm": record["algorithm"], "public_key": record["public_key"], "fingerprint": record["fingerprint"]})


@app.post("/api/sign")
def api_sign():
    data = request.get_json(force=True)
    repo = ensure_repo(data.get("repo", "."))
    message = data.get("message")
    if message is not None and message != "":
        run_git(repo, "add", "-A")
        run_git(repo, "commit", "--allow-empty", "-m", message)
        commit = head(repo)
    else:
        commit = data.get("commit") or head(repo)
    private_key, public_key, record = decrypt_private_key(data.get("passphrase", ""), data.get("key_path", str(DEFAULT_KEY_PATH)))
    payload = commit_payload(repo, commit)
    signature = sign_digest(payload_digest(payload), private_key)
    note = attach_signature(repo, commit, signature, fingerprint(public_key))
    return jsonify({"commit": commit, "algorithm": record["algorithm"], "fingerprint": record["fingerprint"], "signature_size": len(signature), "note": note})


@app.post("/api/verify")
def api_verify():
    data = request.get_json(force=True)
    repo = ensure_repo(data.get("repo", "."))
    result = verify_commit(repo, data.get("commit") or head(repo), trusted_keys())
    return jsonify(result)


@app.post("/api/tamper")
def api_tamper():
    data = request.get_json(force=True)
    repo = ensure_repo(data.get("repo", "."))
    commit = data.get("commit") or head(repo)
    note = parse_signature(repo, commit)
    if not note:
        return jsonify({"status": "UNSIGNED", "valid": False, "error": "Commit has no PQC signature"}), 400
    tampered = dict(note)
    mode = data.get("mode", "signature")
    if mode == "message":
        payload = commit_payload(repo, commit)
        message = payload["message"] or "x"
        payload["message"] = message[:-1] + ("x" if message[-1:] != "x" else "y")
        result = verify_commit(repo, commit, trusted_keys(), tampered, payload_override=payload)
    else:
        raw = bytearray(base64.b64decode(note["signature"], validate=True))
        raw[0] ^= 1
        tampered["signature"] = base64.b64encode(bytes(raw)).decode("ascii")
        result = verify_commit(repo, commit, trusted_keys(), tampered)
    result["tamper_mode"] = mode
    return jsonify(result)


@app.get("/api/audit")
def api_audit():
    repo = ensure_repo(request.args.get("repo", "."))
    limit = min(max(int(request.args.get("limit", 20)), 1), 100)
    keys = trusted_keys()
    return jsonify([verify_commit(repo, commit, keys) for commit in list_commits(repo, limit)])


@app.errorhandler(Exception)
def handle_error(error):
    return jsonify({"error": str(error)}), 400


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
