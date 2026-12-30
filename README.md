# PQC-Git-Signer

PQC-Git-Signer signs Git commits with NIST FIPS 204 **ML-DSA-65** through `liboqs-python`. Private keys stay outside the repository in `~/.pqc-git/`, encrypted by AES-256-GCM with a key derived from the passphrase using PBKDF2-HMAC-SHA256. Public signatures are attached as JSON Git Notes under `refs/notes/pqc-sig`.

## Requirements

- Linux/WSL with Python 3.14 and an active virtual environment
- `liboqs` installed and discoverable by the dynamic linker
- Python packages in `requirements.txt`

Install Python dependencies with `python -m pip install -r requirements.txt`.

## Key vault

Generate a keypair:

```bash
python cli.py keygen
```

The command prints the Base64 public key and SHA-256 fingerprint. Add that identity to `trusted_pqc_keys.json` with the exact fields `name`, `email`, `algorithm`, `fingerprint`, and `public_key`; the allowlist starts as an empty JSON array. `export-pubkey` prints the same public identity later without unlocking the private key.

## Sign and verify

`sign` with `--message` stages all current changes and creates a commit. Without `--message`, it signs the requested commit or `HEAD`. The signed payload is canonical JSON containing the tree hash, all parent hashes, author identity, and commit message; its SHA-256 digest is what ML-DSA-65 signs. Changing one payload character or one signature byte makes verification fail because the authenticated digest/signature no longer matches.

```bash
python cli.py sign --repo . --message "Release: signed artifact"
python cli.py verify --repo .
python cli.py verify-range --repo . --range HEAD~3..HEAD
```

Verification reports `VERIFIED`, `TAMPERED`, or `UNSIGNED` and exits with code 1 for anything other than verified. Share notes with other clones when needed:

```bash
git push origin 'refs/notes/pqc-sig'
git fetch origin 'refs/notes/pqc-sig:refs/notes/pqc-sig'
```

## Dashboard

Run the Flask app and open <http://127.0.0.1:5000>. It generates keys, creates/signs commits, shows the recent audit log, and includes a non-destructive **Simulate tamper** action that flips one signature byte in memory. The original Git Note is not changed by the simulator.

## GitHub Action

`.github/workflows/verify-pqc.yml` builds and installs liboqs, installs `liboqs-python`, then runs `verify-range` for every push and pull request. Add the trusted public identities to `trusted_pqc_keys.json` in the repository so the action can verify them.

## Quick demo commands

```bash
python cli.py keygen --passphrase demo-pass
python -c 'import json,pathlib; p=pathlib.Path("~/.pqc-git/mldsa65.pqc.key").expanduser(); r=json.loads(p.read_text()); pathlib.Path("trusted_pqc_keys.json").write_text(json.dumps([{"name":"Local demo signer","email":"demo@example.com","algorithm":r["algorithm"],"fingerprint":r["fingerprint"],"public_key":r["public_key"]}], indent=2)+"\n")'
python cli.py sign --repo . --message "PQC demo commit" --passphrase demo-pass
python app.py & sleep 2; curl -s -X POST http://127.0.0.1:5000/api/tamper -H 'Content-Type: application/json' -d '{"repo":".","mode":"signature"}'
```

The last command returns `TAMPERED` after flipping one signature byte in memory; the dashboard is available at <http://127.0.0.1:5000>.
