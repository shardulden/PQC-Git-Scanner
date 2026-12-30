#!/usr/bin/env python3
"""Command-line interface for PQC-Git-Signer."""

from __future__ import annotations

import argparse
import getpass
import json
from pathlib import Path

from core.git_helper import (
    GitError,
    attach_signature,
    commits_in_range,
    ensure_repo,
    head,
    list_commits,
    payload_digest,
    commit_payload,
    run_git,
    verify_commit,
)
from core.pqc_engine import DEFAULT_KEY_PATH, decrypt_private_key, fingerprint, generate_keypair, sign_digest


DEFAULT_TRUSTED_KEYS = Path(__file__).with_name("trusted_pqc_keys.json")


def passphrase_from(args: argparse.Namespace) -> str:
    return args.passphrase if args.passphrase is not None else getpass.getpass("Key passphrase: ")


def trusted_keys(path: str | Path) -> list[dict]:
    value = json.loads(Path(path).expanduser().read_text(encoding="utf-8"))
    if not isinstance(value, list):
        raise ValueError("Trusted key file must contain a JSON array")
    return value


def do_keygen(args: argparse.Namespace) -> None:
    print(json.dumps(generate_keypair(passphrase_from(args), args.key), indent=2))


def do_export(args: argparse.Namespace) -> None:
    from core.pqc_engine import load_key_record
    record = load_key_record(args.key)
    print(json.dumps({
        "algorithm": record["algorithm"],
        "public_key": record["public_key"],
        "fingerprint": record["fingerprint"],
        "key_path": str(Path(args.key).expanduser()),
    }, indent=2))


def do_sign(args: argparse.Namespace) -> None:
    repo = ensure_repo(args.repo)
    if args.message is not None:
        run_git(repo, "add", "-A")
        run_git(repo, "commit", "--allow-empty", "-m", args.message)
        commit = head(repo)
    else:
        commit = args.commit or head(repo)
    private_key, public_key, record = decrypt_private_key(passphrase_from(args), args.key)
    payload = commit_payload(repo, commit)
    signature = sign_digest(payload_digest(payload), private_key)
    note = attach_signature(repo, commit, signature, fingerprint(public_key))
    print(json.dumps({
        "commit": commit,
        "algorithm": record["algorithm"],
        "fingerprint": record["fingerprint"],
        "signature_size": len(signature),
        "note": note,
    }, indent=2))


def do_verify(args: argparse.Namespace) -> None:
    repo = ensure_repo(args.repo)
    result = verify_commit(repo, args.commit or head(repo), trusted_keys(args.trusted))
    print(json.dumps(result, indent=2))
    if not result["valid"]:
        raise SystemExit(1)


def do_verify_range(args: argparse.Namespace) -> None:
    repo = ensure_repo(args.repo)
    keys = trusted_keys(args.trusted)
    commits = commits_in_range(repo, args.range)
    if not commits:
        raise GitError(f"No commits found for revision range: {args.range}")
    results = [verify_commit(repo, commit, keys) for commit in commits]
    print(json.dumps(results, indent=2))
    if any(not result["valid"] for result in results):
        raise SystemExit(1)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Post-quantum Git commit signer using ML-DSA-65")
    sub = parser.add_subparsers(dest="command", required=True)

    keygen = sub.add_parser("keygen", help="Generate an encrypted ML-DSA-65 key vault")
    keygen.add_argument("--key", type=Path, default=DEFAULT_KEY_PATH)
    keygen.add_argument("--passphrase")
    keygen.set_defaults(function=do_keygen)

    export = sub.add_parser("export-pubkey", help="Export public key and fingerprint")
    export.add_argument("--key", type=Path, default=DEFAULT_KEY_PATH)
    export.set_defaults(function=do_export)

    sign = sub.add_parser("sign", help="Sign HEAD or create and sign a commit")
    sign.add_argument("--repo", default=".")
    sign.add_argument("--message", help="Create a commit with this message before signing")
    sign.add_argument("--commit", help="Existing commit to sign; defaults to HEAD")
    sign.add_argument("--key", type=Path, default=DEFAULT_KEY_PATH)
    sign.add_argument("--passphrase")
    sign.set_defaults(function=do_sign)

    verify = sub.add_parser("verify", help="Verify one commit against trusted keys")
    verify.add_argument("--repo", default=".")
    verify.add_argument("--commit")
    verify.add_argument("--trusted", default=DEFAULT_TRUSTED_KEYS)
    verify.set_defaults(function=do_verify)

    verify_range = sub.add_parser("verify-range", help="Verify every commit in a Git revision range")
    verify_range.add_argument("--repo", default=".")
    verify_range.add_argument("--range", required=True, help="Git revision range, or a single commit")
    verify_range.add_argument("--trusted", default=DEFAULT_TRUSTED_KEYS)
    verify_range.set_defaults(function=do_verify_range)
    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    try:
        args.function(args)
        return 0
    except (GitError, OSError, ValueError, json.JSONDecodeError) as exc:
        parser.error(str(exc))
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
