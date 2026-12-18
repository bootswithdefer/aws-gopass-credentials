#!/usr/bin/env -S uv run --quiet --script
# /// script
# requires-python = ">=3.12"
# dependencies = ["boto3"]
# ///
"""AWS ``credential_process`` helper that keeps long-lived IAM keys in gopass.

Secret layout (one gopass entry per profile)::

    aws/<profile>
        <secret_access_key>
        access_key_id: <AKIA...>

Typical ``~/.aws/config``::

    [profile identity]
    credential_process = aws-gopass-credentials.py credentials identity --mfa-serial arn:aws:iam::<acct>:mfa/<user>

    [profile awsmfa-example]
    role_arn = arn:aws:iam::<acct>:role/ReadOnlyCLI
    source_profile = identity
"""

from __future__ import annotations

import argparse
import configparser
import getpass
import json
import os
import re
import subprocess
import sys
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

GOPASS_PREFIX = "aws"
DEFAULT_DURATION = 57600
MIN_REMAINING_SECONDS = 300
PROFILE_RE = re.compile(r"^[A-Za-z0-9_.-]+$")
SESSION_KEYS = ("aws_session_token", "awsmfa_expiration")


class HelperError(Exception):
    """User-facing failure; message goes to stderr."""


@dataclass(frozen=True)
class LongLivedKey:
    access_key_id: str
    secret_access_key: str


def validate_profile(profile: str) -> str:
    if not PROFILE_RE.fullmatch(profile):
        raise HelperError(f"invalid profile name: {profile!r}")
    return profile


def parse_secret(text: str) -> LongLivedKey:
    """Parse a gopass entry: first line is the secret key, ``access_key_id: ...`` in the body."""
    lines = text.splitlines()
    secret = lines[0].strip() if lines else ""
    access_key_id = ""
    for line in lines[1:]:
        key, sep, value = line.partition(":")
        if sep and key.strip().lower() == "access_key_id":
            access_key_id = value.strip()
    if not secret or not access_key_id:
        raise HelperError("gopass entry must have the secret key on line 1 and an 'access_key_id:' line")
    return LongLivedKey(access_key_id, secret)


def format_secret(key: LongLivedKey) -> str:
    return f"{key.secret_access_key}\naccess_key_id: {key.access_key_id}\n"


def gopass_show(profile: str) -> str:
    result = subprocess.run(["gopass", "show", "-f", "-n", f"{GOPASS_PREFIX}/{profile}"], stdout=subprocess.PIPE, text=True, check=False)
    if result.returncode != 0:
        raise HelperError(f"gopass show {GOPASS_PREFIX}/{profile} failed (exit {result.returncode})")
    return result.stdout


def gopass_list() -> set[str]:
    result = subprocess.run(["gopass", "ls", "-f", GOPASS_PREFIX], stdout=subprocess.PIPE, text=True, check=False)
    if result.returncode != 0:
        return set()
    prefix = f"{GOPASS_PREFIX}/"
    return {line.strip().removeprefix(prefix) for line in result.stdout.splitlines() if line.strip().startswith(prefix)}


def gopass_insert(profile: str, key: LongLivedKey, force: bool) -> None:
    cmd = ["gopass", "insert", *(["-f"] if force else []), f"{GOPASS_PREFIX}/{profile}"]
    result = subprocess.run(cmd, input=format_secret(key), text=True, check=False)
    if result.returncode != 0:
        raise HelperError(f"gopass insert {GOPASS_PREFIX}/{profile} failed (exit {result.returncode})")


def cache_path(profile: str) -> Path:
    base = Path(os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache")
    return base / "aws-gopass-credentials" / f"{profile}.json"


def load_cache(path: Path, now: datetime, min_remaining: int = MIN_REMAINING_SECONDS) -> dict | None:
    try:
        data = json.loads(path.read_text())
        expiration = datetime.fromisoformat(data["Expiration"])
        required = (data["AccessKeyId"], data["SecretAccessKey"], data["SessionToken"])
    except (OSError, ValueError, KeyError, TypeError):
        return None
    if not all(required) or (expiration - now).total_seconds() < min_remaining:
        return None
    return data


def save_cache(path: Path, data: dict) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write(json.dumps(data))


def prompt_mfa_code(serial: str) -> str:
    code = getpass.getpass(f"MFA code for {serial}: ").strip()
    if not re.fullmatch(r"\d{6}", code):
        raise HelperError("MFA code must be 6 digits")
    return code


def get_session_token(key: LongLivedKey, serial: str, code: str, duration: int, region: str) -> dict:
    import boto3  # lazy: only needed on a cache miss

    sts = boto3.client(
        "sts",
        aws_access_key_id=key.access_key_id,
        aws_secret_access_key=key.secret_access_key,
        region_name=region,
    )
    creds = sts.get_session_token(DurationSeconds=duration, SerialNumber=serial, TokenCode=code)["Credentials"]
    return {
        "Version": 1,
        "AccessKeyId": creds["AccessKeyId"],
        "SecretAccessKey": creds["SecretAccessKey"],
        "SessionToken": creds["SessionToken"],
        "Expiration": creds["Expiration"].astimezone(UTC).isoformat(),
    }


def credentials(profile: str, serial: str, duration: int, region: str) -> dict:
    validate_profile(profile)
    path = cache_path(profile)
    cached = load_cache(path, datetime.now(UTC))
    if cached:
        return cached
    key = parse_secret(gopass_show(profile))
    session = get_session_token(key, serial, prompt_mfa_code(serial), duration, region)
    save_cache(path, session)
    return session


def importable_profiles(parser: configparser.ConfigParser) -> dict[str, LongLivedKey]:
    """Long-lived key pairs only: skips [default] and anything carrying session fields."""
    found: dict[str, LongLivedKey] = {}
    for name in parser.sections():
        section = parser[name]
        if name == "default" or any(k in section for k in SESSION_KEYS):
            continue
        key_id, secret = section.get("aws_access_key_id"), section.get("aws_secret_access_key")
        if key_id and secret:
            found[name] = LongLivedKey(key_id.strip(), secret.strip())
    return found


def import_credentials(source: Path, dry_run: bool, force: bool) -> int:
    parser = configparser.ConfigParser(interpolation=None)
    if not parser.read(source):
        raise HelperError(f"cannot read {source}")
    existing = gopass_list()
    imported = 0
    for name, key in importable_profiles(parser).items():
        if not PROFILE_RE.fullmatch(name):
            print(f"skip   {name}: invalid profile name", file=sys.stderr)
        elif name in existing and not force:
            print(f"skip   {name}: already in gopass (use --force)", file=sys.stderr)
        elif dry_run:
            print(f"would import {name}", file=sys.stderr)
        else:
            gopass_insert(name, key, force)
            print(f"import {name}", file=sys.stderr)
            imported += 1
    return imported


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)

    cred = sub.add_parser("credentials", help="print credential_process JSON for a profile")
    cred.add_argument("profile")
    cred.add_argument("--mfa-serial", required=True)
    cred.add_argument("--duration", type=int, default=DEFAULT_DURATION, help="session seconds (default: %(default)s)")
    cred.add_argument("--region", default="us-east-1", help="STS region (default: %(default)s)")

    imp = sub.add_parser("import", help="copy long-lived keys from ~/.aws/credentials into gopass")
    imp.add_argument("--source", type=Path, default=Path.home() / ".aws" / "credentials")
    imp.add_argument("--dry-run", action="store_true")
    imp.add_argument("--force", action="store_true", help="overwrite entries that already exist")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "credentials":
            sys.stdout.write(json.dumps(credentials(args.profile, args.mfa_serial, args.duration, args.region)))
        else:
            import_credentials(args.source, args.dry_run, args.force)
    except HelperError as exc:
        print(f"aws-gopass-credentials: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
