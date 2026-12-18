#!/usr/bin/env -S uv run --quiet --script
# /// script
# requires-python = ">=3.12"
# dependencies = ["pytest"]
# ///
from __future__ import annotations

import configparser
import importlib.util
import json
import stat
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parent / "aws-gopass-credentials.py"


def _load():
    if str(SCRIPT.parent) not in sys.path:
        sys.path.insert(0, str(SCRIPT.parent))
    spec = importlib.util.spec_from_file_location("aws_gopass_credentials", SCRIPT)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    # @dataclass resolves annotations through sys.modules, so register before executing.
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


m = _load()
NOW = datetime(2026, 1, 1, tzinfo=UTC)


def session(expires_in: int = 3600) -> dict:
    return {
        "Version": 1,
        "AccessKeyId": "ASIA1",
        "SecretAccessKey": "s",
        "SessionToken": "t",
        "Expiration": (NOW + timedelta(seconds=expires_in)).isoformat(),
    }


class TestParseSecret:
    def test_valid(self):
        key = m.parse_secret("topsecret\naccess_key_id: AKIA123\n")
        assert key == m.LongLivedKey("AKIA123", "topsecret")

    def test_key_name_case_and_spacing(self):
        assert m.parse_secret("s\nAccess_Key_ID :  AKIA1 \n").access_key_id == "AKIA1"

    @pytest.mark.parametrize("text", ["", "secretonly\n", "\naccess_key_id: AKIA1\n", "s\nother: x\n"])
    def test_missing_parts(self, text):
        with pytest.raises(m.HelperError):
            m.parse_secret(text)

    def test_roundtrip(self):
        key = m.LongLivedKey("AKIA9", "sec")
        assert m.parse_secret(m.format_secret(key)) == key


class TestValidateProfile:
    @pytest.mark.parametrize("name", ["identity", "ssis-ods-np", "a.b_c"])
    def test_ok(self, name):
        assert m.validate_profile(name) == name

    @pytest.mark.parametrize("name", ["", "../x", "a/b", "a b", "a;b"])
    def test_rejected(self, name):
        with pytest.raises(m.HelperError):
            m.validate_profile(name)


class TestCache:
    def test_hit(self, tmp_path):
        p = tmp_path / "c.json"
        p.write_text(json.dumps(session()))
        assert m.load_cache(p, NOW) == session()

    def test_expired_and_near_expiry(self, tmp_path):
        p = tmp_path / "c.json"
        p.write_text(json.dumps(session(expires_in=-10)))
        assert m.load_cache(p, NOW) is None
        p.write_text(json.dumps(session(expires_in=m.MIN_REMAINING_SECONDS - 1)))
        assert m.load_cache(p, NOW) is None

    @pytest.mark.parametrize("content", ["not json", "{}", '{"Expiration": "bad"}'])
    def test_corrupt(self, tmp_path, content):
        p = tmp_path / "c.json"
        p.write_text(content)
        assert m.load_cache(p, NOW) is None

    def test_missing_file(self, tmp_path):
        assert m.load_cache(tmp_path / "none.json", NOW) is None

    def test_save_permissions(self, tmp_path):
        p = tmp_path / "dir" / "c.json"
        m.save_cache(p, session())
        assert stat.S_IMODE(p.stat().st_mode) == 0o600
        assert stat.S_IMODE(p.parent.stat().st_mode) == 0o700
        assert json.loads(p.read_text()) == session()


class TestCredentials:
    @pytest.fixture(autouse=True)
    def _cache_dir(self, tmp_path, monkeypatch):
        monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path))

    def test_cache_hit_skips_gopass_and_prompt(self, monkeypatch):
        fresh = session()
        fresh["Expiration"] = (datetime.now(UTC) + timedelta(hours=1)).isoformat()
        m.save_cache(m.cache_path("identity"), fresh)
        monkeypatch.setattr(m, "gopass_show", lambda p: pytest.fail("gopass called"))
        monkeypatch.setattr(m, "prompt_mfa_code", lambda s: pytest.fail("prompted"))
        assert m.credentials("identity", "arn:mfa", 100, "us-east-1") == fresh

    def test_miss_fetches_and_caches(self, monkeypatch):
        calls = {}
        monkeypatch.setattr(m, "gopass_show", lambda p: "sec\naccess_key_id: AKIA1\n")
        monkeypatch.setattr(m, "prompt_mfa_code", lambda s: "123456")

        def fake_sts(key, serial, code, duration, region):
            calls.update(key=key, serial=serial, code=code, duration=duration, region=region)
            data = session()
            data["Expiration"] = (datetime.now(UTC) + timedelta(hours=1)).isoformat()
            return data

        monkeypatch.setattr(m, "get_session_token", fake_sts)
        out = m.credentials("identity", "arn:mfa", 28800, "us-east-1")
        assert calls == {"key": m.LongLivedKey("AKIA1", "sec"), "serial": "arn:mfa", "code": "123456", "duration": 28800, "region": "us-east-1"}
        assert m.load_cache(m.cache_path("identity"), datetime.now(UTC)) == out

    def test_invalid_profile_rejected_before_any_io(self, monkeypatch):
        monkeypatch.setattr(m, "gopass_show", lambda p: pytest.fail("gopass called"))
        with pytest.raises(m.HelperError):
            m.credentials("../evil", "arn:mfa", 100, "us-east-1")


class TestMfaPrompt:
    def test_accepts_six_digits(self, monkeypatch):
        monkeypatch.setattr(m.getpass, "getpass", lambda prompt: " 123456 ")
        assert m.prompt_mfa_code("arn") == "123456"

    @pytest.mark.parametrize("value", ["", "12345", "abcdef", "1234567"])
    def test_rejects_bad_code(self, monkeypatch, value):
        monkeypatch.setattr(m.getpass, "getpass", lambda prompt: value)
        with pytest.raises(m.HelperError):
            m.prompt_mfa_code("arn")


class TestImport:
    CREDS = """\
[default]
aws_access_key_id = ASIAX
aws_secret_access_key = x
aws_session_token = tok
awsmfa_expiration = 2026-01-01

[identity]
aws_access_key_id = AKIA1
aws_secret_access_key = sec1

[existing]
aws_access_key_id = AKIA2
aws_secret_access_key = sec2

[stale-session]
aws_access_key_id = ASIAY
aws_secret_access_key = y
aws_session_token = tok2

[nokeys]
region = us-east-1
"""

    def parser(self):
        p = configparser.ConfigParser(interpolation=None)
        p.read_string(self.CREDS)
        return p

    def test_importable_profiles(self):
        found = m.importable_profiles(self.parser())
        assert set(found) == {"identity", "existing"}
        assert found["identity"] == m.LongLivedKey("AKIA1", "sec1")

    def run_import(self, tmp_path, monkeypatch, **kw):
        src = tmp_path / "credentials"
        src.write_text(self.CREDS)
        inserted = []
        monkeypatch.setattr(m, "gopass_list", lambda: {"existing"})
        monkeypatch.setattr(m, "gopass_insert", lambda name, key, force: inserted.append((name, key, force)))
        count = m.import_credentials(src, kw.get("dry_run", False), kw.get("force", False))
        return count, inserted

    def test_skips_existing(self, tmp_path, monkeypatch):
        count, inserted = self.run_import(tmp_path, monkeypatch)
        assert count == 1
        assert inserted == [("identity", m.LongLivedKey("AKIA1", "sec1"), False)]

    def test_dry_run_writes_nothing(self, tmp_path, monkeypatch):
        count, inserted = self.run_import(tmp_path, monkeypatch, dry_run=True)
        assert (count, inserted) == (0, [])

    def test_force_overwrites_existing(self, tmp_path, monkeypatch):
        count, inserted = self.run_import(tmp_path, monkeypatch, force=True)
        assert count == 2
        assert {name for name, _, _ in inserted} == {"identity", "existing"}

    def test_unreadable_source(self, tmp_path):
        with pytest.raises(m.HelperError):
            m.import_credentials(tmp_path / "missing", False, False)


class TestMain:
    def test_credentials_prints_json(self, monkeypatch, capsys):
        monkeypatch.setattr(m, "credentials", lambda *a: session())
        assert m.main(["credentials", "identity", "--mfa-serial", "arn:mfa"]) == 0
        assert json.loads(capsys.readouterr().out) == session()

    def test_error_exit_code(self, monkeypatch, capsys):
        def boom(*a):
            raise m.HelperError("nope")

        monkeypatch.setattr(m, "credentials", boom)
        assert m.main(["credentials", "identity", "--mfa-serial", "arn:mfa"]) == 1
        assert "nope" in capsys.readouterr().err


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-q"]))
