import os
import pytest

from backend.app import integrity
from backend.app.auth import create_user


def test_short_demo_password_is_rejected():
    with pytest.raises(ValueError, match="12 characters"):
        create_user("short-password-user", "test123")


def test_signing_key_migrates_out_of_data_directory(tmp_path, monkeypatch):
    data = tmp_path / "data"
    data.mkdir()
    legacy = data / "checkpoint.key"
    legacy.write_bytes(os.urandom(32))
    moved = tmp_path / "keys" / "checkpoint.key"
    monkeypatch.setattr(integrity, "DATA", data)
    monkeypatch.setenv("JOCKY_KEY_PATH", str(moved))

    integrity.signing_key()

    assert moved.exists()
    assert not legacy.exists()
    assert len(integrity.public_key()) == 64


def test_login_allowed_origin_respects_env(monkeypatch):
    from fastapi.testclient import TestClient
    from backend.app.main import app

    monkeypatch.delenv("JOCKY_ALLOWED_ORIGIN", raising=False)
    with TestClient(app) as client:
        denied = client.post(
            "/api/v1/auth/login",
            json={"username": "investigator", "password": "wrong-password"},
            headers={"Origin": "https://jocky-six.vercel.app"},
        )
        assert denied.status_code == 403

        monkeypatch.setenv("JOCKY_ALLOWED_ORIGIN", "https://jocky-six.vercel.app/")
        allowed = client.post(
            "/api/v1/auth/login",
            json={"username": "investigator", "password": "wrong-password"},
            headers={"Origin": "https://jocky-six.vercel.app"},
        )
        assert allowed.status_code == 401

        other = client.post(
            "/api/v1/auth/login",
            json={"username": "investigator", "password": "wrong-password"},
            headers={"Origin": "https://evil.example"},
        )
        assert other.status_code == 403
