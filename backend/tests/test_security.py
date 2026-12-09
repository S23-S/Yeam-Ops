"""Login security: tokens, 2FA codes, encryption at rest, required-2FA policy."""
import time

import pyotp
import pytest
from fastapi import HTTPException
from starlette.requests import Request

import auth
import security
from db import KV


def req(path):
    return Request({"type": "http", "client": ("10.9.9.9", 1), "headers": [], "path": path, "query_string": b""})


def test_passwords_are_hashed_and_checked():
    h = auth.hash_password("correct horse battery")
    assert h != "correct horse battery"
    assert auth.verify_password("correct horse battery", h)
    assert not auth.verify_password("wrong", h)


def test_half_login_token_opens_nothing(db, users):
    t = auth.create_token("t-analyst", "mfa", 5)
    with pytest.raises(HTTPException) as e:
        auth.current_user(req("/clients"), token=t, db=db)
    assert e.value.status_code == 401


def test_secrets_are_encrypted_and_round_trip():
    sealed = security.seal("JBSWY3DPEHPK3PXP")
    assert sealed.startswith("enc:") and "JBSWY3DPEHPK3PXP" not in sealed
    assert security.unseal(sealed) == "JBSWY3DPEHPK3PXP"


def test_wrong_data_key_is_detected(monkeypatch):
    sealed = security.seal("JBSWY3DPEHPK3PXP")
    monkeypatch.setenv("YEAM_DATA_KEY", "3rN9Qq4m1u3vI3oN0iKcS3tQ0pX0mI7v9oPq1rS2tU4=")
    with pytest.raises(RuntimeError):
        security.unseal(sealed)


def test_totp_code_works_once(db, users):
    u = users["analyst"]
    secret = pyotp.random_base32()
    code = pyotp.TOTP(secret).now()
    assert security._verify(db, u, secret, code)
    assert not security._verify(db, u, secret, code)       # replay refused
    assert not security._verify(db, u, secret, "000000")


def test_required_2fa_blocks_everything_but_setup(db, users):
    db.merge(KV(key="mfa_required", value="1"))
    db.commit()
    try:
        t = auth.create_token("t-analyst")
        with pytest.raises(HTTPException) as e:
            auth.current_user(req("/cases"), token=t, db=db)
        assert e.value.detail == "mfa_enrollment_required"
        assert auth.current_user(req("/me/2fa/setup"), token=t, db=db).username == "t-analyst"
        assert not security.needs_enrollment(db, users["client"])      # clients stay optional
    finally:
        db.merge(KV(key="mfa_required", value="0"))
        db.commit()


def test_policy_cannot_be_enabled_by_admin_without_2fa(db, users):
    admin = users["admin"]
    admin.totp_enabled = False
    with pytest.raises(HTTPException) as e:
        security.put_mfa_policy(security.MfaPolicy(required=True), actor=admin, db=db)
    assert e.value.status_code == 409
