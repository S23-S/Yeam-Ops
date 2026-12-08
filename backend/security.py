"""Two-factor login (TOTP: Google Authenticator, Microsoft Authenticator, Authy, ...)."""
import time

import jwt
import pyotp
import segno
from fastapi import APIRouter, Depends, HTTPException, Path, Request
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

import audit
import auth
import ratelimit
from db import KV, User, get_db

ISSUER = "Yeam Ops"
router = APIRouter()


def _verify(db, user, secret, code):
    """Check a 6-digit code (one step of clock drift allowed) and refuse a code that was already used."""
    code = (code or "").replace(" ", "")
    if not (code.isdigit() and len(code) == 6 and secret):
        return False
    totp = pyotp.TOTP(secret)
    now = time.time()
    for drift in (0, -1, 1):
        step = int(now // 30) + drift
        if totp.at(step * 30) == code:
            key = f"totp_last:{user.id}"
            row = db.get(KV, key)
            if row and int(row.value) >= step:
                return False            # replay of an already-used code
            if row:
                row.value = str(step)
            else:
                db.add(KV(key=key, value=str(step)))
            db.commit()
            return True
    return False


class MfaLogin(BaseModel):
    mfa_token: str = Field(max_length=2000)
    code: str = Field(max_length=10)


@router.post("/login/mfa")
def login_mfa(body: MfaLogin, request: Request, db: Session = Depends(get_db)):
    bad = HTTPException(status_code=401, detail="Invalid or expired code")
    try:
        payload = jwt.decode(body.mfa_token, auth.secret(), algorithms=[auth.ALGORITHM])
    except jwt.PyJWTError:
        raise HTTPException(status_code=401, detail="Sign-in expired, start again")
    if payload.get("typ") != "mfa":
        raise bad
    user = db.query(User).filter(User.username == payload.get("sub")).first()
    if user is None or not user.active or not user.totp_enabled:
        raise bad
    ukey = "mfa:" + user.username
    ikey = "ip:" + (request.client.host if request.client else "unknown")
    wait = ratelimit.retry_after(ukey, ikey)
    if wait:
        raise HTTPException(status_code=429, detail="Too many wrong codes. Try again later.",
                            headers={"Retry-After": str(wait)})
    if not _verify(db, user, user.totp_secret, body.code):
        ratelimit.record_failure(ukey, ikey)
        raise bad
    ratelimit.clear(ukey)
    return {"access_token": auth.create_token(user.username), "token_type": "bearer", "role": user.role}


class Code(BaseModel):
    code: str = Field(max_length=10)


@router.post("/me/2fa/setup")
def setup(user: User = Depends(auth.current_user), db: Session = Depends(get_db)):
    if user.totp_enabled:
        raise HTTPException(status_code=409, detail="Two-factor login is already on")
    secret = pyotp.random_base32()
    user.totp_pending = secret
    db.commit()
    uri = pyotp.TOTP(secret).provisioning_uri(name=user.username, issuer_name=ISSUER)
    return {"secret": secret, "uri": uri,
            "qr": segno.make(uri, error="m").svg_data_uri(scale=5, border=2, dark="#0f172a", light="#ffffff")}


@router.post("/me/2fa/enable")
def enable(body: Code, user: User = Depends(auth.current_user), db: Session = Depends(get_db)):
    if user.totp_enabled:
        raise HTTPException(status_code=409, detail="Two-factor login is already on")
    if not user.totp_pending or not _verify(db, user, user.totp_pending, body.code):
        raise HTTPException(status_code=422, detail="That code is not right. Check the time on your phone and try again.")
    user.totp_secret, user.totp_pending, user.totp_enabled = user.totp_pending, None, True
    db.commit()
    audit.record(db, user.username, "mfa.enable", user.username, "")
    return {"mfa": True}


@router.post("/me/2fa/disable")
def disable(body: Code, user: User = Depends(auth.current_user), db: Session = Depends(get_db)):
    if not user.totp_enabled:
        return {"mfa": False}
    if not _verify(db, user, user.totp_secret, body.code):
        raise HTTPException(status_code=422, detail="That code is not right")
    user.totp_secret, user.totp_enabled = None, False
    db.commit()
    audit.record(db, user.username, "mfa.disable", user.username, "")
    return {"mfa": False}


@router.post("/admin/users/{username}/reset-2fa")
def admin_reset(username: str = Path(..., pattern=r"^[a-z0-9._-]{3,32}$"),
                actor: User = Depends(auth.admin_only), db: Session = Depends(get_db)):
    u = db.query(User).filter_by(username=username).first()
    if u is None:
        raise HTTPException(status_code=404, detail="No such user")
    u.totp_secret, u.totp_pending, u.totp_enabled = None, None, False
    db.commit()
    audit.record(db, actor.username, "mfa.reset", username, "lost device / admin reset")
    return {"username": username, "mfa": False}
