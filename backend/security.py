"""Two-factor login (TOTP: Google Authenticator, Microsoft Authenticator, Authy, ...)."""
import os
import time

import jwt
from cryptography.fernet import Fernet, InvalidToken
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
STAFF = ("admin", "analyst")
router = APIRouter()


# ---------- secrets at rest ----------
def _fernet():
    key = os.environ.get("YEAM_DATA_KEY", "")
    return Fernet(key.encode()) if key else None


def seal(secret):
    """Encrypt a TOTP secret for the database (kept as-is if no key is configured)."""
    f = _fernet()
    return "enc:" + f.encrypt(secret.encode()).decode() if (f and secret) else secret


def unseal(value):
    if value and value.startswith("enc:"):
        f = _fernet()
        if f is None:
            raise RuntimeError("YEAM_DATA_KEY is missing: cannot read encrypted 2FA secrets")
        try:
            return f.decrypt(value[4:].encode()).decode()
        except InvalidToken:
            raise RuntimeError("YEAM_DATA_KEY does not match the stored 2FA secrets")
    return value


def encrypt_existing():
    """One-time, idempotent: encrypt any 2FA secret still stored in plain text."""
    if _fernet() is None:
        return 0
    from db import SessionLocal
    n = 0
    with SessionLocal() as db:
        for u in db.query(User).all():
            for col in ("totp_secret", "totp_pending"):
                v = getattr(u, col)
                if v and not v.startswith("enc:"):
                    setattr(u, col, seal(v))
                    n += 1
        db.commit()
    return n


# ---------- required 2FA policy ----------
def mfa_required(db, user):
    row = db.get(KV, "mfa_required")
    return bool(row and row.value == "1" and user.role in STAFF)


def needs_enrollment(db, user):
    return mfa_required(db, user) and not user.totp_enabled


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
    if not _verify(db, user, unseal(user.totp_secret), body.code):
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
    user.totp_pending = seal(secret)
    db.commit()
    uri = pyotp.TOTP(secret).provisioning_uri(name=user.username, issuer_name=ISSUER)
    return {"secret": secret, "uri": uri,
            "qr": segno.make(uri, error="m").svg_data_uri(scale=5, border=2, dark="#0f172a", light="#ffffff")}


@router.post("/me/2fa/enable")
def enable(body: Code, user: User = Depends(auth.current_user), db: Session = Depends(get_db)):
    if user.totp_enabled:
        raise HTTPException(status_code=409, detail="Two-factor login is already on")
    if not user.totp_pending or not _verify(db, user, unseal(user.totp_pending), body.code):
        raise HTTPException(status_code=422, detail="That code is not right. Check the time on your phone and try again.")
    user.totp_secret, user.totp_pending, user.totp_enabled = user.totp_pending, None, True
    db.commit()
    audit.record(db, user.username, "mfa.enable", user.username, "")
    return {"mfa": True}


@router.post("/me/2fa/disable")
def disable(body: Code, user: User = Depends(auth.current_user), db: Session = Depends(get_db)):
    if not user.totp_enabled:
        return {"mfa": False}
    if mfa_required(db, user):
        raise HTTPException(status_code=403, detail="Two-factor login is required for your role; it cannot be turned off.")
    if not _verify(db, user, unseal(user.totp_secret), body.code):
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


class MfaPolicy(BaseModel):
    required: bool


@router.get("/automation/mfa")
def get_mfa_policy(user: User = Depends(auth.current_user), db: Session = Depends(get_db)):
    staff = db.query(User).filter(User.active.is_(True), User.role.in_(STAFF)).all()
    return {"required": (db.get(KV, "mfa_required") or KV(value="0")).value == "1",
            "staff": [{"username": u.username, "role": u.role, "mfa": bool(u.totp_enabled)} for u in staff],
            "encrypted": _fernet() is not None}


@router.put("/automation/mfa")
def put_mfa_policy(body: MfaPolicy, actor: User = Depends(auth.admin_only), db: Session = Depends(get_db)):
    if body.required and not actor.totp_enabled:
        raise HTTPException(status_code=409, detail="Turn on two-factor login for your own account first, so you cannot lock yourself out.")
    row = db.get(KV, "mfa_required")
    if row:
        row.value = "1" if body.required else "0"
    else:
        db.add(KV(key="mfa_required", value="1" if body.required else "0"))
    db.commit()
    audit.record(db, actor.username, "mfa.policy", "admins+analysts", "required" if body.required else "optional")
    return get_mfa_policy(user=actor, db=db)


try:
    _migrated = encrypt_existing()
    if _migrated:
        print(f"security: encrypted {_migrated} stored 2FA secret(s)", flush=True)
except Exception as _e:   # never block startup on this
    print("security: secret migration skipped:", type(_e).__name__, flush=True)
