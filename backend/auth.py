import datetime as dt
import os

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerifyMismatchError
from fastapi import Depends, HTTPException, Path, Request
from fastapi.security import OAuth2PasswordBearer
from sqlalchemy.orm import Session

from db import User, get_db

ALGORITHM = "HS256"
TOKEN_MINUTES = 60
ROLES = ("admin", "analyst", "client")
CLIENT_NAME = r"^[a-z0-9-]{1,40}$"

ph = PasswordHasher()
# Used so a wrong username takes as long as a wrong password (no user guessing by timing).
_DUMMY_HASH = ph.hash("not-a-real-password")
oauth2 = OAuth2PasswordBearer(tokenUrl="/login")


def secret():
    s = os.environ.get("JWT_SECRET", "")
    if len(s) < 32:
        raise RuntimeError("JWT_SECRET is missing or too short (need 32+ characters)")
    return s


def hash_password(plain):
    return ph.hash(plain)


def verify_password(plain, hashed):
    try:
        return ph.verify(hashed, plain)
    except (VerifyMismatchError, InvalidHashError):
        return False


def authenticate(db, username, password):
    user = db.query(User).filter(User.username == username).first()
    if user is None:
        verify_password(password, _DUMMY_HASH)
        return None
    if not verify_password(password, user.password_hash) or not user.active:
        return None
    return user


def create_token(username, typ="access", minutes=TOKEN_MINUTES):
    exp = dt.datetime.now(dt.timezone.utc) + dt.timedelta(minutes=minutes)
    return jwt.encode({"sub": username, "exp": exp, "typ": typ}, secret(), algorithm=ALGORITHM)


# While 2FA set-up is required but not done, only these paths work (so the user can set it up).
ENROLL_PATHS = ("/me", "/me/2fa/setup", "/me/2fa/enable", "/token/refresh", "/automation/mfa")


def current_user(request: Request, token: str = Depends(oauth2), db: Session = Depends(get_db)):
    bad = HTTPException(
        status_code=401,
        detail="Invalid or expired token",
        headers={"WWW-Authenticate": "Bearer"},
    )
    try:
        payload = jwt.decode(token, secret(), algorithms=[ALGORITHM])
    except jwt.PyJWTError:
        raise bad
    if payload.get("typ", "access") != "access":   # a half-login (2FA pending) token opens nothing
        raise bad
    # Re-check the database on every request, so disabling a user takes effect immediately.
    user = db.query(User).filter(User.username == payload.get("sub")).first()
    if user is None or not user.active:
        raise bad
    if request.url.path not in ENROLL_PATHS:
        from security import needs_enrollment
        if needs_enrollment(db, user):
            raise HTTPException(status_code=403, detail="mfa_enrollment_required")
    return user


def admin_only(user: User = Depends(current_user)):
    if user.role != "admin":
        raise HTTPException(status_code=403, detail="Admins only")
    return user


def allowed_clients(user):
    return {c.client_name for c in user.clients}


def client_access(
    name: str = Path(..., pattern=CLIENT_NAME),
    user: User = Depends(current_user),
):
    # 404 (not 403) so people can't probe which client names exist.
    if user.role != "admin" and name not in allowed_clients(user):
        raise HTTPException(status_code=404, detail="Client not found")
    return name
