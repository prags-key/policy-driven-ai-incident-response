from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Iterable, Optional, Set
import uuid
import bcrypt
from fastapi import Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer
from jose import JWTError, jwt
from sqlalchemy.orm import Session

from app.config import get_settings
from app.database import get_db
from app.models import User

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/auth/login")

ROLE_HIERARCHY = {
    "ADMIN": {"ADMIN", "SRE-LEAD", "SRE", "VIEWER"},
    "SRE-LEAD": {"SRE-LEAD", "SRE", "VIEWER"},
    "SRE": {"SRE", "VIEWER"},
    "VIEWER": {"VIEWER"},
    "AUTO": {"AUTO"},
}

# In-memory JTI replay prevention store (persisted in DB via ExecutionRecord.token_jti as well)
_CONSUMED_DECISION_JTIS: Set[str] = set()


def hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")


def verify_password(plain_password: str, hashed_password: str) -> bool:
    try:
        return bcrypt.checkpw(plain_password.encode("utf-8"), hashed_password.encode("utf-8"))
    except Exception:
        return False


def create_access_token(data: Dict[str, Any], expires_delta: Optional[timedelta] = None) -> str:
    settings = get_settings()
    to_encode = data.copy()
    expire = datetime.now(timezone.utc) + (
        expires_delta or timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)
    )
    to_encode.update({"exp": expire, "type": "access"})
    return jwt.encode(to_encode, settings.SECRET_KEY, algorithm=settings.ALGORITHM)


def decode_access_token(token: str) -> Dict[str, Any]:
    settings = get_settings()
    try:
        payload = jwt.decode(token, settings.SECRET_KEY, algorithms=[settings.ALGORITHM])
        if payload.get("type") != "access":
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token type")
        return payload
    except JWTError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Could not validate credentials",
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc


def create_decision_token(
    incident_id: str,
    action_id: str,
    params: Dict[str, Any],
    policy_version: str,
    decision: str,
    actor: str,
    ttl_seconds: Optional[int] = None,
) -> Dict[str, Any]:
    settings = get_settings()
    jti = f"dtok-{uuid.uuid4().hex}"
    now = datetime.now(timezone.utc)
    exp = now + timedelta(seconds=ttl_seconds or settings.DECISION_TOKEN_EXPIRE_SECONDS)
    payload = {
        "jti": jti,
        "incident_id": incident_id,
        "action_id": action_id,
        "params": params,
        "policy_version": policy_version,
        "decision": decision,
        "actor": actor,
        "iat": int(now.timestamp()),
        "exp": int(exp.timestamp()),
        "type": "decision",
    }
    token = jwt.encode(payload, settings.DECISION_TOKEN_SECRET, algorithm=settings.ALGORITHM)
    return {"token": token, "jti": jti, "expires_at": exp}


def verify_and_consume_decision_token(
    token: str,
    expected_incident_id: str,
    expected_action_id: str,
    consume: bool = True,
) -> Dict[str, Any]:
    settings = get_settings()
    try:
        payload = jwt.decode(token, settings.DECISION_TOKEN_SECRET, algorithms=[settings.ALGORITHM])
    except JWTError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=f"Invalid or expired decision token: {exc}") from exc

    if payload.get("type") != "decision":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Invalid decision token type")
    if payload.get("incident_id") != expected_incident_id:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Decision token incident mismatch")
    if payload.get("action_id") != expected_action_id:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Decision token action mismatch")
    if payload.get("decision") not in ("AUTO", "HUMAN", "APPROVED"):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Decision token does not authorize execution")

    jti = payload.get("jti")
    if not jti or jti in _CONSUMED_DECISION_JTIS:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Decision token already consumed (replay prevented)")

    if consume:
        _CONSUMED_DECISION_JTIS.add(jti)
    return payload


def reset_consumed_jtis():
    _CONSUMED_DECISION_JTIS.clear()


def get_current_user(
    token: str = Depends(oauth2_scheme),
    db: Session = Depends(get_db),
) -> User:
    payload = decode_access_token(token)
    username: Optional[str] = payload.get("sub")
    if not username:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid authentication payload")
    user = db.query(User).filter(User.username == username).first()
    if not user or not user.is_active:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User not found or inactive")
    return user


def require_roles(*allowed_roles: str):
    def _role_checker(current_user: User = Depends(get_current_user)) -> User:
        effective = ROLE_HIERARCHY.get(current_user.role, {current_user.role})
        if not any(r in effective or current_user.role == r for r in allowed_roles):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Role '{current_user.role}' is not authorized. Required: {list(allowed_roles)}",
            )
        return current_user

    return _role_checker


def role_has_permission(user_role: str, required_roles: Iterable[str]) -> bool:
    effective = ROLE_HIERARCHY.get(user_role, {user_role})
    return any(r in effective or user_role == r for r in required_roles)
