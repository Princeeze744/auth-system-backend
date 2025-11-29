from datetime import datetime, timedelta
from typing import Optional, Tuple
import uuid
from jose import jwt, JWTError
from app.config import settings
from app.models.user import TokenPayload


def create_access_token(user_id: str) -> str:
    """Create a short-lived access token"""
    expire = datetime.utcnow() + timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)
    payload = {
        "sub": user_id,
        "exp": expire,
        "type": "access",
        "iat": datetime.utcnow()
    }
    return jwt.encode(payload, settings.JWT_SECRET_KEY, algorithm=settings.JWT_ALGORITHM)


def create_refresh_token(user_id: str) -> Tuple[str, str]:
    """Create a long-lived refresh token with unique JTI"""
    expire = datetime.utcnow() + timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS)
    jti = str(uuid.uuid4())  # Unique token ID for tracking/revocation
    payload = {
        "sub": user_id,
        "exp": expire,
        "type": "refresh",
        "jti": jti,
        "iat": datetime.utcnow()
    }
    token = jwt.encode(payload, settings.JWT_SECRET_KEY, algorithm=settings.JWT_ALGORITHM)
    return token, jti


def create_token_pair(user_id: str) -> Tuple[str, str, str]:
    """Create both access and refresh tokens"""
    access_token = create_access_token(user_id)
    refresh_token, jti = create_refresh_token(user_id)
    return access_token, refresh_token, jti


def verify_token(token: str, token_type: str = "access") -> Optional[TokenPayload]:
    """Verify and decode a JWT token"""
    try:
        payload = jwt.decode(
            token, 
            settings.JWT_SECRET_KEY, 
            algorithms=[settings.JWT_ALGORITHM]
        )
        
        # Check token type matches
        if payload.get("type") != token_type:
            return None
        
        return TokenPayload(
            sub=payload["sub"],
            exp=datetime.fromtimestamp(payload["exp"]),
            type=payload["type"],
            jti=payload.get("jti")
        )
    except JWTError:
        return None


def decode_token_unsafe(token: str) -> Optional[dict]:
    """Decode token without verification (for debugging only)"""
    try:
        return jwt.decode(
            token,
            settings.JWT_SECRET_KEY,
            algorithms=[settings.JWT_ALGORITHM],
            options={"verify_exp": False}
        )
    except JWTError:
        return None