from pydantic import BaseModel, Field
from typing import Optional
from datetime import datetime


class Session(BaseModel):
    id: Optional[str] = Field(None, alias="_id")
    user_id: str
    refresh_token_jti: str  # JWT ID to track refresh tokens
    
    # Device info
    user_agent: Optional[str] = None
    ip_address: Optional[str] = None
    device_type: Optional[str] = None
    
    # Status
    is_active: bool = True
    revoked_at: Optional[datetime] = None
    
    # Timestamps
    created_at: datetime = Field(default_factory=datetime.utcnow)
    expires_at: datetime
    last_used_at: datetime = Field(default_factory=datetime.utcnow)

    class Config:
        populate_by_name = True
        json_encoders = {
            datetime: lambda v: v.isoformat()
        }


class AuditLog(BaseModel):
    id: Optional[str] = Field(None, alias="_id")
    user_id: Optional[str] = None
    email: Optional[str] = None
    
    # Action details
    action: str  # login_success, login_failed, logout, password_change, etc.
    status: str  # success, failed
    details: Optional[str] = None
    
    # Request info
    ip_address: Optional[str] = None
    user_agent: Optional[str] = None
    
    # Timestamp
    created_at: datetime = Field(default_factory=datetime.utcnow)

    class Config:
        populate_by_name = True
        json_encoders = {
            datetime: lambda v: v.isoformat()
        }


class AuditAction:
    """Constants for audit log actions"""
    LOGIN_SUCCESS = "login_success"
    LOGIN_FAILED = "login_failed"
    LOGOUT = "logout"
    REGISTER = "register"
    EMAIL_VERIFIED = "email_verified"
    PASSWORD_CHANGED = "password_changed"
    PASSWORD_RESET_REQUEST = "password_reset_request"
    PASSWORD_RESET_COMPLETE = "password_reset_complete"
    TWO_FA_ENABLED = "2fa_enabled"
    TWO_FA_DISABLED = "2fa_disabled"
    ACCOUNT_LOCKED = "account_locked"
    ACCOUNT_UNLOCKED = "account_unlocked"
    OAUTH_LOGIN = "oauth_login"
    TOKEN_REFRESH = "token_refresh"
    SESSION_REVOKED = "session_revoked"