from fastapi import APIRouter, HTTPException, status, Depends, Request
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from typing import Optional
from app.models.user import UserCreate, UserLogin, UserResponse, TokenPair
from app.services.auth_service import AuthService
from app.services.audit_service import log_audit_event
from app.models.session import AuditAction
from app.utils.jwt import create_token_pair, verify_token
from app.utils.email import send_verification_email
from app.utils.two_factor import setup_2fa, verify_totp, generate_backup_codes
from app.database import get_users_collection
from bson import ObjectId
from pydantic import BaseModel


router = APIRouter(prefix="/auth", tags=["Authentication"])
security = HTTPBearer()


# Request/Response Models
class RegisterResponse(BaseModel):
    message: str
    user: UserResponse


class LoginRequest(UserLogin):
    totp_code: Optional[str] = None


class LoginResponse(BaseModel):
    message: str
    user: UserResponse
    tokens: TokenPair
    requires_2fa: bool = False


class RefreshRequest(BaseModel):
    refresh_token: str


class TwoFactorSetupResponse(BaseModel):
    secret: str
    qr_code: str
    backup_codes: list[str]


class TwoFactorVerifyRequest(BaseModel):
    code: str


class MessageResponse(BaseModel):
    message: str


# Helper function to get current user
async def get_current_user(credentials: HTTPAuthorizationCredentials = Depends(security)):
    token = credentials.credentials
    payload = verify_token(token, "access")
    
    if not payload:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired token"
        )
    
    user = await AuthService.get_user_by_id(payload.sub)
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User not found"
        )
    
    return user


def get_client_ip(request: Request) -> str:
    """Extract client IP from request"""
    forwarded = request.headers.get("X-Forwarded-For")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


# Routes
@router.post("/register", response_model=RegisterResponse, status_code=status.HTTP_201_CREATED)
async def register(user_data: UserCreate, request: Request):
    """Register a new user"""
    user, verification_token = await AuthService.create_user(user_data)
    
    if not user:
        await log_audit_event(
            action=AuditAction.REGISTER,
            status="failed",
            email=user_data.email,
            ip_address=get_client_ip(request),
            user_agent=request.headers.get("User-Agent"),
            details=verification_token  # This is the error message
        )
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=verification_token
        )
    
    # Send verification email
    await send_verification_email(user.email, verification_token)
    
    await log_audit_event(
        action=AuditAction.REGISTER,
        status="success",
        user_id=user.id,
        email=user.email,
        ip_address=get_client_ip(request),
        user_agent=request.headers.get("User-Agent")
    )
    
    return RegisterResponse(
        message="Registration successful. Please check your email to verify your account.",
        user=AuthService.to_response(user)
    )


@router.post("/login", response_model=LoginResponse)
async def login(login_data: LoginRequest, request: Request):
    """Login with email and password"""
    user, error = await AuthService.authenticate_user(login_data.email, login_data.password)
    
    if error:
        await log_audit_event(
            action=AuditAction.LOGIN_FAILED,
            status="failed",
            email=login_data.email,
            ip_address=get_client_ip(request),
            user_agent=request.headers.get("User-Agent"),
            details=error
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=error
        )
    
    # Check if 2FA is enabled
    if user.is_2fa_enabled:
        if not login_data.totp_code:
            return LoginResponse(
                message="2FA code required",
                user=AuthService.to_response(user),
                tokens=TokenPair(access_token="", refresh_token=""),
                requires_2fa=True
            )
        
        # Verify TOTP code
        if not verify_totp(user.totp_secret, login_data.totp_code):
            await log_audit_event(
                action=AuditAction.LOGIN_FAILED,
                status="failed",
                user_id=user.id,
                email=user.email,
                ip_address=get_client_ip(request),
                details="Invalid 2FA code"
            )
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid 2FA code"
            )
    
    # Create tokens
    access_token, refresh_token, jti = create_token_pair(user.id)
    
    # Create session
    await AuthService.create_session(
        user_id=user.id,
        jti=jti,
        ip_address=get_client_ip(request),
        user_agent=request.headers.get("User-Agent")
    )
    
    await log_audit_event(
        action=AuditAction.LOGIN_SUCCESS,
        status="success",
        user_id=user.id,
        email=user.email,
        ip_address=get_client_ip(request),
        user_agent=request.headers.get("User-Agent")
    )
    
    return LoginResponse(
        message="Login successful",
        user=AuthService.to_response(user),
        tokens=TokenPair(access_token=access_token, refresh_token=refresh_token)
    )


@router.post("/refresh", response_model=TokenPair)
async def refresh_token(refresh_data: RefreshRequest, request: Request):
    """Refresh access token"""
    payload = verify_token(refresh_data.refresh_token, "refresh")
    
    if not payload:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired refresh token"
        )
    
    # Validate session
    is_valid = await AuthService.validate_session(payload.jti)
    if not is_valid:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session revoked or expired"
        )
    
    # Revoke old session
    await AuthService.revoke_session(payload.jti)
    
    # Create new tokens
    access_token, new_refresh_token, jti = create_token_pair(payload.sub)
    
    # Create new session
    await AuthService.create_session(
        user_id=payload.sub,
        jti=jti,
        ip_address=get_client_ip(request),
        user_agent=request.headers.get("User-Agent")
    )
    
    await log_audit_event(
        action=AuditAction.TOKEN_REFRESH,
        status="success",
        user_id=payload.sub,
        ip_address=get_client_ip(request)
    )
    
    return TokenPair(access_token=access_token, refresh_token=new_refresh_token)


@router.post("/logout", response_model=MessageResponse)
async def logout(credentials: HTTPAuthorizationCredentials = Depends(security), request: Request = None):
    """Logout and revoke current session"""
    token = credentials.credentials
    payload = verify_token(token, "access")
    
    if payload:
        # Revoke all sessions for extra security
        await AuthService.revoke_all_user_sessions(payload.sub)
        
        await log_audit_event(
            action=AuditAction.LOGOUT,
            status="success",
            user_id=payload.sub,
            ip_address=get_client_ip(request) if request else None
        )
    
    return MessageResponse(message="Logged out successfully")


@router.get("/me", response_model=UserResponse)
async def get_me(current_user = Depends(get_current_user)):
    """Get current user profile"""
    return AuthService.to_response(current_user)


@router.post("/verify-email", response_model=MessageResponse)
async def verify_email(token: str, request: Request):
    """Verify email with token"""
    success, message = await AuthService.verify_email(token)
    
    if not success:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=message
        )
    
    await log_audit_event(
        action=AuditAction.EMAIL_VERIFIED,
        status="success",
        ip_address=get_client_ip(request)
    )
    
    return MessageResponse(message=message)


@router.post("/2fa/setup", response_model=TwoFactorSetupResponse)
async def setup_two_factor(current_user = Depends(get_current_user)):
    """Setup 2FA for current user"""
    if current_user.is_2fa_enabled:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="2FA is already enabled"
        )
    
    secret, qr_code, uri = setup_2fa(current_user.email)
    backup_codes = generate_backup_codes()
    
    # Store secret temporarily (user must verify to enable)
    collection = get_users_collection()
    await collection.update_one(
        {"_id": ObjectId(current_user.id)},
        {"$set": {"totp_secret": secret, "backup_codes": backup_codes}}
    )
    
    return TwoFactorSetupResponse(
        secret=secret,
        qr_code=qr_code,
        backup_codes=backup_codes
    )


@router.post("/2fa/verify", response_model=MessageResponse)
async def verify_two_factor(
    verify_data: TwoFactorVerifyRequest,
    current_user = Depends(get_current_user),
    request: Request = None
):
    """Verify and enable 2FA"""
    if not current_user.totp_secret:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Please setup 2FA first"
        )
    
    if not verify_totp(current_user.totp_secret, verify_data.code):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid verification code"
        )
    
    collection = get_users_collection()
    await collection.update_one(
        {"_id": ObjectId(current_user.id)},
        {"$set": {"is_2fa_enabled": True}}
    )
    
    await log_audit_event(
        action=AuditAction.TWO_FA_ENABLED,
        status="success",
        user_id=current_user.id,
        ip_address=get_client_ip(request) if request else None
    )
    
    return MessageResponse(message="2FA enabled successfully")


@router.post("/2fa/disable", response_model=MessageResponse)
async def disable_two_factor(
    verify_data: TwoFactorVerifyRequest,
    current_user = Depends(get_current_user),
    request: Request = None
):
    """Disable 2FA"""
    if not current_user.is_2fa_enabled:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="2FA is not enabled"
        )
    
    if not verify_totp(current_user.totp_secret, verify_data.code):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid verification code"
        )
    
    collection = get_users_collection()
    await collection.update_one(
        {"_id": ObjectId(current_user.id)},
        {"$set": {
            "is_2fa_enabled": False,
            "totp_secret": None,
            "backup_codes": []
        }}
    )
    
    await log_audit_event(
        action=AuditAction.TWO_FA_DISABLED,
        status="success",
        user_id=current_user.id,
        ip_address=get_client_ip(request) if request else None
    )
    
    return MessageResponse(message="2FA disabled successfully")