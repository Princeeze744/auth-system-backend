from datetime import datetime, timedelta
from typing import Optional, Tuple
from bson import ObjectId
from app.database import get_users_collection, get_sessions_collection
from app.models.user import UserCreate, UserInDB, UserResponse, AuthProvider
from app.models.session import Session
from app.utils.password import hash_password, verify_password
from app.utils.jwt import create_token_pair, verify_token
from app.utils.email import generate_verification_token, get_token_expiry
from app.config import settings


class AuthService:
    
    @staticmethod
    async def create_user(user_data: UserCreate) -> Tuple[Optional[UserInDB], Optional[str]]:
        """Create a new user with email verification"""
        collection = get_users_collection()
        
        # Check if email exists
        existing = await collection.find_one({"email": user_data.email})
        if existing:
            return None, "Email already registered"
        
        # Check if username exists
        existing = await collection.find_one({"username": user_data.username})
        if existing:
            return None, "Username already taken"
        
        # Create verification token
        verification_token = generate_verification_token()
        
        # Create user document
        user_doc = {
            "email": user_data.email,
            "username": user_data.username,
            "hashed_password": hash_password(user_data.password),
            "role": "user",
            "auth_provider": AuthProvider.LOCAL,
            "is_email_verified": False,
            "email_verification_token": verification_token,
            "email_verification_expires": get_token_expiry(24),
            "is_2fa_enabled": False,
            "totp_secret": None,
            "backup_codes": [],
            "failed_login_attempts": 0,
            "locked_until": None,
            "password_changed_at": datetime.utcnow(),
            "created_at": datetime.utcnow(),
            "updated_at": datetime.utcnow(),
            "last_login": None
        }
        
        result = await collection.insert_one(user_doc)
        user_doc["_id"] = str(result.inserted_id)
        
        return UserInDB(**user_doc), verification_token
    
    @staticmethod
    async def authenticate_user(email: str, password: str) -> Tuple[Optional[UserInDB], Optional[str]]:
        """Authenticate user with email and password"""
        collection = get_users_collection()
        
        user_doc = await collection.find_one({"email": email})
        if not user_doc:
            return None, "Invalid email or password"
        
        user_doc["_id"] = str(user_doc["_id"])
        user = UserInDB(**user_doc)
        
        # Check if account is locked
        if user.locked_until and user.locked_until > datetime.utcnow():
            remaining = (user.locked_until - datetime.utcnow()).seconds // 60
            return None, f"Account locked. Try again in {remaining} minutes"
        
        # Verify password
        if not user.hashed_password or not verify_password(password, user.hashed_password):
            # Increment failed attempts
            await collection.update_one(
                {"_id": ObjectId(user_doc["_id"])},
                {
                    "$inc": {"failed_login_attempts": 1},
                    "$set": {"updated_at": datetime.utcnow()}
                }
            )
            
            # Lock account after 5 failed attempts
            if user.failed_login_attempts + 1 >= 5:
                await collection.update_one(
                    {"_id": ObjectId(user_doc["_id"])},
                    {"$set": {"locked_until": datetime.utcnow() + timedelta(minutes=15)}}
                )
                return None, "Account locked due to too many failed attempts"
            
            return None, "Invalid email or password"
        
        # Reset failed attempts on successful auth
        await collection.update_one(
            {"_id": ObjectId(user_doc["_id"])},
            {
                "$set": {
                    "failed_login_attempts": 0,
                    "locked_until": None,
                    "last_login": datetime.utcnow(),
                    "updated_at": datetime.utcnow()
                }
            }
        )
        
        return user, None
    
    @staticmethod
    async def create_session(
        user_id: str,
        jti: str,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None
    ) -> None:
        """Create a new session for refresh token tracking"""
        collection = get_sessions_collection()
        
        session_doc = {
            "user_id": user_id,
            "refresh_token_jti": jti,
            "ip_address": ip_address,
            "user_agent": user_agent,
            "is_active": True,
            "created_at": datetime.utcnow(),
            "expires_at": datetime.utcnow() + timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS),
            "last_used_at": datetime.utcnow()
        }
        
        await collection.insert_one(session_doc)
    
    @staticmethod
    async def revoke_session(jti: str) -> bool:
        """Revoke a session by JTI"""
        collection = get_sessions_collection()
        result = await collection.update_one(
            {"refresh_token_jti": jti},
            {"$set": {"is_active": False, "revoked_at": datetime.utcnow()}}
        )
        return result.modified_count > 0
    
    @staticmethod
    async def revoke_all_user_sessions(user_id: str) -> int:
        """Revoke all sessions for a user"""
        collection = get_sessions_collection()
        result = await collection.update_many(
            {"user_id": user_id, "is_active": True},
            {"$set": {"is_active": False, "revoked_at": datetime.utcnow()}}
        )
        return result.modified_count
    
    @staticmethod
    async def validate_session(jti: str) -> bool:
        """Check if a session is still valid"""
        collection = get_sessions_collection()
        session = await collection.find_one({
            "refresh_token_jti": jti,
            "is_active": True,
            "expires_at": {"$gt": datetime.utcnow()}
        })
        return session is not None
    
    @staticmethod
    async def get_user_by_id(user_id: str) -> Optional[UserInDB]:
        """Get user by ID"""
        collection = get_users_collection()
        try:
            user_doc = await collection.find_one({"_id": ObjectId(user_id)})
            if user_doc:
                user_doc["_id"] = str(user_doc["_id"])
                return UserInDB(**user_doc)
        except:
            pass
        return None
    
    @staticmethod
    async def verify_email(token: str) -> Tuple[bool, str]:
        """Verify user email with token"""
        collection = get_users_collection()
        
        user_doc = await collection.find_one({
            "email_verification_token": token,
            "email_verification_expires": {"$gt": datetime.utcnow()}
        })
        
        if not user_doc:
            return False, "Invalid or expired verification token"
        
        await collection.update_one(
            {"_id": user_doc["_id"]},
            {
                "$set": {
                    "is_email_verified": True,
                    "email_verification_token": None,
                    "email_verification_expires": None,
                    "updated_at": datetime.utcnow()
                }
            }
        )
        
        return True, "Email verified successfully"
    
    @staticmethod
    def to_response(user: UserInDB) -> UserResponse:
        """Convert UserInDB to UserResponse"""
        return UserResponse(
            id=user.id,
            email=user.email,
            username=user.username,
            role=user.role,
            auth_provider=user.auth_provider,
            is_email_verified=user.is_email_verified,
            is_2fa_enabled=user.is_2fa_enabled,
            created_at=user.created_at,
            last_login=user.last_login
        )