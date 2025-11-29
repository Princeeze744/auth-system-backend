from typing import Optional
from app.config import settings
import secrets
from datetime import datetime, timedelta


def generate_verification_token() -> str:
    """Generate a secure email verification token"""
    return secrets.token_urlsafe(32)


def get_token_expiry(hours: int = 24) -> datetime:
    """Get expiry datetime for tokens"""
    return datetime.utcnow() + timedelta(hours=hours)


async def send_verification_email(email: str, token: str) -> bool:
    """
    Send verification email
    In production, integrate with SendGrid, AWS SES, etc.
    For now, we'll print to console in development
    """
    verification_link = f"{settings.FRONTEND_URL}/verify-email?token={token}"
    
    if settings.APP_ENV == "development":
        print("\n" + "="*50)
        print("📧 EMAIL VERIFICATION (Dev Mode)")
        print("="*50)
        print(f"To: {email}")
        print(f"Link: {verification_link}")
        print("="*50 + "\n")
        return True
    
    # Production email sending would go here
    # Example with SMTP:
    # import smtplib
    # from email.mime.text import MIMEText
    # ...
    
    return True


async def send_password_reset_email(email: str, token: str) -> bool:
    """Send password reset email"""
    reset_link = f"{settings.FRONTEND_URL}/reset-password?token={token}"
    
    if settings.APP_ENV == "development":
        print("\n" + "="*50)
        print("🔑 PASSWORD RESET (Dev Mode)")
        print("="*50)
        print(f"To: {email}")
        print(f"Link: {reset_link}")
        print("="*50 + "\n")
        return True
    
    return True