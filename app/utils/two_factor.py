import pyotp
import qrcode
import qrcode.image.svg
from io import BytesIO
import base64
import secrets
from typing import Tuple, List
from app.config import settings


def generate_totp_secret() -> str:
    """Generate a new TOTP secret key"""
    return pyotp.random_base32()


def get_totp_uri(secret: str, email: str) -> str:
    """Get the provisioning URI for authenticator apps"""
    totp = pyotp.TOTP(secret)
    return totp.provisioning_uri(name=email, issuer_name=settings.APP_NAME)


def generate_qr_code(uri: str) -> str:
    """Generate QR code as base64 encoded PNG"""
    qr = qrcode.QRCode(
        version=1,
        error_correction=qrcode.constants.ERROR_CORRECT_L,
        box_size=10,
        border=4,
    )
    qr.add_data(uri)
    qr.make(fit=True)
    
    img = qr.make_image(fill_color="black", back_color="white")
    
    buffer = BytesIO()
    img.save(buffer, format="PNG")
    buffer.seek(0)
    
    return base64.b64encode(buffer.getvalue()).decode()


def setup_2fa(email: str) -> Tuple[str, str, str]:
    """
    Set up 2FA for a user
    Returns: (secret, qr_code_base64, uri)
    """
    secret = generate_totp_secret()
    uri = get_totp_uri(secret, email)
    qr_code = generate_qr_code(uri)
    return secret, qr_code, uri


def verify_totp(secret: str, code: str) -> bool:
    """Verify a TOTP code"""
    totp = pyotp.TOTP(secret)
    return totp.verify(code, valid_window=1)  # Allow 30 sec window


def generate_backup_codes(count: int = 8) -> List[str]:
    """Generate backup codes for 2FA recovery"""
    codes = []
    for _ in range(count):
        # Generate 8-character alphanumeric codes
        code = secrets.token_hex(4).upper()
        codes.append(code)
    return codes


def verify_backup_code(code: str, stored_codes: List[str]) -> Tuple[bool, List[str]]:
    """
    Verify a backup code and return remaining codes
    Returns: (is_valid, remaining_codes)
    """
    code = code.upper().strip()
    if code in stored_codes:
        remaining = [c for c in stored_codes if c != code]
        return True, remaining
    return False, stored_codes