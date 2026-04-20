"""
One-Time Password (OTP) implementation based on COMP3334 Tutorial.
Uses TOTP (Time-based OTP) with HMAC-SHA256.
"""

import pyotp
import qrcode
import io
import base64
import secrets
import hashlib


class OTPManager:
    """Manages TOTP-based OTP generation and verification."""
    
    @staticmethod
    def generate_secret():
        """
        Generate a new TOTP secret.
        
        Returns:
            Secret string (base32 encoded) for use with authenticator apps
        """
        return pyotp.random_base32()
    
    @staticmethod
    def get_authenticator(username, secret, issuer="SecureIM"):
        """
        Get TOTP object for user.
        
        Args:
            username: User's username
            secret: Base32 encoded secret
            issuer: Application name
        
        Returns:
            TOTP object
        """
        totp = pyotp.TOTP(secret, digest=hashlib.sha256)
        totp.issuer_name = issuer
        totp.name = username
        return totp
    
    @staticmethod
    def verify_otp(secret, otp_code):
        """
        Verify OTP code against secret.
        
        Args:
            secret: Base32 encoded secret
            otp_code: 6-digit code from authenticator
        
        Returns:
            True if valid, False otherwise
        """
        totp = pyotp.TOTP(secret, digest=hashlib.sha256)
        return totp.verify(otp_code, valid_window=1)
        
    @staticmethod
    def get_qr_code_data_uri(username, secret, issuer="SecureIM"):
        """
        Generate QR code for OTP setup.
        
        Args:
            username: User's username
            secret: Base32 encoded secret
            issuer: Application name
        
        Returns:
            Data URI string for embedding in HTML
        """
        totp = pyotp.TOTP(secret, digest=hashlib.sha256)
        uri = totp.provisioning_uri(name=username, issuer_name=issuer)

        qr = qrcode.QRCode(version=1, box_size=10, border=2)
        qr.add_data(uri)
        qr.make(fit=True)

        img = qr.make_image(fill_color="black", back_color="white")
        img_buffer = io.BytesIO()
        img.save(img_buffer, format='PNG')
        img_buffer.seek(0)

        img_base64 = base64.b64encode(img_buffer.getvalue()).decode()
        return f"data:image/png;base64,{img_base64}"
    
    @staticmethod
    def generate_backup_codes(count=10):
        """
        Generate backup codes for account recovery.
        
        Args:
            count: Number of backup codes to generate
        
        Returns:
            List of backup codes
        """
        return [secrets.token_hex(4).upper() for _ in range(count)]
    
    @staticmethod
    def verify_backup_code(backup_code, stored_codes):
        """
        Verify and consume a backup code.
        
        Args:
            backup_code: Code to verify
            stored_codes: List of stored backup codes
        
        Returns:
            True if valid, False otherwise (and removes from list if valid)
        """
        if backup_code in stored_codes:
            stored_codes.remove(backup_code)
            return True
        return False
