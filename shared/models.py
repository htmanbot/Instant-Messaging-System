"""
Database models for secure messaging system.
MongoDB document definitions.
"""

from datetime import datetime, timedelta
from enum import Enum
from shared.timezone_utils import get_hkt_naive


class MessageStatus(Enum):
    """Message delivery status."""
    SENT = "sent"
    DELIVERED = "delivered"
    FAILED = "failed"  # Failed to decrypt (tampering/MITM detected)
    EXPIRED = "expired"


class FriendRequestStatus(Enum):
    """Friend request status."""
    PENDING = "pending"
    ACCEPTED = "accepted"
    DECLINED = "declined"


# MongoDB Collections

class UserModel:
    """
    User document structure:
    {
        "_id": ObjectId,
        "username": str,
        "email": str,
        "password_hash": str,
        "password_salt": str,
        "otp_secret": str,  # Base32 encoded secret for TOTP
        "otp_backup_codes": [str],  # Backup codes for OTP
        "public_key_pem": str,  # RSA public key in PEM format
        "created_at": datetime,
        "last_login": datetime,
        "is_blocked_by": [str],  # List of usernames who blocked this user
        "blocked_users": [str],  # List of blocked usernames
    }
    """
    
    @staticmethod
    def create(username, email, password_hash, password_salt, otp_secret, public_key_pem):
        now = get_hkt_naive()  # Use HKT for all timestamps
        return {
            "username": username,
            "email": email,
            "password_hash": password_hash,
            "password_salt": password_salt,
            "otp_secret": otp_secret,
            "otp_backup_codes": [],
            "public_key_pem": public_key_pem,
            "created_at": now,
            "last_login": now,
            "is_blocked_by": [],
            "blocked_users": [],
        }


class SessionModel:
    """
    Session document structure:
    {
        "_id": ObjectId,
        "username": str,
        "token": str,  # Unique session token
        "created_at": datetime,
        "expires_at": datetime,
        "last_activity": datetime,
    }
    """
    
    @staticmethod
    def create(username, token, session_duration_hours=24):
        now = get_hkt_naive()  # Use HKT for all timestamps
        return {
            "username": username,
            "token": token,
            "created_at": now,
            "expires_at": now + timedelta(hours=session_duration_hours),
            "last_activity": now,
        }


class FriendRequestModel:
    """
    Friend request document structure:
    {
        "_id": ObjectId,
        "from_user": str,
        "to_user": str,
        "status": str,  # "pending", "accepted", "declined"
        "created_at": datetime,
        "updated_at": datetime,
    }
    """
    
    @staticmethod
    def create(from_user, to_user):
        now = get_hkt_naive()  # Use HKT for all timestamps
        return {
            "from_user": from_user,
            "to_user": to_user,
            "status": FriendRequestStatus.PENDING.value,
            "created_at": now,
            "updated_at": now,
        }


class MessageModel:
    """
    Message document structure:
    {
        "_id": ObjectId,
        "from_user": str,
        "to_user": str,
        "ciphertext": str,  # Base64 encoded
        "iv": str,  # Base64 encoded initialization vector
        "tag": str,  # Base64 encoded HMAC tag
        "message_counter": int,  # Replay protection counter
        "ttl_seconds": int or None,  # Time to live
        "status": str,  # "sent", "delivered", "expired"
        "created_at": datetime,
        "delivered_at": datetime or None,
        "expires_at": datetime,
    }
    """
    
    @staticmethod
    def create(from_user, to_user, ciphertext, iv, tag, message_counter, ttl_seconds=None, encrypted_timestamp=None, message_hash=None):
        now = get_hkt_naive()  # Use HKT for all timestamps
        expires_at = now + timedelta(seconds=ttl_seconds) if ttl_seconds else now + timedelta(days=30)
        
        # Use the encrypted timestamp if provided (for E2EE HMAC verification)
        # Otherwise use the current time in HKT
        message_timestamp = encrypted_timestamp if encrypted_timestamp else now.isoformat()
        print(f"encrypted_timestamp param: {encrypted_timestamp}")
        print(f"Using as message_timestamp (HKT): {message_timestamp}")
        
        return {
            "from_user": from_user,
            "to_user": to_user,
            "ciphertext": ciphertext,
            "iv": iv,
            "tag": tag,
            "message_counter": message_counter,
            "ttl_seconds": ttl_seconds,
            "status": MessageStatus.SENT.value,
            "timestamp": message_timestamp,  # Store the encrypted message timestamp
            "created_at": now,
            "delivered_at": None,
            "expires_at": expires_at,
            "message_hash": message_hash,
        }


class ConversationModel:
    """
    Conversation document (metadata per user pair):
    {
        "_id": ObjectId,
        "participants": [str, str],  # Two usernames
        "message_counters": {
            "username1": int,
            "username2": int,
        },
        "public_key_hash": str,  # SHA256 hash for key change detection
        "last_message_at": datetime,
        "created_at": datetime,
    }
    """
    
    @staticmethod
    def create(user1, user2, public_key_hash):
        now = get_hkt_naive()
        return {
            "participants": sorted([user1, user2]),
            "message_counters": {user1: 0, user2: 0},
            "public_key_hash": public_key_hash,
            "last_message_at": now,
            "created_at": now,
        }


class KeyFingerprint:
    """
    Key fingerprint record for UI display and verification:
    {
        "_id": ObjectId,
        "user": str,
        "fingerprint": str,  # SHA256 hash of public key
        "verified": bool,  # User marked as verified
        "created_at": datetime,
    }
    """
    
    @staticmethod
    def create(user, fingerprint):
        return {
            "user": user,
            "fingerprint": fingerprint,
            "verified": False,
            "created_at": datetime.utcnow(),
        }
