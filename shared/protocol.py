"""
E2EE Protocol implementation for secure messaging.
Simple protocol based on public key cryptography and shared secrets.
"""

import json
import base64
from datetime import datetime, timedelta
from shared.crypto import SecureRandom, Hashing, RSAEncryption, AESEncryption


class E2EEProtocol:
    """
    Simplified E2EE protocol for 1:1 messaging.
    
    Flow:
    1. User A and B exchange public keys with server
    2. User A initiates session with B's public key, generates ephemeral key
    3. A encrypts ephemeral key with B's public key
    4. B receives ephemeral key and decrypts with private key
    5. Both derive shared secret from ephemeral key
    6. Use shared secret + message counter for AES-256-CBC encryption
    7. Include replay protection counter in authenticated metadata
    """
    
    @staticmethod
    def create_session_initiation(sender, recipient, recipient_public_key_pem, ephemeral_key=None):
        """
        Create session initiation message.
        
        Args:
            sender: Sender username
            recipient: Recipient username
            recipient_public_key_pem: Recipient's RSA public key in PEM format
            ephemeral_key: Optional custom ephemeral key
        
        Returns:
            {
                "type": "session_init",
                "sender": sender,
                "recipient": recipient,
                "ephemeral_key_encrypted": base64,
                "session_id": hex,
            }
        """
        if ephemeral_key is None:
            ephemeral_key = SecureRandom.random_bytes(32)
        
        # Encrypt ephemeral key with recipient's public key
        try:
            public_key = RSAEncryption.load_public_key(recipient_public_key_pem.encode())
            ephemeral_key_encrypted = RSAEncryption.encrypt(public_key, ephemeral_key)
        except Exception as e:
            raise ValueError(f"Failed to encrypt ephemeral key: {e}")
        
        # Create session ID from hashing sender+recipient
        session_id = Hashing.sha256_hex(f"{sender}:{recipient}:{SecureRandom.random_hex(16)}".encode())
        
        return {
            "type": "session_init",
            "sender": sender,
            "recipient": recipient,
            "ephemeral_key_encrypted": base64.b64encode(ephemeral_key_encrypted).decode(),
            "session_id": session_id,
        }
    
    @staticmethod
    def decrypt_session_initiation(session_init, private_key_pem, private_key_password=None):
        """
        Decrypt received session initiation.
        
        Args:
            session_init: Session initiation message dict
            private_key_pem: Recipient's RSA private key in PEM format
            private_key_password: Optional password for private key
        
        Returns:
            ephemeral_key bytes or None if decryption fails
        """
        try:
            private_key = RSAEncryption.load_private_key(
                private_key_pem.encode(),
                private_key_password.encode() if private_key_password else None
            )
            ephemeral_key_encrypted = base64.b64decode(session_init["ephemeral_key_encrypted"])
            ephemeral_key = RSAEncryption.decrypt(private_key, ephemeral_key_encrypted)
            return ephemeral_key
        except Exception as e:
            print(f"Session decryption failed: {e}")
            return None
    
    @staticmethod
    def derive_shared_secret(ephemeral_key, user1, user2):
        """
        Derive shared secret from ephemeral key and user info.
        
        Args:
            ephemeral_key: 32-byte ephemeral key
            user1: Username 1
            user2: Username 2
        
        Returns:
            32-byte shared secret for AES encryption
        """
        # KDF: HMAC-based key derivation
        u1, u2 = sorted([user1, user2])
        context = f"{u1}:{u2}".encode()
        shared_secret = Hashing.sha256(ephemeral_key + context)
        return shared_secret
    
    @staticmethod
    def encrypt_message(plaintext, shared_secret, sender, recipient, message_counter, ttl_seconds=None):
        """
        Encrypt message with AES-256-CBC and include replay protection.
        
        Args:
            plaintext: Message text (string)
            shared_secret: 32-byte shared secret
            sender: Sender username
            recipient: Recipient username
            message_counter: Counter for replay protection
            ttl_seconds: Time to live in seconds
        
        Returns:
            {
                "type": "message",
                "sender": sender,
                "recipient": recipient,
                "ciphertext": base64,
                "iv": base64,
                "tag": base64,
                "counter": int,
                "ttl": int or None,
                "timestamp": ISO datetime,
            }
        """
        if isinstance(plaintext, str):
            plaintext = plaintext.encode()
        
        # Create associated data for authentication
        timestamp = datetime.utcnow()
        associated_data = json.dumps({
            "sender": sender,
            "recipient": recipient,
            "counter": message_counter,
            "ttl": ttl_seconds,
            "timestamp": timestamp.isoformat(),
        }).encode()
        
        # Encrypt
        ciphertext, iv, tag = AESEncryption.encrypt(shared_secret, plaintext, associated_data)
        
        return {
            "type": "message",
            "sender": sender,
            "recipient": recipient,
            "ciphertext": base64.b64encode(ciphertext).decode(),
            "iv": base64.b64encode(iv).decode(),
            "tag": base64.b64encode(tag).decode(),
            "counter": message_counter,
            "ttl": ttl_seconds,
            "timestamp": timestamp.isoformat(),
        }
    
    @staticmethod
    def decrypt_message(message_dict, shared_secret, expected_sender, expected_recipient):
        """
        Decrypt and verify message.
        
        Args:
            message_dict: Encrypted message dict
            shared_secret: 32-byte shared secret
            expected_sender: Expected sender username
            expected_recipient: Expected recipient username
        
        Returns:
            (plaintext, metadata) tuple or (None, None) if verification fails
        """
        try:
            # Verify sender and recipient
            if message_dict["sender"] != expected_sender or message_dict["recipient"] != expected_recipient:
                print("Sender/recipient mismatch")
                return None, None
            
            # Recreate associated data for verification
            associated_data = json.dumps({
                "sender": message_dict["sender"],
                "recipient": message_dict["recipient"],
                "counter": message_dict["counter"],
                "ttl": message_dict.get("ttl"),
                "timestamp": message_dict["timestamp"],
            }).encode()
            
            # Decrypt and verify
            ciphertext = base64.b64decode(message_dict["ciphertext"])
            iv = base64.b64decode(message_dict["iv"])
            tag = base64.b64decode(message_dict["tag"])
            
            plaintext = AESEncryption.decrypt(shared_secret, ciphertext, iv, tag, associated_data)
            
            if plaintext is None:
                print("HMAC verification failed - message may be tampered or corrupted")
                return None, None
            
            metadata = {
                "counter": message_dict["counter"],
                "ttl": message_dict.get("ttl"),
                "timestamp": message_dict["timestamp"],
            }
            
            return plaintext.decode(), metadata
        
        except Exception as e:
            print(f"Message decryption failed: {e}")
            return None, None
