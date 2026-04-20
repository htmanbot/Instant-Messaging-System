"""
Cryptography utilities for secure messaging.
Based on COMP3334 Tutorial - implements secure primitives using well-reviewed libraries.
"""

import os
import hashlib
import hmac
import secrets
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.backends import default_backend


class AESEncryption:
    """AES-256-CBC encryption with HMAC authentication."""
    
    @staticmethod
    def generate_key():
        """Generate a secure 256-bit (32-byte) AES key."""
        return os.urandom(32)
    
    @staticmethod
    def generate_iv():
        """Generate a 128-bit (16-byte) initialization vector."""
        return os.urandom(16)
    
    @staticmethod
    def encrypt(key, plaintext, associated_data=b''):
        """
        Encrypt plaintext using AES-256-CBC with HMAC authentication.
        
        Args:
            key: 32-byte AES key
            plaintext: bytes to encrypt
            associated_data: Additional authenticated data
        
        Returns:
            (ciphertext, iv, tag) tuple
        """
        iv = AESEncryption.generate_iv()
        cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
        encryptor = cipher.encryptor()
        
        # Pad plaintext to 16-byte boundary (PKCS7)
        padding_len = 16 - (len(plaintext) % 16)
        plaintext_padded = plaintext + bytes([padding_len] * padding_len)
        
        ciphertext = encryptor.update(plaintext_padded) + encryptor.finalize()
        
        # Create HMAC for authentication (plaintext + IV + associated data)
        mac = hmac.digest(key, iv + ciphertext + associated_data, hashlib.sha256)
        
        return ciphertext, iv, mac
    
    @staticmethod
    def decrypt(key, ciphertext, iv, tag, associated_data=b''):
        """
        Decrypt ciphertext using AES-256-CBC with HMAC verification.
        
        Args:
            key: 32-byte AES key
            ciphertext: encrypted bytes
            iv: 16-byte initialization vector
            tag: HMAC tag for authentication
            associated_data: Additional authenticated data
        
        Returns:
            plaintext bytes or None if authentication fails
        """
        # Verify HMAC
        expected_mac = hmac.digest(key, iv + ciphertext + associated_data, hashlib.sha256)
        if not hmac.compare_digest(expected_mac, tag):
            return None
        
        cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
        decryptor = cipher.decryptor()
        plaintext_padded = decryptor.update(ciphertext) + decryptor.finalize()
        
        # Remove PKCS7 padding
        padding_len = plaintext_padded[-1]
        if padding_len > 16 or padding_len == 0:
            return None
        plaintext = plaintext_padded[:-padding_len]
        
        return plaintext


class RSAEncryption:
    """RSA encryption for key exchange (using OAEP padding)."""
    
    @staticmethod
    def generate_keypair(key_size=2048):
        """
        Generate RSA keypair.
        
        Args:
            key_size: RSA key size in bits (2048 or 4096)
        
        Returns:
            (private_key, public_key) tuple
        """
        private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=key_size,
            backend=default_backend()
        )
        public_key = private_key.public_key()
        return private_key, public_key
    
    @staticmethod
    def serialize_public_key(public_key):
        """Serialize public key to PEM format."""
        return public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
    
    @staticmethod
    def serialize_private_key(private_key, password=None):
        """Serialize private key to PEM format with optional encryption."""
        if password:
            encryption = serialization.BestAvailableEncryption(password)
        else:
            encryption = serialization.NoEncryption()
        
        return private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=encryption
        )
    
    @staticmethod
    def load_public_key(pem_data):
        """Load public key from PEM format."""
        return serialization.load_pem_public_key(pem_data, backend=default_backend())
    
    @staticmethod
    def load_private_key(pem_data, password=None):
        """Load private key from PEM format."""
        return serialization.load_pem_private_key(pem_data, password, backend=default_backend())
    
    @staticmethod
    def encrypt(public_key, plaintext):
        """Encrypt plaintext using RSA-OAEP with SHA-256."""
        ciphertext = public_key.encrypt(
            plaintext,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )
        return ciphertext
    
    @staticmethod
    def decrypt(private_key, ciphertext):
        """Decrypt ciphertext using RSA-OAEP with SHA-256."""
        plaintext = private_key.decrypt(
            ciphertext,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )
        return plaintext


class Hashing:
    """Hashing utilities for passwords and message integrity."""
    
    @staticmethod
    def hash_password(password, salt=None):
        """
        Hash password using PBKDF2 with SHA-256.
        
        Args:
            password: password string
            salt: optional salt (generated if not provided)
        
        Returns:
            (hash, salt) tuple in hex format
        """
        if isinstance(password, str):
            password = password.encode()
        
        if salt is None:
            salt = os.urandom(32)
        elif isinstance(salt, str):
            salt = bytes.fromhex(salt)
        
        # Use PBKDF2 with 100,000 iterations using built-in hashlib
        hash_obj = hashlib.pbkdf2_hmac('sha256', password, salt, 100000)
        
        return hash_obj.hex(), salt.hex()
    
    @staticmethod
    def verify_password(password, stored_hash, stored_salt):
        """Verify password against stored hash."""
        computed_hash, _ = Hashing.hash_password(password, stored_salt)
        return hmac.compare_digest(computed_hash, stored_hash)
    
    @staticmethod
    def sha256(data):
        """SHA-256 hash."""
        if isinstance(data, str):
            data = data.encode()
        return hashlib.sha256(data).digest()
    
    @staticmethod
    def sha256_hex(data):
        """SHA-256 hash in hex format."""
        if isinstance(data, str):
            data = data.encode()
        return hashlib.sha256(data).hexdigest()
    
    @staticmethod
    def pbkdf2_derive_key(password):
        """
        Derive a 32-byte encryption key from password using PBKDF2.
        Used for encrypting sensitive data at rest.
        
        Args:
            password: password string
        
        Returns:
            32-byte key suitable for AES-256
        """
        if isinstance(password, str):
            password = password.encode()
        # Fixed salt for consistent key derivation (OK for local encryption)
        fixed_salt = b"secure_im_local_encrypt"
        key = hashlib.pbkdf2_hmac('sha256', password, fixed_salt, 100000)[:32]
        return key


class SecureRandom:
    """Secure random number generation based on Tutorial."""
    
    @staticmethod
    def random_bytes(size):
        """Generate cryptographically secure random bytes."""
        return os.urandom(size)
    
    @staticmethod
    def random_hex(size):
        """Generate cryptographically secure random hex string."""
        return os.urandom(size).hex()
    
    @staticmethod
    def random_bits(k):
        """Generate k-bit random integer."""
        return secrets.randbits(k)
    
    @staticmethod
    def random_int(a, b):
        """Generate random integer between a and b (inclusive)."""
        return secrets.randbelow(b - a + 1) + a
    
    @staticmethod
    def random_choice(seq):
        """Choose a random item from sequence."""
        return secrets.choice(seq)
