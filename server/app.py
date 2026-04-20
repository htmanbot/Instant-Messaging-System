"""
Main Flask server for secure messaging system.
Implements REST API for E2EE messaging.
"""

import os
import json
import re
from flask import Flask, request, jsonify
from flask_cors import CORS
from functools import wraps
from datetime import datetime, timedelta
from dotenv import load_dotenv
import base64
from pymongo.errors import DuplicateKeyError
import time

# Add parent directory to path for imports
import sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from server.database import Database
from shared.timezone_utils import get_hkt_naive
from shared.crypto import Hashing, RSAEncryption, SecureRandom
from shared.otp import OTPManager
from shared.protocol import E2EEProtocol

# Load environment variables
load_dotenv()
DB_CONNECTION = os.getenv("CONNECTION_STR")

# Initialize app
app = Flask(__name__)
CORS(app)
db = Database(DB_CONNECTION)

# SECURITY FIX #7: OTP brute force throttling
# In-memory tracking of failed OTP attempts (in production, use Redis)
_otp_attempts = {}  # {username: (count, last_attempt_time)}
_OTP_MAX_ATTEMPTS = 5  # Max attempts before lockout
_OTP_LOCKOUT_MINUTES = 15  # Lockout duration

# SECURITY FIX #11: LOGIN BRUTE FORCE RATE LIMITING
# Track failed login attempts (password + OTP combined)
_login_attempts = {}  # {username: (count, last_attempt_time)}
_LOGIN_MAX_ATTEMPTS = 5  # Max failed attempts before lockout
_LOGIN_LOCKOUT_MINUTES = 15  # Lockout duration in minutes


def token_required(f):
    """Decorator for endpoints requiring authentication."""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        token = request.headers.get("Authorization")
        if not token:
            return jsonify({"error": "Missing authorization token"}), 401
        
        # Remove "Bearer " prefix if present
        if token.startswith("Bearer "):
            token = token[7:]
        
        session = db.get_session(token)
        if not session:
            return jsonify({"error": "Invalid or expired token"}), 401
        
        request.username = session["username"]
        request.token = token
        return f(*args, **kwargs)
    
    return decorated_function


# SECURITY FIX #7: OTP throttling helper functions
def check_otp_throttle(username):
    """Check if user is throttled for OTP attempts."""
    if username not in _otp_attempts:
        return False  # Not throttled
    
    count, last_attempt = _otp_attempts[username]
    current_time = time.time()
    
    # Reset if lockout period has passed
    if current_time - last_attempt > _OTP_LOCKOUT_MINUTES * 60:
        del _otp_attempts[username]
        return False
    
    return count >= _OTP_MAX_ATTEMPTS

def record_otp_attempt(username, success):
    """Record an OTP attempt for throttling."""
    current_time = time.time()
    
    if success:
        # Clear attempts on success
        if username in _otp_attempts:
            del _otp_attempts[username]
    else:
        # Increment failure count
        if username not in _otp_attempts:
            _otp_attempts[username] = (1, current_time)
        else:
            count, _ = _otp_attempts[username]
            _otp_attempts[username] = (count + 1, current_time)


# SECURITY FIX #11: LOGIN RATE LIMITING HELPERS
def check_login_throttle(username):
    """Check if user is throttled for login attempts."""
    if username not in _login_attempts:
        return False  # Not throttled
    
    count, last_attempt = _login_attempts[username]
    current_time = time.time()
    
    # Reset if lockout period has passed
    if current_time - last_attempt > _LOGIN_LOCKOUT_MINUTES * 60:
        del _login_attempts[username]
        return False
    
    return count >= _LOGIN_MAX_ATTEMPTS

def record_login_attempt(username, success):
    """Record a login attempt for rate limiting."""
    current_time = time.time()
    
    if success:
        # Clear attempts on success
        if username in _login_attempts:
            del _login_attempts[username]
    else:
        # Increment failure count
        if username not in _login_attempts:
            _login_attempts[username] = (1, current_time)
        else:
            count, _ = _login_attempts[username]
            _login_attempts[username] = (count + 1, current_time)

def get_remaining_lockout_time(username):
    """Get remaining lockout time in seconds."""
    if username not in _login_attempts:
        return 0
    
    count, last_attempt = _login_attempts[username]
    current_time = time.time()
    elapsed = current_time - last_attempt
    remaining = (_LOGIN_LOCKOUT_MINUTES * 60) - elapsed
    
    return max(0, int(remaining))


# ============== AUTHENTICATION ENDPOINTS ==============

@app.route("/api/auth/register", methods=["POST"])
def register():
    """Register a new user with password and OTP."""
    try:
        data = request.get_json()
        username = data.get("username", "").strip()
        email = data.get("email", "").strip()
        password = data.get("password", "")
        
        # Validate input
        if not username or not email or not password:
            return jsonify({"error": "Missing required fields"}), 400
        
        # SECURITY: Validate username format (alphanumeric, underscore, hyphen only)
        if not re.match(r'^[a-zA-Z0-9_-]{3,64}$', username):
            return jsonify({"error": "Username must be 3-64 characters, alphanumeric, underscore, or hyphen only"}), 400
        
        # SECURITY: Reject obvious SQL injection patterns in username
        # Only check for quotes and common SQL keywords with space or separator
        if any(char in username for char in ["'", '"', ";"]):
            return jsonify({"error": "Username contains invalid characters"}), 400
        
        if len(password) < 8:
            return jsonify({"error": "Password too weak (min 8 chars)"}), 400
        
        # Validate email format (strict RFC 5322 regex)
        email_pattern = r'^[a-zA-Z0-9.!#$%&\'*+/=?^_`{|}~-]+@[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$'
        if not re.match(email_pattern, email):
            return jsonify({"error": "Invalid email format"}), 400
        
        # Check if user exists
        if db.get_user(username) or db.get_user_by_email(email):
            return jsonify({"error": "User already exists"}), 400
        
        # Hash password
        password_hash, password_salt = Hashing.hash_password(password)
        
        # Generate OTP secret
        otp_secret = OTPManager.generate_secret()
        
        # Generate RSA keypair for user
        private_key, public_key = RSAEncryption.generate_keypair(2048)
        public_key_pem = RSAEncryption.serialize_public_key(public_key).decode()
        
        # Compute fingerprint from public key
        public_key_bytes = public_key_pem.encode()
        fingerprint = Hashing.sha256_hex(public_key_bytes)
        
        # Store public key, keep private key for client
        try:
            db.create_user(username, email, password_hash, password_salt, otp_secret, public_key_pem)
        except DuplicateKeyError as e:
            # Handle race condition where another request created same username or email
            error_msg = str(e)
            if "email" in error_msg:
                return jsonify({"error": "Email already registered"}), 400
            elif "username" in error_msg:
                return jsonify({"error": "Username already taken"}), 400
            else:
                return jsonify({"error": "User already exists"}), 400
        
        # Store fingerprint in database
        db.upsert_fingerprint(username, fingerprint)
        
        # Generate QR code for OTP setup
        qr_data_uri = OTPManager.get_qr_code_data_uri(username, otp_secret)
        
        # Generate backup codes
        backup_codes = OTPManager.generate_backup_codes(10)
        db.users.update_one({"username": username}, {"$set": {"otp_backup_codes": backup_codes}})
        
        # Serialize private key for client
        private_key_pem = RSAEncryption.serialize_private_key(private_key).decode()
        
        return jsonify({
            "success": True,
            "message": "User registered successfully",
            "username": username,
            "otp_secret": otp_secret,
            "qr_code": qr_data_uri,
            "backup_codes": backup_codes,
            "private_key_pem": private_key_pem,
        }), 201
    
    except Exception as e:
        print(f"Registration error: {e}")
        return jsonify({"error": str(e)}), 500


@app.route("/api/auth/login", methods=["POST"])
def login():
    """Login with username/email, password, and OTP."""
    try:
        data = request.get_json()
        username_or_email = data.get("username_or_email", data.get("username", "")).strip()
        password = data.get("password", "")
        otp_code = data.get("otp_code", "").strip()
        
        if not username_or_email or not password or not otp_code:
            return jsonify({"error": "Missing required fields: username, password, and otp_code"}), 400
        
        # Find user
        user = db.get_user(username_or_email)
        if not user:
            user = db.get_user_by_email(username_or_email)
        
        if not user:
            return jsonify({"error": "Invalid credentials"}), 401
        
        # SECURITY FIX #11: Check for login brute force throttling
        if check_login_throttle(user["username"]):
            remaining_time = get_remaining_lockout_time(user["username"])
            return jsonify({
                "error": f"Too many failed login attempts. Try again in {remaining_time} seconds."
            }), 429  # HTTP 429 Too Many Requests
        
        # Verify password
        if not Hashing.verify_password(password, user["password_hash"], user["password_salt"]):
            # SECURITY FIX #11: Record failed login attempt
            record_login_attempt(user["username"], False)
            return jsonify({"error": "Invalid credentials"}), 401
        
        # SECURITY FIX #7: Check for OTP brute force throttling
        if check_otp_throttle(user["username"]):
            remaining_time = int(_OTP_LOCKOUT_MINUTES * 60 - 
                            (time.time() - _otp_attempts[user["username"]][1]))
            return jsonify({
                "error": f"Too many failed OTP attempts. Try again in {remaining_time} seconds."
            }), 429

        # Verify OTP
        otp_valid = OTPManager.verify_otp(user["otp_secret"], otp_code)

        # If OTP invalid, try backup code
        if not otp_valid:
            if OTPManager.verify_backup_code(otp_code, user["otp_backup_codes"]):
                db.users.update_one(
                    {"username": user["username"]},
                    {"$set": {"otp_backup_codes": user["otp_backup_codes"]}}
                )
                otp_valid = True

        if not otp_valid:
            record_otp_attempt(user["username"], False)
            record_login_attempt(user["username"], False)
            return jsonify({"error": "Invalid OTP"}), 401

        record_otp_attempt(user["username"], True)
                
        # SECURITY FIX #11: Clear throttle on successful login
        record_login_attempt(user["username"], True)
        
        # Create session token
        token = SecureRandom.random_hex(32)
        db.create_session(user["username"], token)
        db.update_user_last_login(user["username"])
        
        return jsonify({
            "success": True,
            "message": "Login successful",
            "token": token,
            "username": user["username"],
            "public_key_pem": user["public_key_pem"],
        }), 200
    
    except Exception as e:
        print(f"Login error: {e}")
        return jsonify({"error": str(e)}), 500
        

@app.route("/api/auth/logout", methods=["POST"])
@token_required
def logout():
    """Logout and invalidate session."""
    try:
        db.delete_session(request.token)
        return jsonify({"success": True, "message": "Logged out"}), 200
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ============== PUBLIC KEY MANAGEMENT ==============

@app.route("/api/users/<username>/public-key", methods=["GET"])
def get_public_key(username):
    """Get user's public key."""
    try:
        user = db.get_user(username)
        if not user:
            return jsonify({"error": "User not found"}), 404
        
        return jsonify({
            "username": username,
            "public_key_pem": user["public_key_pem"],
        }), 200
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/users/<username>/fingerprint", methods=["GET"])
def get_fingerprint(username):
    """Get user's key fingerprint."""
    try:
        fingerprint = db.get_fingerprint(username)
        if not fingerprint:
            return jsonify({"error": "Fingerprint not found"}), 404
        
        return jsonify({
            "username": username,
            "fingerprint": fingerprint["fingerprint"],
            "verified": False
        }), 200
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/users/fingerprint", methods=["POST"])
@token_required
def update_fingerprint():
    """Update/create key fingerprint."""
    try:
        data = request.get_json()
        fingerprint = data.get("fingerprint", "")
        
        if not fingerprint:
            return jsonify({"error": "Missing fingerprint"}), 400
        
        db.upsert_fingerprint(request.username, fingerprint)
        
        return jsonify({
            "success": True,
            "message": "Fingerprint updated",
        }), 200
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/users/fingerprint/verify", methods=["POST"])
@token_required
def verify_fingerprint():
    """Mark a contact's fingerprint as verified (not own fingerprint)."""
    try:
        data = request.get_json()
        contact_username = data.get("contact_username", "").strip()

        if not contact_username:
            return jsonify({"error": "Missing contact_username to verify"}), 400

        if contact_username == request.username:
            return jsonify({"error": "Cannot verify your own fingerprint"}), 400

        contact = db.get_user(contact_username)
        if not contact:
            return jsonify({"error": "Contact not found"}), 404

        contact_fp = db.get_fingerprint(contact_username)
        if not contact_fp:
            return jsonify({"error": "Fingerprint not found"}), 404

        db.verify_contact_fingerprint(
            request.username,
            contact_username,
            contact_fp["fingerprint"]
        )

        return jsonify({
            "success": True,
            "message": f"Fingerprint for {contact_username} marked as verified"
        }), 200
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ============== FRIEND REQUESTS ==============

@app.route("/api/friends/request", methods=["POST"])
@token_required
def send_friend_request():
    """Send friend request (supports both username and email)."""
    try:
        data = request.get_json()
        to_user_or_email = data.get("to_user", data.get("email", "")).strip()
        use_email = data.get("use_email", False)
        
        if not to_user_or_email:
            return jsonify({"error": "Missing recipient (username or email)"}), 400
        
        if to_user_or_email == request.username:
            return jsonify({"error": "Cannot add yourself"}), 400
        
        # SECURITY FIX #4: Support email-based friend requests
        user_obj = None
        if use_email:
            # If use_email is True, try email first
            user_obj = db.get_user_by_email(to_user_or_email)
            if not user_obj:
                user_obj = db.get_user(to_user_or_email)  # Fallback to username
        else:
            # Default: try username first, then email
            user_obj = db.get_user(to_user_or_email)
            if not user_obj:
                user_obj = db.get_user_by_email(to_user_or_email)
        
        if not user_obj:
            return jsonify({"error": "User not found"}), 404
        
        to_user = user_obj["username"]
        
        if db.is_blocked(to_user, request.username):
            return jsonify({"error": "You are blocked by this user"}), 403
        
        success = db.send_friend_request(request.username, to_user)
        
        if success:
            return jsonify({"success": True, "message": "Friend request sent"}), 201
        else:
            return jsonify({"error": "Request already exists or users are friends"}), 409
    
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/friends/requests", methods=["GET"])
@token_required
def get_friend_requests():
    """Get pending friend requests."""
    try:
        pending = db.get_pending_friend_requests(request.username)
        sent = db.get_sent_friend_requests(request.username)
        
        return jsonify({
            "received": [{"from_user": r["from_user"], "created_at": r["created_at"].isoformat()} for r in pending],
            "sent": [{"to_user": r["to_user"], "created_at": r["created_at"].isoformat()} for r in sent],
        }), 200
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/friends/request/<from_user>/accept", methods=["POST"])
@token_required
def accept_friend_request(from_user):
    """Accept friend request."""
    try:
        success = db.accept_friend_request(from_user, request.username)
        if success:
            return jsonify({"success": True, "message": "Friend request accepted"}), 200
        else:
            return jsonify({"error": "Request not found"}), 404
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/friends/request/<from_user>/decline", methods=["POST"])
@token_required
def decline_friend_request(from_user):
    """Decline friend request."""
    try:
        success = db.decline_friend_request(from_user, request.username)
        if success:
            return jsonify({"success": True, "message": "Friend request declined"}), 200
        else:
            return jsonify({"error": "Request not found"}), 404
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/friends/request/<to_user>/cancel", methods=["POST"])
@token_required
def cancel_friend_request(to_user):
    """Cancel a sent friend request."""
    try:
        success = db.cancel_friend_request(request.username, to_user)
        if success:
            return jsonify({"success": True, "message": "Friend request cancelled"}), 200
        else:
            return jsonify({"error": "Request not found"}), 404
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/friends", methods=["GET"])
@token_required
def get_friends():
    """Get friend list."""
    try:
        friends = db.get_friend_list(request.username)
        return jsonify({"friends": friends}), 200
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/friends/<friend_username>/remove", methods=["POST"])
@token_required
def remove_friend(friend_username):
    """Remove a friend."""
    try:
        if friend_username == request.username:
            return jsonify({"error": "Cannot remove yourself"}), 400
        
        if not db.get_user(friend_username):
            return jsonify({"error": "User not found"}), 404
        
        success = db.remove_friend(request.username, friend_username)
        if success:
            return jsonify({"success": True, "message": "Friend removed"}), 200
        else:
            return jsonify({"error": "Friend relationship not found"}), 404
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/friends/blocked-list", methods=["GET"])
@token_required
def get_blocked_list():
    """Get list of blocked users."""
    try:
        blocked_users = db.get_blocked_users(request.username)
        return jsonify({
            "success": True,
            "blocked_users": blocked_users
        }), 200
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/friends/<username>/block", methods=["POST"])
@token_required
def block_user(username):
    """Block/unblock a user (toggle)."""
    try:
        if username == request.username:
            return jsonify({"error": "Cannot block yourself"}), 400
        
        if not db.get_user(username):
            return jsonify({"error": "User not found"}), 404
        
        # Check if already blocked
        user = db.get_user(request.username)
        if user and "blocked_users" in user and username in user["blocked_users"]:
            # Unblock
            db.unblock_user(request.username, username)
            return jsonify({"success": True, "message": "User unblocked"}), 200
        else:
            # Block
            db.block_user(request.username, username)
            return jsonify({"success": True, "message": "User blocked"}), 200
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/blocked_users/block", methods=["POST"])
@token_required
def block_user_alt():
    """Block/unblock a user - alternative endpoint with proper auth codes."""
    try:
        data = request.get_json()
        user_to_block = data.get("user_to_block", "").strip()
        
        # Validate input
        if not user_to_block:
            return jsonify({"error": "Missing user_to_block field"}), 400
        
        if user_to_block == request.username:
            return jsonify({"error": "Cannot block yourself"}), 400
        
        # Check if target user exists
        target_user = db.get_user(user_to_block)
        if not target_user:
            return jsonify({"error": "User not found"}), 404
        
        # Check if already blocked
        user = db.get_user(request.username)
        if user and "blocked_users" in user and user_to_block in user["blocked_users"]:
            # Unblock
            db.unblock_user(request.username, user_to_block)
            return jsonify({"success": True, "message": "User unblocked"}), 200
        else:
            # Block
            db.block_user(request.username, user_to_block)
            return jsonify({"success": True, "message": "User blocked"}), 200
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/friends/<username>/unblock", methods=["POST"])
@token_required
def unblock_user(username):
    """Unblock a user."""
    try:
        if not db.get_user(username):
            return jsonify({"error": "User not found"}), 404
        
        db.unblock_user(request.username, username)
        return jsonify({"success": True, "message": "User unblocked"}), 200
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/messages/session-init", methods=["POST"])
@token_required
def session_init():
    """Initiate E2EE session - store encrypted ephemeral key from client."""
    try:
        data = request.get_json()
        to_user = data.get("to_user", "").strip()
        
        if not to_user:
            return jsonify({"error": "Missing recipient"}), 400
        
        if not db.get_user(to_user):
            return jsonify({"error": "User not found"}), 404
        
        if db.is_blocked(to_user, request.username):
            return jsonify({"error": "You are blocked"}), 403
        
        # Client sends pre-computed session message with encrypted ephemeral key
        # If client provides it, use it. Otherwise create new one server-side
        if "session_id" in data and "ephemeral_key_encrypted" in data:
            # Use client's encrypted ephemeral key
            session_msg = {
                "session_id": data["session_id"],
                "ephemeral_key_encrypted": data["ephemeral_key_encrypted"],
                "from_user": request.username,
                "to_user": to_user
            }
        else:
            # Fallback: create new session (for backwards compatibility)
            session_msg = E2EEProtocol.create_session_initiation(request.username, to_user, db.get_user(to_user)["public_key_pem"])
        
        # Store on server for recipient to retrieve
        db.store_e2ee_session_init(request.username, to_user, session_msg)
        print(f"Stored E2EE session from {request.username} to {to_user}")
        
        return jsonify(session_msg), 200
    
    except Exception as e:
        print(f"Session init error: {e}")
        return jsonify({"error": str(e)}), 500


@app.route("/api/e2ee/session/retrieve/<from_user>", methods=["GET"])
@token_required
def retrieve_e2ee_session(from_user):
    """Retrieve pending session initiation with encrypted ephemeral key."""
    try:
        # Current user is the recipient
        to_user = request.username
        
        session_init = db.get_e2ee_session_init(from_user, to_user)
        if not session_init:
            return jsonify({"error": "No pending session"}), 404

        print(f"Retrieved E2EE session from {from_user} to {to_user}")

        response_data = {
            "session_id": session_init["session_id"],
            "ephemeral_key_encrypted": session_init["ephemeral_key_encrypted"],
            "from_user": session_init["from_user"]
        }

        db.delete_e2ee_session_init(from_user, to_user)

        return jsonify(response_data), 200
    
    except Exception as e:
        print(f"Retrieve session error: {e}")
        return jsonify({"error": str(e)}), 500


# Alias for E2EE session endpoint (RESTful naming)
@app.route("/api/e2ee/session/initiate", methods=["POST"])
@token_required
def e2ee_session_initiate():
    """Initiate E2EE session (alias for /api/messages/session-init)."""
    try:
        data = request.get_json()
        to_user = data.get("to_user", "").strip()
        
        if not to_user:
            return jsonify({"error": "Missing recipient"}), 400
        
        if not db.get_user(to_user):
            return jsonify({"error": "User not found"}), 404
        
        if db.is_blocked(to_user, request.username):
            return jsonify({"error": "You are blocked"}), 403
        
        # Create session message with encrypted ephemeral key
        session_msg = E2EEProtocol.create_session_initiation(request.username, to_user, db.get_user(to_user)["public_key_pem"])
        
        # Store on server for recipient to retrieve
        db.store_e2ee_session_init(request.username, to_user, session_msg)
        
        return jsonify(session_msg), 200
    
    except Exception as e:
        print(f"E2EE session init error: {e}")
        return jsonify({"error": str(e)}), 500


@app.route("/api/messages/send", methods=["POST"])
@token_required
def send_message():
    """Send encrypted message."""
    try:
        data = request.get_json()
        to_user = data.get("to_user", "").strip()
        ciphertext = data.get("ciphertext", "")
        iv = data.get("iv", "")
        tag = data.get("tag", "")
        counter = data.get("counter", 0)
        ttl = data.get("ttl")
        timestamp = data.get("timestamp")  # Include the original timestamp from encryption
        message_hash = data.get("message_hash")
        
        print(f"Received timestamp from client: {timestamp}")
        
        if not all([to_user, ciphertext, iv, tag, message_hash]):
            return jsonify({"error": "Missing required fields"}), 400
        
        if db.is_blocked(to_user, request.username):
            return jsonify({"error": "You are blocked"}), 403
        
        # ANTI-SPAM: Only friends can message each other
        if not db.are_friends(request.username, to_user):
            return jsonify({"error": "Can only message friends. Send a friend request first."}), 403
        
        # REPLAY PROTECTION: Counter must be strictly increasing
        last_counter = db.get_last_message_counter(request.username, to_user)
        if counter <= last_counter:
            return jsonify({
                "error": f"Invalid message counter. Expected > {last_counter}, got {counter}. Replay detected!",
                "last_counter": last_counter,
                "received_counter": counter
            }), 400
        
        # DUPLICATE MESSAGE PROTECTION: Check for 4th consecutive identical plaintext message
        if db.check_consecutive_duplicate_messages(request.username, to_user, message_hash):
            return jsonify({
                "error": "Message rejected: Too many identical messages",
                "reason": "You have sent 3 identical messages. To prevent spam, the server blocks further identical messages. Please modify your message content.",
                "code": "DUPLICATE_MESSAGE_BLOCKED"
            }), 429  # 429 Too Many Requests
        
        # Store message with the original encryption timestamp
        message_id = db.store_message(request.username, to_user, ciphertext, iv, tag, counter, ttl, timestamp, message_hash)
        
        # Create or update conversation
        db.create_or_update_conversation(request.username, to_user)
        
        # Update message counter for the sender (for replay protection tracking)
        db.update_message_counter(request.username, to_user, request.username, increment=1)
        
        return jsonify({
            "success": True,
            "message_id": message_id,
            "status": "sent",
        }), 201
    
    except Exception as e:
        print(f"Send message error: {e}")
        return jsonify({"error": str(e)}), 500


@app.route("/api/messages/offline", methods=["GET"])
@token_required
def get_offline_messages():
    """Get offline messages for user with pagination."""
    try:
        # Get pagination parameters from query string
        limit = request.args.get("limit", 50, type=int)
        skip = request.args.get("skip", 0, type=int)
        
        # Get total count of offline messages
        now = get_hkt_naive()
        total_count = db.messages.count_documents({
            "to_user": request.username,
            "status": "sent",
            "expires_at": {"$gt": now}
        })
        
        # Get paginated offline messages
        messages_cursor = db.messages.find({
            "to_user": request.username,
            "status": "sent",
            "expires_at": {"$gt": now}
        }).sort("created_at", 1).skip(skip).limit(limit)
        
        result = []
        for msg in messages_cursor:
            stored_timestamp = msg.get("timestamp", msg["created_at"].isoformat())
            print(f"Message timestamp stored in DB: {stored_timestamp}")
            result.append({
                "message_id": str(msg["_id"]),
                "from_user": msg["from_user"],
                "to_user": msg["to_user"],
                "ciphertext": msg["ciphertext"],
                "iv": msg["iv"],
                "tag": msg["tag"],
                "counter": msg["message_counter"],
                "ttl": msg.get("ttl_seconds"),  # Return the actual TTL value stored, not None!
                "timestamp": stored_timestamp,
            })
        
        # DO NOT mark as delivered here!
        # Client will mark as delivered only after successful decryption
        # Client will mark as failed if decryption fails (MITM detection)
        
        return jsonify({
            "messages": result,
            "count": len(result),
            "total_count": total_count,
            "limit": limit,
            "skip": skip,
            "has_more": (skip + len(result)) < total_count
        }), 200
    
    except Exception as e:
        print(f"Get offline messages error: {e}")
        return jsonify({"error": str(e)}), 500


@app.route("/api/messages/<from_user>/history", methods=["GET"])
@token_required
def get_message_history(from_user):
    """Get message history with a user."""
    try:
        limit = request.args.get("limit", 50, type=int)
        skip = request.args.get("skip", 0, type=int)
        
        messages = db.get_conversation_messages(request.username, from_user, limit, skip)
        
        result = []
        for msg in messages:
            result.append({
                "message_id": str(msg["_id"]),
                "from_user": msg["from_user"],
                "to_user": msg["to_user"],
                "ciphertext": msg["ciphertext"],
                "iv": msg["iv"],
                "tag": msg["tag"],
                "counter": msg["message_counter"],
                "ttl": msg.get("ttl_seconds"),
                "status": msg["status"],
                "timestamp": msg["created_at"].isoformat(),
            })
        
        return jsonify({"messages": result}), 200
    
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# Alias for message history (simpler endpoint name)
@app.route("/api/messages/<from_user>", methods=["GET"])
@token_required
def get_messages_from_user(from_user):
    """Get messages from a specific user (alias for /api/messages/<from_user>/history)."""
    try:
        limit = request.args.get("limit", 50, type=int)
        skip = request.args.get("skip", 0, type=int)
        
        messages = db.get_conversation_messages(request.username, from_user, limit, skip)
        
        result = []
        for msg in messages:
            result.append({
                "message_id": str(msg["_id"]),
                "from_user": msg["from_user"],
                "to_user": msg["to_user"],
                "ciphertext": msg["ciphertext"],
                "iv": msg["iv"],
                "tag": msg["tag"],
                "counter": msg["message_counter"],
                "ttl": msg.get("ttl_seconds"),
                "status": msg["status"],
                "timestamp": msg["created_at"].isoformat(),
            })
        
        return jsonify({"messages": result}), 200
    
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# Mark specific message as delivered (called after successful decryption)
@app.route("/api/messages/<message_id>/mark-delivered", methods=["POST"])
@token_required
def mark_message_delivered(message_id):
    """Mark specific message as delivered - called by client after successful decryption."""
    try:
        success = db.mark_message_delivered_for_user(message_id, request.username)
        if not success:
            return jsonify({"error": "Message not found or not authorized"}), 404

        return jsonify({
            "success": True,
            "message_id": message_id,
            "status": "delivered"
        }), 200
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# Mark specific message as failed (called when decryption fails)
@app.route("/api/messages/<message_id>/mark-failed", methods=["POST"])
@token_required
def mark_message_failed(message_id):
    """Mark message as failed - called by client when decryption fails (tampering/MITM detected)."""
    try:
        success = db.mark_message_failed_for_user(message_id, request.username)
        if not success:
            return jsonify({"error": "Message not found or not authorized"}), 404

        return jsonify({
            "success": True,
            "message_id": message_id,
            "status": "failed",
            "reason": "Client failed to decrypt - possible tampering or MITM attack"
        }), 200
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# Legacy endpoint: Mark all messages from user as delivered
@app.route("/api/messages/<from_user>/mark-all-delivered", methods=["POST"])
@token_required
def mark_messages_delivered(from_user):
    """Mark all messages from a user as delivered (legacy endpoint)."""
    try:
        messages = db.get_conversation_messages(request.username, from_user, limit=1000)
        count = 0
        for msg in messages:
            db.mark_message_delivered(str(msg["_id"]))
            count += 1
        
        return jsonify({"success": True, "marked_delivered": count}), 200
    
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/messages/<from_user>/mark-delivered", methods=["POST"])
@token_required
def mark_messages_delivered_old(from_user):
    """Mark all messages from a user as delivered (backward compatibility)."""
    # Redirect to new endpoint
    return mark_messages_delivered(from_user)


@app.route("/api/conversations", methods=["GET"])
@token_required
def get_conversations():
    """Get conversation list with unread counts."""
    try:
        conversations = db.get_conversations_list(request.username)
        unread = db.get_all_unread_counts(request.username)
        
        result = []
        for conv in conversations:
            other_user = conv["participants"][0] if conv["participants"][1] == request.username else conv["participants"][1]
            result.append({
                "other_user": other_user,
                "last_message_at": conv["last_message_at"].isoformat(),
                "unread_count": unread.get(other_user, 0),
                "message_counters": conv.get("message_counters", {}),
                "public_key_hash": conv.get("public_key_hash", ""),
            })
        
        return jsonify({"conversations": result}), 200
    
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ============== HEALTH CHECK ==============

@app.route("/api/health", methods=["GET"])
def health_check():
    """Health check endpoint."""
    return jsonify({"status": "ok"}), 200


# ============== ERROR HANDLERS ==============

@app.errorhandler(404)
def not_found(error):
    return jsonify({"error": "Endpoint not found"}), 404


@app.errorhandler(500)
def internal_error(error):
    return jsonify({"error": "Internal server error"}), 500


if __name__ == "__main__":
    # Note: Use a production WSGI server in production (gunicorn, etc)
    app.run(host="127.0.0.1", port=5000, debug=False, ssl_context="adhoc")
