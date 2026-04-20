"""
Secure messaging client CLI application.
"""

import os
import sys
import json
import base64
import time
from pathlib import Path
from datetime import datetime
import threading

# Add parent directory to path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from shared.timezone_utils import get_hkt_naive

from client.api_client import MessagingClient
from shared.crypto import Hashing, RSAEncryption, SecureRandom
from shared.otp import OTPManager
from shared.protocol import E2EEProtocol


# Global session locks for thread-safe file I/O (key: session filename)
_session_locks = {}
_locks_lock = threading.Lock()


def _get_session_lock(session_file):
    """Get or create a lock for a specific session file."""
    global _session_locks
    with _locks_lock:
        if session_file not in _session_locks:
            _session_locks[session_file] = threading.Lock()
        return _session_locks[session_file]


class SecureIMClient:
    """Secure instant messaging CLI client."""
    
    def __init__(self, server_url="https://localhost:5000"):
        """Initialize client."""
        self.api = MessagingClient(server_url)
        self.data_dir = Path.home() / ".secure_im"
        self.data_dir.mkdir(exist_ok=True)
        
        # Local state
        self.username = None
        self.private_key_pem = None
        self.private_key_password = None
        self.sessions = {}  # {(user1, user2): {"shared_secret": bytes, "counter": int}}
        self.key_fingerprints = {}  # {username: fingerprint_hash}
        self.session_locks = {}  # {session_file_path: threading.Lock()}
        
        # Setup session expiry callback
        self.api.on_session_expired = self._handle_session_expired
        
        self._load_local_state()
    
    def _handle_session_expired(self):
        """Handle session expiry - auto logout."""
        self.username = None
        self.private_key_pem = None
        self.private_key_password = None
        self.api.username = None
        self.api.token = None
        print("\n[!] Your session has expired. Please login again.")
    
    def _get_state_file(self, username=None):
        """Get the state file path for a user."""
        user = username or self.username
        if not user:
            return None
        return self.data_dir / f"{user}_state.json"
    
    def _load_local_state(self):
        """Load user's local state from disk.
        Try to load from username-specific file if username is set.
        """
        # Only load if we have a username
        if not self.username:
            return
        
        state_file = self._get_state_file()
        if state_file and state_file.exists():
            try:
                with open(state_file) as f:
                    state = json.load(f)
                    self.username = state.get("username")
                    self.key_fingerprints = state.get("key_fingerprints", {})
                    # SECURITY FIX #8: Decrypt private key/secrets before loading
                    private_key_pem_encrypted = state.get("private_key_pem")
                    if private_key_pem_encrypted and private_key_pem_encrypted.startswith("ENCRYPTED:"):
                        # Decrypt using password if available
                        if self.private_key_password:
                            try:
                                from shared.crypto import AESEncryption, Hashing
                                # Derive key from password
                                password_key = Hashing.pbkdf2_derive_key(self.private_key_password)
                                encrypted_data = base64.b64decode(private_key_pem_encrypted[10:])  # Remove "ENCRYPTED:" prefix
                                # Decrypt (simple format: iv + ciphertext + tag)
                                iv = encrypted_data[:16]
                                tag = encrypted_data[-32:]
                                ciphertext = encrypted_data[16:-32]
                                self.private_key_pem = AESEncryption.decrypt(password_key, ciphertext, iv, tag).decode()
                            except Exception as e:
                                print(f"[!] Failed to decrypt private key: {e}")
                                self.private_key_pem = None
                    else:
                        # Fallback for unencrypted (backward compat)
                        self.private_key_pem = private_key_pem_encrypted
                    # Password is never stored, only used during session
            except Exception as e:
                print(f"Failed to load state: {e}")
                pass
    
    def _save_local_state(self):
        """Save user's local state to disk using per-user file."""
        if not self.username:
            return  # Can't save without a username
        
        state_file = self._get_state_file()
        
        # SECURITY FIX #8: Encrypt private key before saving
        private_key_to_save = self.private_key_pem
        if self.private_key_pem and self.private_key_password:
            try:
                from shared.crypto import AESEncryption, Hashing
                # Derive key from password
                password_key = Hashing.pbkdf2_derive_key(self.private_key_password)
                plaintext = self.private_key_pem.encode()
                ciphertext, iv, tag = AESEncryption.encrypt(password_key, plaintext, b'')
                # Format: "ENCRYPTED:" + base64(iv + ciphertext + tag)
                encrypted_data = base64.b64encode(iv + ciphertext + tag).decode()
                private_key_to_save = f"ENCRYPTED:{encrypted_data}"
            except Exception as e:
                print(f"[!] Warning: Failed to encrypt private key: {e}")
                # Fall back to plaintext (not ideal but better than crashing)
                private_key_to_save = self.private_key_pem
        
        state = {
            "username": self.username,
            "private_key_pem": private_key_to_save,
            "key_fingerprints": self.key_fingerprints,
            # IMPORTANT: password_hash is NOT stored, only used in-memory during session
        }
        with open(state_file, "w") as f:
            json.dump(state, f)
    
    def _save_session(self, user1, user2, shared_secret, counter):
        """Save E2EE session locally with thread-safe locking."""
        session_file = self.data_dir / f"session_{user1}_{user2}.json"
        session_data = {
            "user1": user1,
            "user2": user2,
            "shared_secret": base64.b64encode(shared_secret).decode(),
            "counter": counter,
        }

        lock = _get_session_lock(str(session_file))

        with lock:
            try:
                from shared.crypto import AESEncryption, Hashing

                if not self.private_key_password:
                    raise ValueError("Missing local encryption password for session storage")

                password_key = Hashing.pbkdf2_derive_key(self.private_key_password)
                plaintext = json.dumps(session_data).encode()
                ciphertext, iv, tag = AESEncryption.encrypt(password_key, plaintext, b'')
                encrypted_blob = "ENCRYPTED:" + base64.b64encode(iv + ciphertext + tag).decode()

                with open(session_file, "w") as f:
                    json.dump({"encrypted_session": encrypted_blob}, f)

            except Exception as e:
                print(f"Session save error: {e}")
    
    def _load_session_from_file(self, session_file):
        """Load session from specific file with thread-safe locking."""
        if not session_file.exists():
            return None

        lock = _get_session_lock(str(session_file))

        with lock:
            try:
                with open(session_file, "r") as f:
                    data = json.load(f)

                # backward compatibility: old plaintext format
                if "shared_secret" in data and "counter" in data:
                    return base64.b64decode(data["shared_secret"]), data["counter"]

                encrypted_blob = data.get("encrypted_session")
                if not encrypted_blob or not encrypted_blob.startswith("ENCRYPTED:"):
                    return None

                from shared.crypto import AESEncryption, Hashing

                if not self.private_key_password:
                    return None

                password_key = Hashing.pbkdf2_derive_key(self.private_key_password)
                encrypted_data = base64.b64decode(encrypted_blob[10:])

                iv = encrypted_data[:16]
                tag = encrypted_data[-32:]
                ciphertext = encrypted_data[16:-32]

                plaintext = AESEncryption.decrypt(password_key, ciphertext, iv, tag, b'')
                if plaintext is None:
                    return None

                session_data = json.loads(plaintext.decode())
                return base64.b64decode(session_data["shared_secret"]), session_data["counter"]

            except Exception:
                return None
            
            
    def _load_session(self, user1, user2):
        """Load E2EE session for a user pair."""
        session_file = self.data_dir / f"session_{user1}_{user2}.json"
        result = self._load_session_from_file(session_file)
        if result is not None:
            return result

        # Backward compatibility / fallback: also try reverse direction filename
        reverse_file = self.data_dir / f"session_{user2}_{user1}.json"
        result = self._load_session_from_file(reverse_file)
        if result is not None:
            return result

        return None, 0

    def _show_qr_code_for_registration(self, username: str, secret: str):
        """Display QR code during registration - available only once."""
        import subprocess
        import time
        
        try:
            print(f"\n[+] QR CODE SETUP")
            print(f"    Browser: http://localhost:8888/qr-code")
            print(f"[*] Scan the QR code with your authenticator app, then press Enter to continue...")
            
            # Call generate_qr.py which handles HTTP server + browser display
            script_path = Path(__file__).parent.parent / "generate_qr.py"
            
            # Check if running in virtual environment or headless
            is_headless = not sys.stdin.isatty()
            
            try:
                # In interactive mode, let subprocess output go directly to terminal
                # In headless mode, capture the output
                if is_headless:
                    process = subprocess.Popen(
                        [sys.executable, str(script_path), username, secret],
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        stdin=subprocess.PIPE,
                        text=True
                    )
                    
                    # Send newline immediately if headless to simulate Enter press
                    try:
                        process.stdin.write('\n')
                        process.stdin.flush()
                    except:
                        pass
                else:
                    # Interactive mode: don't redirect streams, let them go to terminal
                    process = subprocess.Popen(
                        [sys.executable, str(script_path), username, secret]
                    )
                
                # Wait for the process to complete (no timeout - user controls when to press Enter)
                if is_headless:
                    stdout, stderr = process.communicate()
                else:
                    process.wait()
                    stdout = None
                    stderr = None
                
                # Show any output from the script (only in headless mode)
                if is_headless and stdout:
                    for line in stdout.strip().split('\n'):
                        if line:
                            print(f"    {line}")
                
                if is_headless and process.returncode != 0 and stderr:
                    print(f"    [Warning] QR server message: {stderr.strip()}")
                
                print(f"[+] QR code setup complete")
                
            except Exception as e:
                print(f"[!] QR code process error: {e}")
                raise
            
        except FileNotFoundError:
            # Fallback if generate_qr.py not found - show manual setup
            print(f"\n[+] Manual OTP Setup")
            print(f"\n[*] OTP Secret (for manual entry in authenticator app):")
            print(f"    {secret}")
            print(f"\n[*] Account: {username}")
            print(f"[*] Type: Time-based (TOTP)")
            print(f"\n[*] Steps:")
            print(f"  1. Open your authenticator app (Google Authenticator, Authy, etc.)")
            print(f"  2. Tap '+' or 'Add Account'")
            print(f"  3. Select 'Manual Entry' or 'Enter a setup key'")
            print(f"  4. Paste the secret above")
            input("\n[*] Press Enter after adding to authenticator...")
            
        except Exception as e:
            # Fallback to manual entry
            print(f"\n[!] Could not display QR code: {e}")
            print(f"\n[+] Using manual entry instead")
            print(f"\n[*] OTP Secret:")
            print(f"    {secret}")
            print(f"\n[*] Manually add this to your authenticator app")
            input("[*] Press Enter after adding to authenticator...")
    
    def register(self, username: str, email: str, password: str):
        """Register new account."""
        print("\n[*] Registering new account...")
        
        result = self.api.register(username, email, password)
        
        if "error" in result:
            print(f"[!] Registration failed: {result['error']}")
            return False
        
        print(f"[+] Account registered successfully!")
        print(f"    Username: {result['username']}")
        
        # Save private key locally for future login (but don't auto-login)
        # Create temporary state to save private key without setting username
        temp_username = self.username
        temp_private_key_password = self.private_key_password

        self.username = username
        self.private_key_pem = result["private_key_pem"]
        self.private_key_password = password
        self._save_local_state()

        self.username = temp_username
        self.private_key_password = temp_private_key_password
        
        # Generate and display QR code - available ONLY during registration
        self._show_qr_code_for_registration(username, result['otp_secret'])
        
        print(f"\n[!] BACKUP CODES (save these in a safe place):")
        for i, code in enumerate(result["backup_codes"], 1):
            print(f"    {i}. {code}")
        
        return True
    
    def login(self, username_or_email: str, password: str, otp_code: str):
        """Login to account."""
        print("\n[*] Logging in...")
        
        result = self.api.login(username_or_email, password, otp_code)
        
        if "error" in result:
            print(f"[!] Login failed: {result['error']}")
            return False
        
        self.username = result["username"]
        self.api.token = result["token"]
        self.private_key_password = password

        # Load private key from local state (saved during registration)
        self._load_local_state()
        
        if not self.private_key_pem:
            print(f"[!] WARNING: Could not load private key from local state!")
            print(f"    This user may not have an E2EE private key registered.")
        
        print(f"[+] Logged in as: {self.username}")
        return True
    
    def logout(self):
        """Logout from account."""
        result = self.api.logout()
        if "error" not in result:
            print("[+] Logged out successfully")
            self.username = None
            self.private_key_pem = None
            self.private_key_password = None
            self.api.username = None
            self.api.token = None
            return True
        else:
            print(f"[!] Logout failed: {result.get('error')}")
            return False
    
    def view_friends(self):
        """View friends list."""
        result = self.api.get_friends()
        
        if "error" in result:
            print(f"[!] Failed to get friends: {result['error']}")
            return
        
        friends = result.get("friends", [])
        if not friends:
            print("[*] No friends yet")
            return
        
        print("\n[*] Friends List:")
        for friend in friends:
            # Handle both old format (string) and new format (object with username and verified)
            if isinstance(friend, dict):
                username = friend.get("username", "")
                verified = friend.get("verified", False)
                verified_badge = " ✓ (Verified)" if verified else ""
                print(f"    - {username}{verified_badge}")
            else:
                # Backward compatibility with old string format
                print(f"    - {friend}")
    
    def remove_friend(self, friend_username: str):
        """Remove a friend."""
        result = self.api.remove_friend(friend_username)
        
        if "error" in result:
            print(f"[!] Failed: {result['error']}")
            return False
        
        print(f"[+] Friend {friend_username} removed")
        return True
    
    def view_friend_requests(self):
        """View pending friend requests."""
        result = self.api.get_friend_requests()
        
        if "error" in result:
            print(f"[!] Failed to get requests: {result['error']}")
            return
        
        received = result.get("received", [])
        sent = result.get("sent", [])
        
        if received:
            print("\n[*] Received Requests:")
            for req in received:
                print(f"    - From: {req['from_user']}")
        
        if sent:
            print("\n[*] Sent Requests:")
            for req in sent:
                print(f"    - To: {req['to_user']}")
        
        if not received and not sent:
            print("[*] No pending requests")
    
    def add_friend(self, username: str):
        """Send friend request."""
        result = self.api.send_friend_request(username)
        
        if "error" in result:
            print(f"[!] Failed: {result['error']}")
            return False
        
        print(f"[+] Friend request sent to {username}")
        return True
    
    def accept_friend(self, username: str):
        """Accept friend request."""
        result = self.api.accept_friend_request(username)
        
        if "error" in result:
            print(f"[!] Failed: {result['error']}")
            return False
        
        print(f"[+] Friend request from {username} accepted")
        return True
    
    def decline_friend(self, username: str):
        """Decline friend request."""
        result = self.api.decline_friend_request(username)
        
        if "error" in result:
            print(f"[!] Failed: {result['error']}")
            return False
        
        print(f"[+] Friend request from {username} declined")
        return True
    
    def cancel_friend_request(self, username: str):
        """Cancel a sent friend request."""
        # Validate input
        if not username or not isinstance(username, str):
            print("[!] Invalid username provided")
            return False
        
        result = self.api.cancel_friend_request(username)
        
        # Check for error or missing success field
        if "error" in result:
            print(f"[!] Failed: {result['error']}")
            return False
        
        if "success" not in result or not result.get("success"):
            print("[!] Failed: Server returned invalid response")
            return False
        
        print(f"[+] Friend request to {username} cancelled")
        return True
    
    def block_user(self, username: str):
        """Block or unblock a user (toggle)."""
        # Get current blocked list
        blocked_result = self.api.get_blocked_users()
        if "error" in blocked_result:
            print(f"[!] Failed to check blocked status: {blocked_result['error']}")
            return False
        
        blocked_users = blocked_result.get("blocked_users", [])
        
        # Toggle: if already blocked, unblock; otherwise block
        if username in blocked_users:
            result = self.api.unblock_user(username)
            if "error" in result:
                print(f"[!] Failed: {result['error']}")
                return False
            print(f"[+] User {username} unblocked")
        else:
            result = self.api.block_user(username)
            if "error" in result:
                print(f"[!] Failed: {result['error']}")
                return False
            print(f"[+] User {username} blocked")
        
        return True
    
    def view_blocked_list(self):
        """View list of blocked users."""
        result = self.api.get_blocked_users()
        
        if "error" in result:
            print(f"[!] Failed: {result['error']}")
            return
        
        blocked_users = result.get("blocked_users", [])
        if not blocked_users:
            print("[*] No blocked users")
            return
        
        print(f"\n[*] Blocked Users ({len(blocked_users)}):")
        for user in blocked_users:
            print(f"    - {user}")
    
    def initiate_e2ee_with_friend(self, friend: str):
        """Initiate E2EE session with friend."""
        print(f"\n[*] Initiating E2EE session with {friend}...")
        
        # Get friend's public key from server
        pub_key_result = self.api.get_public_key(friend)
        if "error" in pub_key_result:
            print(f"[!] Failed to get {friend}'s public key: {pub_key_result['error']}")
            return False
        
        friend_public_key_pem = pub_key_result["public_key_pem"]
        
        # ALWAYS generate a FRESH ephemeral key for server communication
        # This ensures the other party gets the current key, not old cached ones
        ephemeral_key = SecureRandom.random_bytes(32)
        
        # Create session initiation message with encrypted ephemeral key
        session_msg = E2EEProtocol.create_session_initiation(
            self.username, 
            friend, 
            friend_public_key_pem,
            ephemeral_key
        )
        
        # Send session initiation to server (it will store encrypted ephemeral key)
        session_result = self.api._request(
            "POST", "/api/messages/session-init",
            {
                "to_user": friend,
                "session_id": session_msg.get("session_id"),
                "ephemeral_key_encrypted": session_msg.get("ephemeral_key_encrypted")
            }
        )
        if "error" in session_result:
            print(f"[!] Failed to send session to server: {session_result['error']}")
            return False
        
        # Derive shared secret from ephemeral key
        shared_secret = E2EEProtocol.derive_shared_secret(ephemeral_key, self.username, friend)
        
        # Save session locally with counter at 0 (new session)
        self._save_session(self.username, friend, shared_secret, 0)
        
        print(f"[+] E2EE session initiated with {friend}")
        print(f"    Ephemeral key sent to server (encrypted with {friend}'s public key)")
        
        return True
    
    def receive_e2ee_session_from_friend(self, friend: str):
        """
        Retrieve and decrypt pending E2EE session from friend.
        This retrieves the encrypted ephemeral key and derives shared secret.
        """
        print(f"\n[*] Retrieving E2EE session key from {friend}...")
        
        # Retrieve encrypted ephemeral key from server
        session_result = self.api.retrieve_e2ee_session(friend)
        if "error" in session_result:
            print(f"[!] No pending session from {friend}: {session_result['error']}")
            return False
        
        # Decrypt ephemeral key with our private key
        try:
            ephemeral_key = E2EEProtocol.decrypt_session_initiation(
                session_result,
                self.private_key_pem,
                self.private_key_password
            )
            
            if ephemeral_key is None:
                print("[!] Failed to decrypt ephemeral key")
                return False
            
            # Derive shared secret from decrypted ephemeral key
            shared_secret = E2EEProtocol.derive_shared_secret(ephemeral_key, friend, self.username)
            
            # Save session locally ONLY if it doesn't already exist
            # (avoid overwriting a session that's already in progress)
            existing_session, _ = self._load_session(friend, self.username)
            if existing_session is None:
                # No session yet, save with counter at 0
                self._save_session(friend, self.username, shared_secret, 0)
            else:
                # Session already exists (e.g., we already sent messages)
                # Just verify the shared secret matches for security
                if existing_session != shared_secret:
                    print("[!] WARNING: Session shared secret mismatch!")
                    print("[!] This could indicate a MITM attack!")
                    return False
            
            print(f"[+] E2EE session established with {friend}")
            print(f"    Shared secret derived from ephemeral key")
            
            return True
        
        except Exception as e:
            print(f"[!] Error decrypting ephemeral key: {str(e)}")
            return False

    
    def send_message(self, to_user: str, plaintext: str, ttl: int = None):
        """Send encrypted message with automatic E2EE session initiation if needed."""
        # Step 1: Try to load existing session
        shared_secret, counter = self._load_session(self.username, to_user)
        
        # Step 2: If no session exists, automatically initiate E2EE
        if shared_secret is None:
            print(f"[*] No session with {to_user}. Initiating E2EE...")
            if not self.initiate_e2ee_with_friend(to_user):
                print(f"[!] Failed to initiate E2EE session with {to_user}")
                return False
            # Reload the newly created session
            shared_secret, counter = self._load_session(self.username, to_user)
            if shared_secret is None:
                print(f"[!] Failed to load session after initiation")
                return False
        
        # Step 3: Increment counter for replay protection
        counter += 1
        
        # Step 4: Encrypt message
        msg_dict = E2EEProtocol.encrypt_message(
            plaintext,
            shared_secret,
            self.username,
            to_user,
            counter,
            ttl
        )
        
        # Step 5: Send to server
        message_hash = Hashing.sha256_hex(plaintext)
        result = self.api.send_message(
            to_user,
            msg_dict["ciphertext"],
            msg_dict["iv"],
            msg_dict["tag"],
            counter,
            ttl,
            msg_dict["timestamp"],  # Include the encryption timestamp so HMAC verification works correctly
            message_hash=message_hash
        )
        
        if "error" in result:
            error_msg = result['error']
            # Check for duplicate message error and show more helpful message
            if result.get('code') == 'DUPLICATE_MESSAGE_BLOCKED':
                print(f"[!] Message blocked: {error_msg}")
                if 'reason' in result:
                    print(f"[!] {result['reason']}")
            else:
                print(f"[!] Failed to send message: {error_msg}")
            return False
        
        # Step 6: Save updated session counter
        self._save_session(self.username, to_user, shared_secret, counter)
        
        print(f"[+] Message sent")
        return True
    
    def receive_messages(self):
        """Receive messages with automatic E2EE session reception and pagination.
        
        This method:
        1. Automatically receives any pending E2EE sessions from friends
        2. Retrieves and decrypts offline messages with pagination (5 per page)
        Simplifies the user workflow by handling session establishment automatically.
        """
        # STEP 1: Receive pending E2EE sessions from friends
        print("\n[*] Checking for pending E2EE sessions...")
        
        # Get list of friends
        friends_result = self.api.get_friends()
        if "error" in friends_result:
            print(f"[!] Failed to get friends list: {friends_result['error']}")
            friends = []
        else:
            friends = friends_result.get("friends", [])
        
        # Try to receive pending E2EE session from each friend
        sessions_received = 0
        for friend_item in friends:
            # Handle both old format (string) and new format (object with username and verified)
            if isinstance(friend_item, dict):
                friend = friend_item.get("username", "")
            else:
                friend = friend_item
            
            # Check if session already exists
            existing_session, _ = self._load_session(friend, self.username)
            if existing_session is None:
                # No session yet, try to receive from this friend
                if self.receive_e2ee_session_from_friend(friend):
                    sessions_received += 1
        
        if sessions_received > 0:
            print(f"[+] Established {sessions_received} E2EE session(s)")
        elif friends:
            print("[*] No new E2EE sessions to establish")
        
        # STEP 2: Fetch all messages
        print("\n[*] Retrieving messages...")
        
        result = self.api.get_offline_messages(limit=10000)
        
        if "error" in result:
            print(f"[!] Failed to retrieve messages: {result['error']}")
            return
        
        messages = result.get("messages", [])
        total_count = len(messages)
        if not messages:
            print("[*] No offline messages")
            return
        
        # Check for key changes before showing messages
        key_change_warnings = {}
        for msg in messages:
            from_user = msg["from_user"]
            fp_result = self.api.get_fingerprint(from_user)
            if "error" not in fp_result:
                current_fp = fp_result.get("fingerprint", "")
                stored_fp = self.key_fingerprints.get(from_user)
                
                if stored_fp and current_fp != stored_fp:
                    if from_user not in key_change_warnings:
                        key_change_warnings[from_user] = (stored_fp, current_fp)
        
        # Warn about key changes
        if key_change_warnings:
            print("[!] WARNING: Key changes detected:")
            for from_user, (old_fp, new_fp) in key_change_warnings.items():
                print(f"    {from_user}:")
                print(f"      Old fingerprint: {old_fp[:16]}...")
                print(f"      New fingerprint: {new_fp[:16]}...")
                print(f"    [!] You should re-verify this contact before trusting their messages!")
        
        # Paginate locally
        messages_per_page = 5
        current_page = 0
        
        while True:
            start = current_page * messages_per_page
            end = start + messages_per_page
            page_messages = messages[start:end]
            
            if not page_messages:
                break
            
            print(f"\n[*] Messages (Page {current_page + 1}):")
            
            # Display messages on this page
            for i, msg in enumerate(page_messages, 1):
                global_index = start + i
                from_user = msg["from_user"]
                message_id = msg["message_id"]
                warning_str = " [!] KEY CHANGED" if from_user in key_change_warnings else ""
                print(f"\n[{global_index}] Message from {from_user}{warning_str}:")
                print(f"    Timestamp: {msg['timestamp']}")
                
                # Try to decrypt the message
                shared_secret, counter = self._load_session(from_user, self.username)
                
                if shared_secret is not None:
                    # Prepare message dict for decryption
                    message_for_decryption = {
                        "sender": from_user,
                        "recipient": self.username,
                        "ciphertext": msg["ciphertext"],
                        "iv": msg["iv"],
                        "tag": msg["tag"],
                        "counter": msg.get("counter", 1),
                        "ttl": msg.get("ttl_seconds", msg.get("ttl", 3600)),
                        "timestamp": msg["timestamp"],
                    }
                    
                    try:
                        plaintext, metadata = E2EEProtocol.decrypt_message(
                            message_for_decryption,
                            shared_secret,
                            from_user,
                            self.username
                        )
                        if plaintext is None or metadata is None:
                            raise ValueError("HMAC verification failed or message corrupted")
                        print(f"    Message: {plaintext}")
                        # SECURITY FIX #1: Only display TTL if HMAC verification succeeds
                        print(f"    TTL: {msg.get('ttl', 'None')} seconds")
                        
                        # SECURITY FIX: Mark message as delivered ONLY after successful decryption
                        # This ensures MITM/tampering is detected before marking as delivered
                        result = self.api.mark_message_delivered(message_id)
                        if "error" not in result:
                            pass
                        else:
                            print(f"    [!] Warning: Could not update message status: {result['error']}")
                            
                    except Exception as e:
                        print(f"    [!] Failed to decrypt: {str(e)}")
                        print(f"    [!] Message authentication failed - possible tampering")
                        print(f"    Ciphertext: {msg['ciphertext'][:30]}...")
                        # DO NOT show TTL or metadata when HMAC fails
                        
                        # SECURITY FIX: Mark message as FAILED when decryption fails
                        # This indicates tampering or MITM attack detected
                        result = self.api.mark_message_failed(message_id)
                        if "error" not in result:
                            print(f"    [!] Message marked as FAILED (decryption failed)")
                        else:
                            print(f"    [!] Could not mark message as failed: {result['error']}")
                else:
                    print(f"    [!] No session with {from_user} - cannot decrypt")
                    print(f"    Ciphertext: {msg['ciphertext'][:30]}...")
                    
                    # Mark as failed because we can't decrypt (no session)
                    result = self.api.mark_message_failed(message_id)
                    if "error" not in result:
                        print(f"    [!] Message marked as FAILED (no decryption session)")
                    else:
                        print(f"    [!] Could not mark message as failed: {result['error']}")
            
            # Check if there are more pages
            if end < total_count:
                input("\n[*] Press Enter to view next page...")
                current_page += 1
            else:
                break
        
        print(f"\n[+] All {total_count} message(s) processed")

    
    def receive_offline_messages(self):
        """Receive and decrypt offline messages with pagination (legacy method for backward compatibility).
        
        Deprecated: Use receive_messages() instead which handles E2EE sessions automatically.
        Shows 5 messages per page for readability.
        """
        print("[*] Note: Use receive_messages() for automatic E2EE session handling.")
        
        # Fetch all messages
        result = self.api.get_offline_messages(limit=10000)
        
        if "error" in result:
            print(f"[!] Failed: {result['error']}")
            return
        
        messages = result.get("messages", [])
        total_count = len(messages)
        if not messages:
            print("[*] No offline messages")
            return
        
        # Paginate locally
        messages_per_page = 5
        current_page = 0
        
        while True:
            start = current_page * messages_per_page
            end = start + messages_per_page
            page_messages = messages[start:end]
            
            if not page_messages:
                break
            
            print(f"\n[*] Messages (Page {current_page + 1}):")
            
            # Display messages on this page
            for i, msg in enumerate(page_messages, 1):
                global_index = start + i
                from_user = msg["from_user"]
                message_id = msg["message_id"]
                print(f"\n[{global_index}] Message from {from_user}:")
                print(f"    Timestamp: {msg['timestamp']}")
                
                # Try to decrypt the message
                shared_secret, counter = self._load_session(from_user, self.username)
                
                if shared_secret is not None:
                    # Prepare message dict for decryption
                    message_for_decryption = {
                        "sender": from_user,
                        "recipient": self.username,
                        "ciphertext": msg["ciphertext"],
                        "iv": msg["iv"],
                        "tag": msg["tag"],
                        "counter": msg.get("counter", 1),
                        "ttl": msg.get("ttl_seconds", msg.get("ttl", 3600)),
                        "timestamp": msg["timestamp"],
                    }
                    
                    try:
                        plaintext, metadata = E2EEProtocol.decrypt_message(
                            message_for_decryption,
                            shared_secret,
                            from_user,
                            self.username
                        )
                        if plaintext is None or metadata is None:
                            raise ValueError("HMAC verification failed or message corrupted")
                        print(f"    Message: {plaintext}")
                        # SECURITY FIX #1: Only display TTL if HMAC verification succeeds
                        print(f"    TTL: {msg.get('ttl', 'None')} seconds")
                        
                        # Mark as delivered after successful decryption
                        self.api.mark_message_delivered(message_id)
                        
                    except Exception as e:
                        print(f"    [!] Failed to decrypt: {str(e)}")
                        print(f"    [!] Message authentication failed - possible tampering")
                        print(f"    Ciphertext: {msg['ciphertext'][:30]}...")
                        # Mark as failed when decryption fails
                        self.api.mark_message_failed(message_id)
                else:
                    print(f"    [!] No session with {from_user} - cannot decrypt")
                    print(f"    Ciphertext: {msg['ciphertext'][:30]}...")
                    # Mark as failed (no session to decrypt with)
                    self.api.mark_message_failed(message_id)
            
            # Check if there are more pages
            if end < total_count:
                input("\n[*] Press Enter to view next page...")
                current_page += 1
            else:
                break
        
        print(f"\n[+] All {total_count} message(s) processed")


    
    def view_conversations(self):
        """View conversation list with unread counts."""
        result = self.api.get_conversations()
        
        if "error" in result:
            print(f"[!] Failed: {result['error']}")
            return
        
        conversations = result.get("conversations", [])
        if not conversations:
            print("[*] No conversations yet")
            return
        
        print("\n[*] Conversations:")
        for conv in conversations:
            unread = conv.get("unread_count", 0)
            unread_str = f" ({unread} unread)" if unread > 0 else ""
            print(f"    - {conv['other_user']}{unread_str}")
            print(f"      Last: {conv['last_message_at']}")
    
    def view_contact_fingerprints(self):
        """View own fingerprint (shared with contacts)."""
        # Get own fingerprint
        fp_result = self.api.get_fingerprint(self.username)
        
        if "error" in fp_result:
            print(f"[!] Failed to get your fingerprint: {fp_result['error']}")
            return
        
        fingerprint = fp_result.get("fingerprint", "")
        if not fingerprint:
            print(f"[!] Your fingerprint not found")
            return
        
        print(f"\n[*] Your Public Key Fingerprint:")
        print(f"    Username: {self.username}")
        print(f"    Fingerprint: {fingerprint}")
        print(f"\n[*] Share this fingerprint with your contacts for verification!")
        print(f"[*] They can verify this matches your public key to prevent MITM attacks.")
    
    def verify_contact_fingerprint(self):
        """Verify a contact's fingerprint."""
        contact = input("Enter contact username: ").strip()
        
        fp_result = self.api.get_fingerprint(contact)
        if "error" in fp_result:
            print(f"[!] Could not retrieve fingerprint: {fp_result['error']}")
            return
        
        fingerprint = fp_result.get("fingerprint", "")
        if not fingerprint:
            print(f"[!] No fingerprint found for {contact}")
            return
        
        print(f"\n[*] Contact: {contact}")
        print("[!] IMPORTANT: Verify this fingerprint matches out-of-band!")
        print("    Ask your contact for their fingerprint, then enter it below.")
        
        entered_fingerprint = input("Enter fingerprint: ").strip()
        if entered_fingerprint == fingerprint:
            verify_result = self.api.verify_fingerprint(contact)
            if "error" in verify_result:
                print(f"[!] Verification failed: {verify_result['error']}")
            else:
                self.key_fingerprints[contact] = fingerprint
                self._save_local_state()
                print(f"[+] {contact}'s fingerprint marked as verified ✓")
        else:
            print("[!] Fingerprint does not match. Verification cancelled.")
    
    def check_key_changes(self):
        """Check if any contact's key has changed."""
        result = self.api.get_friends()
        
        if "error" in result:
            print(f"[!] Failed to get friends: {result['error']}")
            return
        
        friends = result.get("friends", [])
        if not friends:
            print("[*] No friends to check")
            return
        
        key_changes = []
        print("\n[*] Checking for key changes...")
        
        for friend_item in friends:
            # Handle both old format (string) and new format (object with username and verified)
            if isinstance(friend_item, dict):
                friend = friend_item.get("username", "")
            else:
                friend = friend_item
            
            fp_result = self.api.get_fingerprint(friend)
            if "error" in fp_result:
                continue
            
            current_fp = fp_result.get("fingerprint", "")
            stored_fp = self.key_fingerprints.get(friend)
            
            if stored_fp and current_fp != stored_fp:
                key_changes.append((friend, stored_fp, current_fp))
        
        if not key_changes:
            print("[+] No key changes detected")
        else:
            print(f"\n[!] WARNING: Key changes detected ({len(key_changes)} contact(s)):")
            for friend, old_fp, new_fp in key_changes:
                print(f"\n    {friend}:")
                print(f"      Old fingerprint: {old_fp[:16]}...")
                print(f"      New fingerprint: {new_fp[:16]}...")
                print(f"      Action: Re-verify this contact out-of-band before continuing!")
    
    def cleanup_expired_messages(self):
        """Remove expired messages from conversation history (client-side TTL cleanup)."""
        from datetime import datetime, timedelta
        
        result = self.api.get_conversations()
        
        if "error" in result:
            print(f"[!] Failed to get conversations: {result['error']}")
            return
        
        conversations = result.get("conversations", [])
        if not conversations:
            print("[*] No conversations to clean up")
            return
        
        print("\n[*] Checking for expired messages...")
        total_expired = 0
        
        for conv in conversations:
            other_user = conv["other_user"]
            # Get message history
            msg_result = self.api.get_message_history(other_user)
            
            if "error" in msg_result:
                continue
            
            messages = msg_result.get("messages", [])
            now = get_hkt_naive()  # Use HKT for timestamp comparisons
            expired_count = 0
            
            for msg in messages:
                created_at_str = msg.get("timestamp", "")
                ttl = msg.get("ttl")
                
                if ttl:
                    try:
                        created_at = datetime.fromisoformat(created_at_str.replace('Z', '+00:00'))
                        expires_at = created_at + timedelta(seconds=int(ttl))
                        
                        if now > expires_at:
                            expired_count += 1
                    except:
                        pass
            
            if expired_count > 0:
                total_expired += expired_count
                print(f"    {other_user}: {expired_count} expired message(s)")
        
        if total_expired == 0:
            print("[+] No expired messages found")
        else:
            print(f"\n[!] Total expired messages: {total_expired}")
            print("[*] Note: Client removes expired messages from view. Server cleanup via TTL indexes ensures server-side deletion.")


def print_menu(logged_in=False):
    """Print main menu."""
    print("\n" + "="*50)
    print("  SECURE INSTANT MESSAGING")
    print("="*50)
    
    if not logged_in:
        print("1. Register")
        print("2. Login")
    
    if logged_in:
        print("3. Logout")
        print("4. View Friends")
        print("5. Send Friend Request")
        print("6. View Friend Requests")
        print("7. Accept/Decline Friend Request")
        print("8. Cancel Friend Request")
        print("9. Remove Friend")
        print("10. Block/Unblock User")
        print("11. View Blocked List")
        print("12. View Conversations")
        print("13. Send Message (automatic E2EE)")
        print("14. Receive Offline Messages (automatic E2EE)")
        print("15. View Contact Fingerprints")
        print("16. Verify Contact Fingerprint")
    
    print("0. Exit")
    print("="*50)


def main():
    """Main CLI loop."""
    # For development: disable SSL verification
    import urllib3
    urllib3.disable_warnings()
    
    client = SecureIMClient("https://localhost:5000")
    
    print("\n[*] Welcome to Secure IM")
    print("[*] Server: https://localhost:5000")
    
    while True:
        print_menu(logged_in=client.username is not None)
        choice = input("\nEnter your choice: ").strip()
        
        if choice == "0":
            print("[*] Exiting...")
            break
        
        elif choice == "1":
            # Register
            if not client.username:
                username = input("Username: ").strip()
                email = input("Email: ").strip()
                password = input("Password: ").strip()
                client.register(username, email, password)
            else:
                print("[!] Please logout first")
        
        elif choice == "2":
            # Login
            if not client.username:
                username_or_email = input("Username or Email: ").strip()
                password = input("Password: ").strip()
                otp_code = input("OTP Code (6 digits): ").strip()
                client.login(username_or_email, password, otp_code)
            else:
                print("[!] Already logged in. Please logout first")
        
        elif choice == "3":
            # Logout
            if client.username:
                client.logout()
            else:
                print("[!] Please login first")
        
        elif choice == "4":
            # View friends
            if client.username:
                client.view_friends()
            else:
                print("[!] Please login first")
        
        elif choice == "5":
            # Send friend request
            if client.username:
                friend = input("Username to add: ").strip()
                client.add_friend(friend)
            else:
                print("[!] Please login first")
        
        elif choice == "6":
            # View friend requests
            if client.username:
                client.view_friend_requests()
            else:
                print("[!] Please login first")
        
        elif choice == "7":
            # Accept/decline
            if client.username:
                username = input("Username: ").strip()
                action = input("(a)ccept or (d)ecline?: ").strip().lower()
                if action == "a":
                    client.accept_friend(username)
                elif action == "d":
                    client.decline_friend(username)
            else:
                print("[!] Please login first")
        
        elif choice == "8":
            # Cancel friend request
            if client.username:
                friend = input("Username to cancel request: ").strip()
                client.cancel_friend_request(friend)
            else:
                print("[!] Please login first")
        
        elif choice == "9":
            # Remove friend
            if client.username:
                friend = input("Friend to remove: ").strip()
                client.remove_friend(friend)
            else:
                print("[!] Please login first")
        
        elif choice == "10":
            # Block/Unblock user
            if client.username:
                username = input("Username to block/unblock: ").strip()
                client.block_user(username)
            else:
                print("[!] Please login first")
        
        elif choice == "11":
            # View blocked list
            if client.username:
                client.view_blocked_list()
            else:
                print("[!] Please login first")
        
        elif choice == "12":
            # View conversations
            if client.username:
                client.view_conversations()
            else:
                print("[!] Please login first")
        
        elif choice == "13":
            # Send message
            if client.username:
                to_user = input("Send message to: ").strip()
                message = input("Message: ").strip()
                ttl = input("TTL in seconds (press Enter for no TTL): ").strip()
                ttl = int(ttl) if ttl else None
                client.send_message(to_user, message, ttl)
            else:
                print("[!] Please login first")
        
        elif choice == "14":
            # Receive offline messages
            if client.username:
                client.receive_messages()
            else:
                print("[!] Please login first")
        
        elif choice == "15":
            # View contact fingerprints
            if client.username:
                client.view_contact_fingerprints()
            else:
                print("[!] Please login first")
        
        elif choice == "16":
            # Verify contact fingerprint
            if client.username:
                client.verify_contact_fingerprint()
            else:
                print("[!] Please login first")
        
        else:
            print("[!] Invalid choice")


if __name__ == "__main__":
    main()
