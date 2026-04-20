"""
Client service for communicating with the messaging server.
"""

import requests
import json
import base64
from typing import Dict, Optional


class MessagingClient:
    """Client for secure messaging server."""
    
    def __init__(self, server_url="https://localhost:5000", verify_ssl=False):
        """
        Initialize client.
        
        Args:
            server_url: Base URL of server
            verify_ssl: Whether to verify SSL certificates (set to False for development)
        """
        self.server_url = server_url
        self.verify_ssl = verify_ssl
        self.token = None
        self.username = None
        self.session = requests.Session()
        self.session.verify = verify_ssl
        # SECURITY FIX #2: Callback for session expiry handling
        self.on_session_expired = None  # Callback when session expires
    
    def _request(self, method, endpoint, data=None, params=None):
        """Make HTTP request to server."""
        headers = {}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        
        url = f"{self.server_url}{endpoint}"
        
        try:
            if method == "GET":
                response = self.session.get(url, params=params, headers=headers)
            elif method == "POST":
                headers["Content-Type"] = "application/json"
                response = self.session.post(url, json=data, headers=headers)
            else:
                raise ValueError(f"Unsupported method: {method}")
            
            # SECURITY FIX #2: Handle 401 Unauthorized (session expired)
            if response.status_code == 401:
                self.token = None
                self.username = None
                if self.on_session_expired and callable(self.on_session_expired):
                    self.on_session_expired()
                try:
                    error_data = response.json()
                    if isinstance(error_data, dict) and "error" in error_data:
                        return {"error": error_data["error"]}
                except Exception:
                    pass
                return {"error": "Session expired or unauthorized"}
            
            response.raise_for_status()
            return response.json()
        
        except requests.exceptions.RequestException as e:
            # Try to get the server's error message first
            if hasattr(e, "response") and e.response is not None:
                try:
                    error_data = e.response.json()
                    return error_data
                except:
                    pass
            # Fallback for network errors
            return {"error": str(e)}
    
    # ============== AUTHENTICATION ==============
    
    def register(self, username: str, email: str, password: str) -> Dict:
        """Register a new user."""
        return self._request("POST", "/api/auth/register", {
            "username": username,
            "email": email,
            "password": password,
        })
    
    def login(self, username_or_email: str, password: str, otp_code: str) -> Dict:
        """Login to account."""
        result = self._request("POST", "/api/auth/login", {
            "username_or_email": username_or_email,
            "password": password,
            "otp_code": otp_code,
        })
        
        if "token" in result:
            self.token = result["token"]
            self.username = result["username"]
        
        return result
    
    def logout(self) -> Dict:
        """Logout from account."""
        result = self._request("POST", "/api/auth/logout", {})
        self.token = None
        self.username = None
        return result
    
    # ============== PUBLIC KEY MANAGEMENT ==============
    
    def get_public_key(self, username: str) -> Dict:
        """Get user's public key."""
        return self._request("GET", f"/api/users/{username}/public-key")
    
    def get_fingerprint(self, username: str) -> Dict:
        """Get user's key fingerprint."""
        return self._request("GET", f"/api/users/{username}/fingerprint")
    
    def update_fingerprint(self, fingerprint: str) -> Dict:
        """Update own fingerprint."""
        return self._request("POST", "/api/users/fingerprint", {
            "fingerprint": fingerprint,
        })
    
    def verify_fingerprint(self, contact_username: str = None) -> Dict:
        """Mark a contact's fingerprint as verified.
        
        Args:
            contact_username: Username of contact to verify (if None, verifies own - not recommended)
        
        Returns:
            Response from server
        """
        data = {}
        if contact_username:
            data["contact_username"] = contact_username
        return self._request("POST", "/api/users/fingerprint/verify", data)
    
    # ============== FRIEND MANAGEMENT ==============
    
    def send_friend_request(self, to_user: str, use_email: bool = False) -> Dict:
        """Send friend request.
        
        Args:
            to_user: Username or email address
            use_email: If True, treat to_user as email address instead of username
        
        Returns:
            Response from server
        """
        data = {"to_user": to_user}
        if use_email:
            data["use_email"] = True
        return self._request("POST", "/api/friends/request", data)
    
    def get_friend_requests(self) -> Dict:
        """Get friend requests."""
        return self._request("GET", "/api/friends/requests")
    
    def accept_friend_request(self, from_user: str) -> Dict:
        """Accept friend request."""
        return self._request("POST", f"/api/friends/request/{from_user}/accept", {})
    
    def decline_friend_request(self, from_user: str) -> Dict:
        """Decline friend request."""
        return self._request("POST", f"/api/friends/request/{from_user}/decline", {})
    
    def cancel_friend_request(self, to_user: str) -> Dict:
        """Cancel a sent friend request."""
        return self._request("POST", f"/api/friends/request/{to_user}/cancel", {})
    
    def get_friends(self) -> Dict:
        """Get friend list."""
        return self._request("GET", "/api/friends")
    
    def remove_friend(self, friend_username: str) -> Dict:
        """Remove a friend."""
        return self._request("POST", f"/api/friends/{friend_username}/remove", {})
    
    def block_user(self, username: str) -> Dict:
        """Block a user."""
        return self._request("POST", f"/api/friends/{username}/block", {})
    
    def unblock_user(self, username: str) -> Dict:
        """Unblock a user."""
        return self._request("POST", f"/api/friends/{username}/unblock", {})
    
    def get_blocked_users(self) -> Dict:
        """Get list of blocked users."""
        return self._request("GET", "/api/friends/blocked-list")
    
    
    # ============== MESSAGING ==============
    
    def initiate_session(self, to_user: str) -> Dict:
        """Initiate E2EE session with user."""
        return self._request("POST", "/api/messages/session-init", {
            "to_user": to_user,
        })
    
    def send_message(self, to_user: str, ciphertext: str, iv: str, tag: str, 
                     counter: int, ttl: Optional[int] = None, timestamp: Optional[str] = None,
                     message_hash: Optional[str] = None) -> Dict:
        """Send encrypted message."""
        return self._request("POST", "/api/messages/send", {
            "to_user": to_user,
            "ciphertext": ciphertext,
            "iv": iv,
            "tag": tag,
            "counter": counter,
            "ttl": ttl,
            "timestamp": timestamp,
            "message_hash": message_hash,
        })
    
    def retrieve_e2ee_session(self, from_user: str) -> Dict:
        """Retrieve pending E2EE session with encrypted ephemeral key."""
        return self._request("GET", f"/api/e2ee/session/retrieve/{from_user}")
    
    def get_offline_messages(self, limit: int = 50, skip: int = 0) -> Dict:
        """Get offline messages with pagination support.
        
        Args:
            limit: Number of messages to retrieve per page (default 50)
            skip: Number of messages to skip (for pagination)
        
        Returns:
            Response containing paginated messages and pagination info
        """
        params = {"limit": limit, "skip": skip}
        return self._request("GET", "/api/messages/offline", params=params)

    
    def mark_message_delivered(self, message_id: str) -> Dict:
        """Mark a specific message as delivered (called after successful decryption)."""
        return self._request("POST", f"/api/messages/{message_id}/mark-delivered", {})
    
    def mark_message_failed(self, message_id: str) -> Dict:
        """Mark message as failed (called when decryption fails - tampering/MITM detected)."""
        return self._request("POST", f"/api/messages/{message_id}/mark-failed", {})
    
    def get_message_history(self, from_user: str, limit: int = 50, skip: int = 0) -> Dict:
        """Get message history with user."""
        return self._request("GET", f"/api/messages/{from_user}/history", 
                           params={"limit": limit, "skip": skip})
    
    def get_conversations(self) -> Dict:
        """Get conversation list."""
        return self._request("GET", "/api/conversations")
    
    def health_check(self) -> Dict:
        """Check server health."""
        return self._request("GET", "/api/health")
