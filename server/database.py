"""
Database service layer for MongoDB operations.
"""

import os
from pymongo import MongoClient
from datetime import datetime, timedelta
from shared.models import (
    UserModel, SessionModel, FriendRequestModel, 
    MessageModel, ConversationModel, KeyFingerprint
)
from shared.timezone_utils import get_hkt_naive


class Database:
    """MongoDB database service."""
    
    def __init__(self, connection_string):
        """Initialize MongoDB connection."""
        self.client = MongoClient(connection_string)
        self.db = self.client["secure_im_db"]
        self.users = self.db["users"]
        self.sessions = self.db["sessions"]
        self.friend_requests = self.db["friend_requests"]
        self.messages = self.db["messages"]
        self.conversations = self.db["conversations"]
        self.key_fingerprints = self.db["key_fingerprints"]
        self.verified_contacts = self.db["verified_contacts"]
        self.e2ee_sessions = self.db["e2ee_sessions"]
        
        self._create_indexes()
    
    def _create_indexes(self):
        """Create necessary database indexes for performance."""
        # Users
        self.users.create_index("username", unique=True)
        self.users.create_index("email", unique=True)
        
        # Sessions
        self.sessions.create_index("username")
        self.sessions.create_index("token", unique=True)
        self.sessions.create_index("expires_at", expireAfterSeconds=0)  # TTL
        
        # Friend requests
        self.friend_requests.create_index([("from_user", 1), ("to_user", 1)], unique=True)
        self.friend_requests.create_index("to_user")
        self.friend_requests.create_index("from_user")
        
        # Messages
        self.messages.create_index([("from_user", 1), ("to_user", 1)])
        self.messages.create_index("expires_at", expireAfterSeconds=0)  # TTL
        self.messages.create_index("status")
        
        # E2EE sessions (ephemeral key exchange)
        self.e2ee_sessions.create_index([("from_user", 1), ("to_user", 1)], unique=True)
        self.e2ee_sessions.create_index("expires_at", expireAfterSeconds=0)  # TTL, 1 hour
        
        # Conversations
        self.conversations.create_index("participants")
        
        # Key fingerprints
        self.key_fingerprints.create_index("user")
        self.verified_contacts.create_index([("owner", 1), ("contact", 1)], unique=True)
        self.verified_contacts = self.db["verified_contacts"]
        
    # User operations
    def create_user(self, username, email, password_hash, password_salt, otp_secret, public_key_pem):
        """Create new user."""
        user_doc = UserModel.create(username, email, password_hash, password_salt, otp_secret, public_key_pem)
        result = self.users.insert_one(user_doc)
        return str(result.inserted_id)
    
    def get_user(self, username):
        """Get user by username."""
        return self.users.find_one({"username": username})
    
    def get_user_by_email(self, email):
        """Get user by email."""
        return self.users.find_one({"email": email})
    
    def update_user_last_login(self, username):
        """Update user's last login timestamp in HKT."""
        self.users.update_one({"username": username}, {"$set": {"last_login": get_hkt_naive()}})
    
    def update_public_key(self, username, public_key_pem):
        """Update user's public key."""
        self.users.update_one({"username": username}, {"$set": {"public_key_pem": public_key_pem}})
    
    def block_user(self, username, blocked_username):
        """Block a user."""
        self.users.update_one(
            {"username": username},
            {"$addToSet": {"blocked_users": blocked_username}}
        )
        self.users.update_one(
            {"username": blocked_username},
            {"$addToSet": {"is_blocked_by": username}}
        )
    
    def unblock_user(self, username, blocked_username):
        """Unblock a user."""
        self.users.update_one(
            {"username": username},
            {"$pull": {"blocked_users": blocked_username}}
        )
        self.users.update_one(
            {"username": blocked_username},
            {"$pull": {"is_blocked_by": username}}
        )
    
    def is_blocked(self, username1, username2):
        """Check if username1 blocked username2."""
        user = self.users.find_one({"username": username1})
        return user and username2 in user.get("blocked_users", [])
    
    def get_blocked_users(self, username):
        """Get list of users blocked by this user."""
        user = self.users.find_one({"username": username})
        return user.get("blocked_users", []) if user else []
    
    # Session operations
    def create_session(self, username, token, session_duration_hours=24):
        """Create session."""
        session_doc = SessionModel.create(username, token, session_duration_hours)
        result = self.sessions.insert_one(session_doc)
        return str(result.inserted_id)
    
    def get_session(self, token):
        """Get session by token."""
        session = self.sessions.find_one({"token": token})
        if session and session["expires_at"] > get_hkt_naive():
            # Update last activity in HKT
            self.sessions.update_one({"token": token}, {"$set": {"last_activity": get_hkt_naive()}})
            return session
        return None
    
    def delete_session(self, token):
        """Delete session."""
        self.sessions.delete_one({"token": token})
    
    def delete_user_sessions(self, username):
        """Delete all sessions for a user."""
        self.sessions.delete_many({"username": username})
    
    # Friend request operations
    def send_friend_request(self, from_user, to_user):
        """Send friend request."""
        # Check if already exists (pending or accepted only, declined can be retried)
        existing = self.friend_requests.find_one({
            "$or": [
                {
                    "from_user": from_user, 
                    "to_user": to_user,
                    "status": {"$in": ["pending", "accepted"]}
                },
                {
                    "from_user": to_user, 
                    "to_user": from_user,
                    "status": {"$in": ["pending", "accepted"]}
                }
            ]
        })
        if existing:
            return False
        
        # Check if there's a declined request and update it instead of inserting
        declined = self.friend_requests.find_one({
            "from_user": from_user,
            "to_user": to_user,
            "status": "declined"
        })
        
        if declined:
            # Update the declined request back to pending in HKT
            self.friend_requests.update_one(
                {"_id": declined["_id"]},
                {"$set": {"status": "pending", "updated_at": get_hkt_naive()}}
            )
            return True
        
        friend_req = FriendRequestModel.create(from_user, to_user)
        self.friend_requests.insert_one(friend_req)
        return True
    
    def get_pending_friend_requests(self, username):
        """Get pending friend requests for user."""
        return list(self.friend_requests.find({
            "to_user": username,
            "status": "pending"
        }))
    
    def get_sent_friend_requests(self, username):
        """Get friend requests sent by user."""
        return list(self.friend_requests.find({
            "from_user": username,
            "status": "pending"
        }))
    
    def accept_friend_request(self, from_user, to_user):
        """Accept friend request - only once."""
        # Check if already accepted
        existing = self.friend_requests.find_one({
            "from_user": from_user,
            "to_user": to_user
        })
        
        if existing and existing.get("status") != "pending":
            return False  # Already processed
        
        return self.friend_requests.update_one(
            {"from_user": from_user, "to_user": to_user, "status": "pending"},
            {"$set": {"status": "accepted", "updated_at": get_hkt_naive()}}
        ).modified_count > 0
    
    def decline_friend_request(self, from_user, to_user):
        """Decline friend request - only once."""
        # Check if already processed
        existing = self.friend_requests.find_one({
            "from_user": from_user,
            "to_user": to_user
        })
        
        if existing and existing.get("status") != "pending":
            return False  # Already processed
        
        return self.friend_requests.update_one(
            {"from_user": from_user, "to_user": to_user, "status": "pending"},
            {"$set": {"status": "declined", "updated_at": get_hkt_naive()}}
        ).modified_count > 0
    
    def cancel_friend_request(self, from_user, to_user):
        """Cancel a sent friend request."""
        # Only allow cancellation if request is pending and was sent by from_user
        return self.friend_requests.delete_one({
            "from_user": from_user,
            "to_user": to_user,
            "status": "pending"
        }).deleted_count > 0
    
    def remove_friend(self, user1, user2):
        """Remove friend - delete the accepted friend request."""
        result = self.friend_requests.delete_one({
            "$or": [
                {"from_user": user1, "to_user": user2, "status": "accepted"},
                {"from_user": user2, "to_user": user1, "status": "accepted"}
            ]
        })
        return result.deleted_count > 0
    
    def get_friend_list(self, username):
        """Get list of accepted friends with verification status for THIS user only."""
        accepted = self.friend_requests.find({
            "$or": [
                {"from_user": username, "status": "accepted"},
                {"to_user": username, "status": "accepted"}
            ]
        })
        friends = []
        for req in accepted:
            friend = req["to_user"] if req["from_user"] == username else req["from_user"]

            fp_record = self.get_fingerprint(friend)
            current_fingerprint = fp_record.get("fingerprint", "") if fp_record else ""

            is_verified = self.is_contact_verified(username, friend, current_fingerprint)

            friends.append({
                "username": friend,
                "verified": is_verified
            })
        return friends
    
    def are_friends(self, user1, user2):
        """Check if two users are friends (accepted friend request)."""
        friend_req = self.friend_requests.find_one({
            "$or": [
                {"from_user": user1, "to_user": user2, "status": "accepted"},
                {"from_user": user2, "to_user": user1, "status": "accepted"}
            ]
        })
        return friend_req is not None
    
    def get_last_message_counter(self, from_user, to_user):
        """Get the last message counter FROM from_user TO to_user for replay detection.
        
        Counter must be per-direction: A→B counters and B→A counters are separate.
        """
        last_msg = self.messages.find_one({
            "from_user": from_user,
            "to_user": to_user,
        }, sort=[("message_counter", -1)])
        return last_msg["message_counter"] if last_msg else 0
    
    def check_consecutive_duplicate_messages(self, from_user, to_user, message_hash):
        """Check if the last 3 messages are identical to the new message by hash.
        
        Blocks the 4th consecutive identical message to prevent replay/spam with identical content.
        Returns: True if blocked (4th identical message detected), False otherwise
        """
        # Get last 3 messages from sender to recipient
        last_messages = list(self.messages.find({
            "from_user": from_user,
            "to_user": to_user,
        }).sort("created_at", -1).limit(3))
        
        # If we don't have 3 previous messages, allow (can't have 4 identical yet)
        if len(last_messages) < 3:
            return False
        
        # Check if all 3 are identical to the new message hash
        for msg in last_messages:
            if msg.get("message_hash") != message_hash:
                return False
        
        # If all 3 previous messages have the same hash as the new one, block it
        return True
    
    # Message operations
    def store_message(self, from_user, to_user, ciphertext, iv, tag, message_counter, ttl_seconds=None, encrypted_timestamp=None, message_hash=None):
        """Store encrypted message."""
        print(f"store_message called with encrypted_timestamp: {encrypted_timestamp}")
        msg_doc = MessageModel.create(from_user, to_user, ciphertext, iv, tag, message_counter, ttl_seconds, encrypted_timestamp, message_hash)
        print(f"MessageModel created with timestamp field: {msg_doc.get('timestamp')}")
        result = self.messages.insert_one(msg_doc)
        return str(result.inserted_id)
    
    def get_offline_messages(self, to_user):
        """Get all offline messages for user (excludes expired messages)."""
        now = get_hkt_naive()
        return list(self.messages.find({
            "to_user": to_user,
            "status": "sent",
            "expires_at": {"$gt": now}  # Only return non-expired messages
        }).sort("created_at", 1))
    
    def mark_message_delivered(self, message_id):
        """Mark message as delivered with HKT timestamp.
        
        Called by client ONLY after successful decryption.
        """
        from bson import ObjectId
        self.messages.update_one(
            {"_id": ObjectId(message_id)},
            {"$set": {"status": "delivered", "delivered_at": get_hkt_naive()}}
        )
    
    def mark_message_failed(self, message_id):
        """Mark message as failed - decryption failed (tampering/MITM detected).
        
        Called by client when message cannot be decrypted.
        """
        from bson import ObjectId
        self.messages.update_one(
            {"_id": ObjectId(message_id)},
            {"$set": {"status": "failed", "failed_at": get_hkt_naive()}}
        )
    
    def mark_message_delivered_for_user(self, message_id, username):
        """Mark message as delivered only if it belongs to this recipient and is still pending."""
        from bson import ObjectId

        result = self.messages.update_one(
            {
                "_id": ObjectId(message_id),
                "to_user": username,
                "status": "sent"
            },
            {
                "$set": {
                    "status": "delivered",
                    "delivered_at": get_hkt_naive()
                }
            }
        )
        return result.modified_count > 0
    
    def mark_message_failed_for_user(self, message_id, username):
        """Mark message as failed only if it belongs to this recipient and is still pending."""
        from bson import ObjectId

        result = self.messages.update_one(
            {
                "_id": ObjectId(message_id),
                "to_user": username,
                "status": "sent"
            },
            {
                "$set": {
                    "status": "failed",
                    "failed_at": get_hkt_naive()
                }
            }
        )
        return result.modified_count > 0
    
    def get_conversation_messages(self, user1, user2, limit=50, skip=0):
        """Get messages in a conversation (paginated, excludes expired messages)."""
        now = get_hkt_naive()
        messages = list(self.messages.find({
            "$or": [
                {"from_user": user1, "to_user": user2},
                {"from_user": user2, "to_user": user1}
            ],
            "expires_at": {"$gt": now}  # Only non-expired messages
        }).sort("created_at", -1).skip(skip).limit(limit))
        return messages
    
    def get_unread_count(self, to_user, from_user):
        """Get unread message count from a specific user (excludes expired messages)."""
        now = get_hkt_naive()
        return self.messages.count_documents({
            "from_user": from_user,
            "to_user": to_user,
            "status": "sent",
            "expires_at": {"$gt": now}  # Only count non-expired messages
        })
    
    def get_all_unread_counts(self, username):
        """Get unread counts from all users."""
        friends = self.get_friend_list(username)
        unread = {}
        for friend in friends:
            friend_username = friend["username"]
            count = self.get_unread_count(username, friend_username)
            if count > 0:
                unread[friend_username] = count
        return unread
    
    # Conversation operations
    def create_or_update_conversation(self, user1, user2, public_key_hash=None):
        """Create or update conversation with HKT timestamps."""
        participants = sorted([user1, user2])
        existing = self.conversations.find_one({"participants": participants})

        if existing:
            update_data = {"last_message_at": get_hkt_naive()}
            if public_key_hash is not None:
                update_data["public_key_hash"] = public_key_hash

            self.conversations.update_one(
                {"participants": participants},
                {"$set": update_data}
            )
            return

        if public_key_hash is None:
            public_key_hash = ""

        conv_doc = ConversationModel.create(user1, user2, public_key_hash)
        self.conversations.insert_one(conv_doc)
    
    def get_conversation(self, user1, user2):
        """Get conversation metadata."""
        participants = sorted([user1, user2])
        return self.conversations.find_one({"participants": participants})
    
    def update_message_counter(self, user1, user2, username, increment=1):
        """Update message counter for replay protection."""
        participants = sorted([user1, user2])
        self.conversations.update_one(
            {"participants": participants},
            {"$inc": {f"message_counters.{username}": increment}}
        )
    
    def get_conversations_list(self, username):
        """Get all conversations for a user."""
        convs = list(self.conversations.find({
            "participants": username
        }).sort("last_message_at", -1))
        return convs
    
    # Key fingerprint operations
    def upsert_fingerprint(self, user, fingerprint):
        """Create or update key fingerprint with HKT timestamp."""
        self.key_fingerprints.update_one(
            {"user": user},
            {"$set": {"fingerprint": fingerprint, "created_at": get_hkt_naive()}},
            upsert=True
        )
    
    def get_fingerprint(self, user):
        """Get key fingerprint."""
        return self.key_fingerprints.find_one({"user": user})
    
    def verify_contact_fingerprint(self, owner, contact, fingerprint):
        """Mark that owner has verified contact's CURRENT fingerprint."""
        self.db["verified_contacts"].update_one(
            {"owner": owner, "contact": contact},
            {
                "$set": {
                    "owner": owner,
                    "contact": contact,
                    "fingerprint": fingerprint,
                    "verified": True,
                    "verified_at": get_hkt_naive()
                }
            },
            upsert=True
        )

    def is_contact_verified(self, owner, contact, current_fingerprint):
        rec = self.verified_contacts.find_one({"owner": owner, "contact": contact})
        if not rec:
            return False
        return rec.get("verified", False) and rec.get("fingerprint") == current_fingerprint
    
    def check_key_changed(self, user, new_fingerprint):
        """Check if user's key has changed."""
        fp = self.get_fingerprint(user)
        if fp is None:
            return False
        return fp["fingerprint"] != new_fingerprint
    

    
    # ============== E2EE SESSION KEY EXCHANGE ==============
    
    def store_e2ee_session_init(self, from_user, to_user, session_msg):
        """
        Store session initiation message for key exchange with HKT timestamps.
        
        Args:
            from_user: Sender username
            to_user: Recipient username
            session_msg: Session initiation message dict with encrypted ephemeral key
        """
        now = get_hkt_naive()  # Use HKT for all timestamps
        session_doc = {
            "from_user": from_user,
            "to_user": to_user,
            "session_id": session_msg["session_id"],
            "ephemeral_key_encrypted": session_msg["ephemeral_key_encrypted"],
            "created_at": now,
            "expires_at": now + timedelta(hours=1)  # 1 hour TTL
        }
        # Replace existing session for this user pair
        result = self.e2ee_sessions.update_one(
            {"from_user": from_user, "to_user": to_user},
            {"$set": session_doc},
            upsert=True
        )
        return result
    
    def get_e2ee_session_init(self, from_user, to_user):
        """
        Retrieve session initiation message for key exchange.
        
        Args:
            from_user: Initial sender username
            to_user: Initial recipient username (now requesting the session)
        
        Returns:
            Session dict with encrypted ephemeral key, or None if not found
        """
        return self.e2ee_sessions.find_one({
            "from_user": from_user,
            "to_user": to_user
        })
    
    def delete_e2ee_session_init(self, from_user, to_user):
        """Delete session initiation after it's been retrieved."""
        self.e2ee_sessions.delete_one({
            "from_user": from_user,
            "to_user": to_user
        })
    
    def close(self):
        """Close database connection."""
        self.client.close()
