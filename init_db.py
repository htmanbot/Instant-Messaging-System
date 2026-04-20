"""
Database initialization script.
Creates indexes and initializes MongoDB for Secure IM.
"""

import sys
import os
from dotenv import load_dotenv

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from server.database import Database

# Load environment
load_dotenv()
connection_str = os.getenv("CONNECTION_STR")

if not connection_str:
    print("Error: CONNECTION_STR not found in .env")
    sys.exit(1)

print("Initializing Secure IM Database...")
print(f"Connection: {connection_str[:50]}...")

try:
    db = Database(connection_str)
    print("[+] Database connected successfully")
    
    # Drop existing collections to start fresh
    print("[*] Clearing old data...")
    db.db.drop_collection("users")
    db.db.drop_collection("sessions")
    db.db.drop_collection("friend_requests")
    db.db.drop_collection("messages")
    db.db.drop_collection("conversations")
    db.db.drop_collection("key_fingerprints")
    print("[+] Old data cleared")
    
    # Recreate indexes
    db._create_indexes()
    
    print("[+] Indexes created:")
    print("    - users (username, email)")
    print("    - sessions (token, expires_at)")
    print("    - friend_requests (from_user, to_user)")
    print("    - messages (participants, expires_at)")
    print("    - conversations (participants)")
    print("    - key_fingerprints (user)")
    print("\n[+] Database initialization complete!")
    db.close()
    
except Exception as e:
    print(f"[!] Database error: {e}")
    sys.exit(1)
