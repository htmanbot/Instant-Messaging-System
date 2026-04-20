#!/usr/bin/env python3
"""
Startup script for Secure IM Server.
Run this script to start the server.
"""

import os
import sys
import subprocess

# Check Python version
if sys.version_info < (3, 8):
    print("Error: Python 3.8 or higher required")
    sys.exit(1)

# Check if requirements are installed
try:
    import flask
    import pymongo
    import cryptography
except ImportError:
    print("Error: Required packages not installed")
    print("Please run: pip install -r requirements.txt")
    sys.exit(1)

# Check if .env file exists
if not os.path.exists(".env"):
    print("Error: .env file not found")
    print("Please create .env file with MongoDB connection string")
    sys.exit(1)

print("""
╔═════════════════════════════════════════════════════════╗
║       SECURE INSTANT MESSAGING - SERVER                 ║
║       Starting server on https://127.0.0.1:5000         ║
╚═════════════════════════════════════════════════════════╝

[*] Loading configuration...
[*] Connecting to database...
[*] Starting Flask server...

WARNING: Using development SSL certificates (self-signed)
For production, use proper SSL certificates from a trusted CA.

Press Ctrl+C to stop server.
""")

# Change to server directory
os.chdir(os.path.dirname(os.path.abspath(__file__)))

# Run Flask app with production WSGI server if available
try:
    import gunicorn
    # Use gunicorn if available
    os.system("gunicorn -w 1 -b 127.0.0.1:5000 --certfile=cert.pem --keyfile=key.pem server.app:app")
except ImportError:
    # Fall back to Flask dev server
    subprocess.run([sys.executable, "server/app.py"])
