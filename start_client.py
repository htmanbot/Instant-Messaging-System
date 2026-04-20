#!/usr/bin/env python3
"""
Startup script for Secure IM Client CLI.
Run this script to start the interactive messaging client.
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
    import requests
    import cryptography
except ImportError:
    print("Error: Required packages not installed")
    print("Please run: pip install -r requirements.txt")
    sys.exit(1)

print("""
╔═════════════════════════════════════════════════════════╗
║      SECURE INSTANT MESSAGING - CLIENT                  ║
║       Interactive CLI Application                       ║
╚═════════════════════════════════════════════════════════╝

[*] Connecting to server at https://localhost:5000...
[*] Loading local user data...
[*] Ready for login

NOTE: Server should be running (python start_server.py)
      If connection fails, please start the server first.
""")

# Change to client directory
os.chdir(os.path.dirname(os.path.abspath(__file__)))

# Run client CLI
subprocess.run([sys.executable, "client/cli.py"])
