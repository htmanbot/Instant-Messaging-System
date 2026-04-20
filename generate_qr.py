"""Generate QR code from OTP secret - Utility for manual QR code generation."""

import sys
import os
import argparse
import webbrowser
import threading
import time
from http.server import HTTPServer, BaseHTTPRequestHandler
import json
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from shared.otp import OTPManager

# Global variables
qr_closed = False
qr_data = {'html': None}  # Initialize with empty HTML

class QRHandler(BaseHTTPRequestHandler):
    """Handle requests from the QR code browser"""
    
    def do_GET(self):
        """Handle GET requests"""
        if self.path == '/qr-code':
            # Serve the HTML page
            if qr_data and 'html' in qr_data and qr_data['html'] is not None:
                self.send_response(200)
                self.send_header('Content-Type', 'text/html; charset=utf-8')
                self.end_headers()
                self.wfile.write(qr_data['html'].encode('utf-8'))
            else:
                # QR data not ready yet
                self.send_response(503)
                self.send_header('Content-Type', 'text/html; charset=utf-8')
                self.end_headers()
                error_html = b'<html><body><h1>QR Code not ready yet</h1><p>Please wait...</p></body></html>'
                self.wfile.write(error_html)
            
        elif self.path == '/qr-status':
            # Send status back to browser (open or closed)
            response = {
                'status': 'closed' if qr_closed else 'open'
            }
            
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Access-Control-Allow-Origin', '*')
            self.end_headers()
            self.wfile.write(json.dumps(response).encode('utf-8'))
        else:
            self.send_response(404)
            self.end_headers()
    
    def log_message(self, format, *args):
        """Suppress logging"""
        pass

def main():
    global qr_closed, qr_data
    
    parser = argparse.ArgumentParser(description='Generate QR code for OTP setup')
    parser.add_argument('username', help='Username for the account')
    parser.add_argument('secret', help='OTP secret key (from registration)')
    parser.add_argument('--headless', action='store_true', help='Run in headless mode (no browser)')
    args = parser.parse_args()
    
    username = args.username
    secret = args.secret
    headless_mode = args.headless
    
    print(f"[*] Generating QR code for {username}...")
    
    # Generate full QR code
    try:
        qr_uri = OTPManager.get_qr_code_data_uri(username, secret)
    except Exception as e:
        print(f"[!] Error generating QR code: {e}")
        print(f"[*] Use manual entry instead:")
        print(f"    Account: {username}")
        print(f"    Secret: {secret}")
        sys.exit(1)
    
    # Build HTML content with JavaScript polling
    html_content = f'''<!DOCTYPE html>
<html>
<head>
    <title>QR Code for {username}</title>
    <style>
        body {{ font-family: Arial; text-align: center; padding: 20px; background: #f5f5f5; }}
        .container {{ max-width: 500px; margin: 0 auto; background: white; padding: 20px; border-radius: 8px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); }}
        h1 {{ color: #333; }}
        img {{ margin-top: 20px; border: 2px solid #333; border-radius: 4px; max-width: 100%; }}
        code {{ background: #f0f0f0; padding: 2px 6px; border-radius: 3px; font-family: monospace; }}
        .info {{ margin-top: 20px; text-align: left; padding-left: 20px; }}
        .info h3 {{ margin-left: 0px; margin-top: 15px; margin-bottom: 8px; }}
        .info p {{ margin: 8px 0; margin-left: 15px; }}
        .info ul {{ text-align: left; display: block; margin-left: 20px; margin-top: 5px; }}
        .info ol {{ text-align: left; margin-left: 20px; margin-top: 5px; }}
        ul {{ text-align: left; display: inline-block; }}
        .hidden {{ display: none !important; visibility: hidden !important; }}
    </style>
</head>
<body>
    <div id="qrContent" class="container">
        <h1>🔐 Two-Factor Authentication Setup</h1>
        <h2>Account: {username}</h2>
        <p>Scan this QR code with your authenticator app</p>
        <img src="{qr_uri}" alt="QR Code for {username}" />
        
        <div class="info">
            <h3>Can't scan? Use manual entry:</h3>
            <p><strong>Account:</strong> {username}</p>
            <p><strong>Secret:</strong> <code>{secret}</code></p>
            <p><strong>Type:</strong> Time-based (TOTP)</p>
            
            <h3>Recommended Apps:</h3>
            <ul>
                <li>Google Authenticator</li>
                <li>Authy</li>
                <li>Microsoft Authenticator</li>
                <li>FreeOTP+</li>
            </ul>
            
            <h3>🚀 Setup Steps:</h3>
            <ol>
                <li>Open your authenticator app on your phone</li>
                <li>Tap the '+' or 'Add Account' button</li>
                <li>Select 'Scan QR Code'</li>
                <li>Point camera at QR code</li>
                <li>Done! You'll get 6-digit codes every 30 seconds</li>
            </ol>
        </div>
    </div>
    
    <script>
        // Poll the server for QR status
        function checkQRStatus() {{
            fetch("http://localhost:8888/qr-status")
                .then(response => response.json())
                .then(data => {{
                    if (data.status === "closed") {{
                        // Hide the QR code content
                        document.getElementById("qrContent").classList.add("hidden");
                        
                        // Show completion message
                        document.body.innerHTML = '<h2 style="text-align: center; margin-top: 50px;">Setup Complete!</h2><p style="text-align: center; font-size: 16px;">You can close this window now.</p>';
                    }}
                }})
                .catch(e => {{
                    // Server connection lost - show message
                    document.getElementById("qrContent").classList.add("hidden");
                    document.body.innerHTML = '<h2 style="text-align: center; margin-top: 50px;">Setup Complete!</h2><p style="text-align: center; font-size: 16px;">You can close this window now.</p>';
                }});
        }}
        
        // Check status every 500ms
        setInterval(checkQRStatus, 500);
    </script>
</body>
</html>'''
    
    # Store HTML in global variable
    qr_data = {'html': html_content}
    
    print(f"[+] QR code generated ({len(qr_uri)} characters)")
    
    # Start HTTP server in background thread
    try:
        server = HTTPServer(('localhost', 8888), QRHandler)
        server_thread = threading.Thread(target=server.serve_forever, daemon=True)
        server_thread.start()
        print(f"[+] HTTP Server started on http://localhost:8888")
    except Exception as e:
        print(f"[!] Could not start HTTP server: {e}")
        print(f"[*] Manual fallback:")
        print(f"    Account: {username}")
        print(f"    Secret: {secret}")
        sys.exit(1)
    
    # Try to open browser (may fail in virtual environments)
    browser_opened = False
    if not headless_mode:
        try:
            result = webbrowser.open('http://localhost:8888/qr-code')
            if result:
                browser_opened = True
                print(f"[+] Opening QR code page in your web browser...")
            else:
                print(f"[!] Could not open browser automatically")
        except Exception as e:
            print(f"[!] Browser error: {e}")
    
    # Show fallback instructions if browser didn't open
    if not browser_opened and not headless_mode:
        print(f"[*] Manual setup - visit this URL in your browser:")
        print(f"    http://localhost:8888/qr-code")
    
    # Wait for user input with timeout
    print(f"\n[*] Scan the QR code, then press Enter here to continue...")
    print(f"[*] (If in virtual environment, just press Enter)")
    
    import select
    
    # Try to read input with timeout (works better in virtual environments)
    user_confirmed = False
    try:
        # On Windows/virtual environments, use a simple timeout approach
        if sys.stdin.isatty():
            # Normal terminal - wait for input
            input()
            user_confirmed = True
        else:
            # Virtual environment or piped input - use timeout
            print(f"[*] Waiting 30 seconds for confirmation...")
            time.sleep(30)
            user_confirmed = True
    except (KeyboardInterrupt, EOFError, Exception):
        # User interrupted or input failed - continue anyway
        user_confirmed = True
    
    # Set flag to signal browser to close
    qr_closed = True
    print(f"[+] Setup complete!")
    
    # Shutdown server
    try:
        server.shutdown()
    except:
        pass

if __name__ == '__main__':
    main()
