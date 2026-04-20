# QUICK START GUIDE - Secure IM System

## 🚀 5-Minute Setup

### Prerequisites Check
- [ ] Windows or Linux OS
- [ ] Python 3.8+ installed (`python --version`)
- [ ] MongoDB installed OR MongoDB Atlas account
- [ ] pip package manager ready
- [ ] do not use virtual environment

### Step 1: Install Dependencies (1 minute)
```bash
pip install -r requirements.txt
```

### Step 2: Start Server
**Terminal 1:**
```bash
python start_server.py
# Expected: Running on https://127.0.0.1:5000
# Server logs timestamps in HKT
```

### Step 3: Start Client
**Terminal 2:**
```bash
python start_client.py
# Expected: Menu with options 1-13
# Client times displayed in HKT
```

### Lgoin MongoDB (google login)
```bash
#hidden
```

### Project Structure
```
COMP3334/
├── server/
│   ├── _init_.py         
│   ├── app.py           (Flask REST API)
│   └── database.py      (MongoDB layer)
├── client/
│   ├── _init_.py 
│   ├── api_client.py     
│   └── cli.py           (CLI application)
├── shared/
│   ├── _init_.py 
│   ├── models.py        (Data models)
│   ├── protocol.py      (E2EE protocol)
│   ├── crypto.py        (Cryptographic functions)
│   ├── otp.py           (TOTP management)
│   └── timezone_utils.py (HKT timezone support)
├── .env
├── generate_qr.py
├── init_db.py
├── README.md       
├── requirements.txt     (All dependencies)
├── start_client.py
├── start_server.py

```

