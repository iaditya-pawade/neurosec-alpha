# Quick Start Guide for Windows

## Prerequisites
1. Install Python 3.7+ from [python.org](https://www.python.org/downloads/)
2. Install Node.js from [nodejs.org](https://nodejs.org/)
3. Get a VirusTotal API key from [virustotal.com](https://www.virustotal.com/gui/join-us)

## Installation Steps

### 1. Basic Setup (Without YARA)
If you encounter issues with YARA installation on Windows:

```powershell
# Navigate to server directory
cd "path\to\mern-malware-checker\server"

# Install basic Python dependencies (without YARA)
pip install -r requirements-basic.txt

# Install Node.js dependencies
npm install

# Navigate to client directory
cd ..\client

# Install React dependencies
npm install
```

### 2. Full Setup (With YARA)
For full functionality, install Visual C++ Build Tools first:

1. Download Visual C++ Build Tools from: https://visualstudio.microsoft.com/visual-cpp-build-tools/
2. Install with C++ build tools workload
3. Then run:

```powershell
cd "path\to\mern-malware-checker\server"
pip install -r requirements.txt
```

### 3. Environment Configuration
```powershell
# Copy environment template
copy .env.example .env

# Edit .env file and add your VirusTotal API key
notepad .env
```

### 4. Run the Application
```powershell
# Terminal 1: Start backend
cd server
npm start

# Terminal 2: Start frontend
cd client
npm start
```

## Testing
Upload the provided `test_file.txt` to verify the system works correctly.

## Troubleshooting

### Python Magic on Windows
If python-magic fails, install the Windows binary:
```powershell
pip install python-magic-bin
```

### Permission Issues
Run PowerShell as Administrator if you encounter permission errors.

### Port Already in Use
If port 5001 or 3000 is busy, modify the port in `server.js` or React will suggest an alternative.