# 🛡️ MERN Malware Scanner - Complete Project Setup

## 📁 Project Structure Overview

```
mern-malware-checker/
├── 📄 HOW_TO_RUN.md           # Comprehensive setup guide
├── 🚀 START.bat               # Quick start script (Windows)
├── ⚙️ INSTALL.bat             # Installation script (Windows)
├── 📖 README.md               # Project documentation
│
├── 🖥️ client/                 # React Frontend
│   ├── src/
│   │   ├── App.js            # Main React component
│   │   ├── App.css           # GitHub-style dark theme
│   │   └── index.js          # Entry point
│   ├── public/               # Static assets
│   └── package.json          # Frontend dependencies
│
├── ⚙️ server/                 # Express Backend
│   ├── server.js             # Main server file
│   ├── scanner.py            # Python malware scanner
│   ├── .env                  # Environment variables (API keys)
│   └── package.json          # Backend dependencies
│
└── 🧪 test-files/            # Test Files for Scanning
    ├── README.md             # Test files guide
    ├── clean-document.txt    # Clean text file
    ├── clean-script.py       # Legitimate Python script
    ├── clean-config.json     # Safe JSON configuration
    ├── suspicious-script.bat # Batch file with warnings
    ├── suspicious-powershell.ps1 # PowerShell with risks
    ├── malware-sample.txt    # Simulated malware patterns
    ├── trojan-simulation.txt # Trojan pattern simulation
    └── ransomware-pattern.js # Ransomware pattern simulation
```

## 🚀 Quick Start (Windows)

### Method 1: Automated (Recommended)
1. **Install Dependencies**: Double-click `INSTALL.bat`
2. **Configure API Key**: Edit `server\.env` with your VirusTotal API key
3. **Start Application**: Double-click `START.bat`
4. **Open Browser**: Go to http://localhost:3000

### Method 2: Manual Setup
1. **Install Node.js**: https://nodejs.org/
2. **Install Python**: https://python.org/
3. **Install Backend**:
   ```bash
   cd server
   npm install
   pip install python-magic pefile
   ```
4. **Install Frontend**:
   ```bash
   cd client
   npm install
   ```
5. **Start Servers**:
   ```bash
   # Terminal 1 (Backend)
   cd server
   node server.js
   
   # Terminal 2 (Frontend)
   cd client
   npm start
   ```

## 🧪 Testing the Application

### Test Files Available:
- **✅ Clean Files**: `clean-document.txt`, `clean-script.py`, `clean-config.json`
- **⚠️ Suspicious Files**: `suspicious-script.bat`, `suspicious-powershell.ps1`
- **🔴 Malicious Files**: `malware-sample.txt`, `trojan-simulation.txt`, `ransomware-pattern.js`

### How to Test:
1. Start the application (both servers running)
2. Open http://localhost:3000
3. Upload any file from `test-files/` folder
4. Observe the detection results and explanations

## 🔧 Configuration

### VirusTotal API Setup:
1. Get free API key: https://www.virustotal.com/gui/join-us
2. Edit `server\.env` file:
   ```
   VIRUSTOTAL_API_KEY=your_actual_api_key_here
   ```

### Default Ports:
- **Frontend**: http://localhost:3000
- **Backend**: http://localhost:5001

## 🎯 Features Overview

### 🔍 Detection Capabilities:
- **VirusTotal Integration**: Community-based threat detection
- **Python Static Analysis**: Custom pattern matching and PE analysis
- **Family Classification**: Identifies malware types (Trojan, Ransomware, etc.)
- **Explainable AI**: Shows exact suspicious content found

### 🎨 User Interface:
- **GitHub-Style Dark Theme**: Professional appearance
- **VirusTotal-Style Results**: Circular scoring and vendor tables
- **Responsive Design**: Works on desktop and mobile
- **Tabbed Interface**: Organized result presentation

### 🚀 Technical Stack:
- **Frontend**: React.js with modern CSS
- **Backend**: Node.js with Express
- **Scanner**: Python with static analysis libraries
- **API**: VirusTotal v3 integration

## 👥 Development Team

- **Aditya Pawade**: adityapawade30@gmail.com
- **Suyash Jadhav**: jadhavsuyash54@gmail.com

## 📞 Support

For issues or questions:
1. Check `HOW_TO_RUN.md` for detailed instructions
2. Verify all dependencies are installed correctly
3. Ensure both servers are running on correct ports
4. Contact developers via email for additional support

## 🏆 Project Status: ✅ FULLY FUNCTIONAL

- ✅ Frontend: Enhanced styling and responsive design
- ✅ Backend: VirusTotal and Python scanner integration
- ✅ Database: File-based storage for analysis results
- ✅ Testing: Comprehensive test files provided
- ✅ Documentation: Complete setup and usage guides
- ✅ Error Handling: Robust error management
- ✅ Security: Input validation and file size limits

---

**Happy Scanning! 🛡️ Stay Secure! 🔒**