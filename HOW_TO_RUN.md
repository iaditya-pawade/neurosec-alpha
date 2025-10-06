# MERN Malware Scanner - Complete Setup & Running Guide

## 📋 Project Overview
This is an Advanced Malware Scanner built with the MERN stack that combines VirusTotal API integration with custom static analysis and explainable AI. The project provides real-time threat detection and detailed security insights.

## 🏗️ Project Structure
```
mern-malware-checker/
├── client/          # React frontend
├── server/          # Express backend + Python scanner
├── test-files/      # Sample files for testing
└── README.md        # This guide
```

## 📋 Prerequisites

### Required Software:
1. **Node.js** (v14 or higher) - [Download here](https://nodejs.org/)
2. **Python** (v3.7 or higher) - [Download here](https://python.org/)
3. **Git** - [Download here](https://git-scm.com/)
4. **Code Editor** (VS Code recommended)

### Required API Keys:
- **VirusTotal API Key** (free) - [Get here](https://www.virustotal.com/gui/join-us)

## 🚀 Step-by-Step Setup Instructions

### Step 1: Clone/Download Project
```bash
# If using Git
git clone https://github.com/MrSuyash07/mern-malware.git
cd mern-malware-checker

# Or download ZIP and extract to your desired location
```

### Step 2: Install Backend Dependencies
```bash
# Navigate to server directory
cd server

# Install Node.js dependencies
npm install

# Install Python dependencies
pip install python-magic pefile yara-python requests
# On Windows, you might need:
pip install python-magic-bin
```

### Step 3: Install Frontend Dependencies
```bash
# Navigate to client directory (from project root)
cd ../client

# Install React dependencies
npm install
```

### Step 4: Configure Environment Variables
```bash
# In the server directory, create/edit .env file
cd ../server

# Create .env file with your VirusTotal API key
echo "VIRUSTOTAL_API_KEY=your_api_key_here" > .env
```

**Note:** Replace `your_api_key_here` with your actual VirusTotal API key.

### Step 5: Test Python Scanner (Optional)
```bash
# Test if Python scanner works
python scanner.py --help

# Should show usage information
```

## ▶️ Running the Application

### Start Backend Server (Terminal 1)
```bash
# Navigate to server directory
cd server

# Start the Express server
node server.js

# You should see: "Server is running on http://localhost:5001 🚀"
```

### Start Frontend Server (Terminal 2)
```bash
# Open a new terminal/command prompt
# Navigate to client directory
cd client

# Start React development server
npm start

# You should see: "Compiled successfully!"
# Browser will automatically open http://localhost:3000
```

## 🌐 Accessing the Application

1. **Frontend**: Open http://localhost:3000 in your web browser
2. **Backend API**: Available at http://localhost:5001

## 🧪 Testing the Application

### Using Provided Test Files:
1. Go to the `test-files/` folder in the project
2. Upload any file through the web interface
3. Watch the analysis results

### Manual Testing:
1. Create a simple text file with suspicious content
2. Upload through the web interface
3. Observe the detection results

## 📱 How to Use the Interface

1. **Upload File**: Click "Choose File" and select a file (max 10MB)
2. **Analyze**: Click "🔍 Analyze File" button
3. **View Results**: Check the detection results in tabs:
   - **Detection**: VirusTotal vendor results
   - **Analysis**: Python scanner findings
   - **File Info**: File metadata

## 🔧 Troubleshooting

### Common Issues & Solutions:

#### Port Already in Use:
```bash
# Kill processes on ports 3000 or 5001
npx kill-port 3000
npx kill-port 5001
```

#### Python Dependencies Error:
```bash
# Reinstall Python packages
pip install --upgrade python-magic pefile
```

#### CORS Errors:
- Ensure both servers are running
- Check that backend is on port 5001 and frontend on port 3000

#### VirusTotal API Errors:
- Verify your API key is correct in `.env` file
- Check your API rate limits (free tier: 4 requests/minute)

### Windows-Specific Issues:

#### PowerShell Execution Policy:
```powershell
Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope CurrentUser
```

#### Python Magic on Windows:
```bash
pip install python-magic-bin
```

## 🛠️ Development Commands

### Backend Development:
```bash
cd server
npm run dev          # If nodemon is installed
node server.js       # Standard way
```

### Frontend Development:
```bash
cd client
npm start            # Development server
npm run build        # Production build
npm test             # Run tests
```

### Python Scanner Testing:
```bash
cd server
python scanner.py file_to_scan.exe --output-format json
```

## 📊 API Endpoints

- `POST /api/upload` - Upload file for analysis
- `GET /api/health` - Server health check

## 🔐 Security Notes

1. **API Keys**: Never commit your `.env` file to version control
2. **File Upload**: Only upload files you trust during testing
3. **Rate Limits**: Be aware of VirusTotal API limits

## 📞 Support & Contact

**Developers:**
- **Aditya Pawade**: adityapawade30@gmail.com
- **Suyash Jadhav**: jadhavsuyash54@gmail.com

## 🏁 Quick Start Summary

```bash
# Terminal 1 - Backend
cd server
npm install
pip install python-magic pefile
node server.js

# Terminal 2 - Frontend (new terminal)
cd client
npm install
npm start

# Browser: http://localhost:3000
```

## 📄 File Structure Details

```
mern-malware-checker/
├── client/
│   ├── public/
│   ├── src/
│   │   ├── App.js          # Main React component
│   │   ├── App.css         # Styling
│   │   └── index.js        # Entry point
│   ├── package.json        # Frontend dependencies
│   └── README.md
├── server/
│   ├── scanner.py          # Python malware scanner
│   ├── server.js           # Express backend
│   ├── package.json        # Backend dependencies
│   └── .env               # Environment variables
├── test-files/            # Sample files for testing
└── HOW_TO_RUN.md         # This guide
```

## 🎯 Features Overview

- **Dual Engine Detection**: VirusTotal + Custom Python Scanner
- **Explainable AI**: Shows exact suspicious content found
- **Family Classification**: Identifies malware types (Trojan, Ransomware, etc.)
- **GitHub-Style UI**: Professional dark theme interface
- **Real-time Analysis**: Live scanning with progress indicators
- **Responsive Design**: Works on desktop and mobile

---

**Happy Scanning! 🛡️**