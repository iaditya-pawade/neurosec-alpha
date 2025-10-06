# Test Files for MERN Malware Scanner

This folder contains various test files to demonstrate the malware scanning capabilities of the application.

## 📁 Test File Categories

### ✅ Clean Files (Should be detected as safe)
- `clean-document.txt` - Simple text document
- `clean-image.jpg` - Sample image file
- `clean-script.py` - Legitimate Python script

### ⚠️ Suspicious Files (Should trigger warnings)
- `suspicious-script.bat` - Batch file with suspicious patterns
- `suspicious-powershell.ps1` - PowerShell script with potential risks
- `suspicious-executable.exe` - Simulated suspicious executable

### 🔴 High-Risk Files (Should be flagged as malicious)
- `malware-sample.txt` - Text file with malware signatures
- `trojan-simulation.exe` - Simulated trojan patterns
- `ransomware-pattern.js` - JavaScript with ransomware-like patterns

## 🧪 How to Test

1. **Start the application** (both backend and frontend servers)
2. **Open** http://localhost:3000 in your browser
3. **Upload** any file from this folder
4. **Observe** the detection results and explanations

## ⚠️ Important Notes

- These are **SIMULATION FILES** for testing purposes only
- No actual malware is contained in these files
- They are designed to trigger the scanner's detection patterns
- Safe to use in any environment

## 📊 Expected Results

### Clean Files:
- Should show "Clean" verdict
- Low or no suspicious indicators
- Green scoring indicators

### Suspicious Files:
- Should show "Suspicious" verdict
- Some warning indicators
- Yellow/Orange scoring

### High-Risk Files:
- Should show "Malicious" verdict
- Multiple red flags and indicators
- Red scoring indicators

## 🔍 Testing Different Features

### VirusTotal Integration:
- Upload any file to see community detection results
- Observe vendor analysis tables

### Python Scanner:
- Check "Analysis" tab for detailed static analysis
- View suspicious patterns and explanations

### File Information:
- Check "File Info" tab for metadata
- View file size, type, and hash information

---

**Happy Testing! 🧪**