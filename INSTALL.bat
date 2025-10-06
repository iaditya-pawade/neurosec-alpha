@echo off
REM MERN Malware Scanner - Installation Script for Windows
REM This script will install all necessary dependencies

echo ====================================================
echo     MERN Malware Scanner - Installation Script
echo ====================================================
echo.

REM Check if Node.js is installed
node --version >nul 2>&1
if errorlevel 1 (
    echo ERROR: Node.js is not installed or not in PATH
    echo Please install Node.js from https://nodejs.org/
    echo Then run this script again.
    pause
    exit /b 1
)

REM Check if Python is installed
python --version >nul 2>&1
if errorlevel 1 (
    echo ERROR: Python is not installed or not in PATH
    echo Please install Python from https://python.org/
    echo Then run this script again.
    pause
    exit /b 1
)

echo Node.js version:
node --version

echo Python version:
python --version
echo.

echo Installing dependencies...
echo.

REM Install backend dependencies
echo [1/4] Installing backend Node.js dependencies...
cd /d "%~dp0server"
call npm install
if errorlevel 1 (
    echo ERROR: Failed to install backend dependencies
    pause
    exit /b 1
)

echo [2/4] Installing Python dependencies...
pip install python-magic pefile requests
pip install python-magic-bin
if errorlevel 1 (
    echo WARNING: Some Python packages may have failed to install
    echo This might not affect core functionality
)

REM Install frontend dependencies
echo [3/4] Installing frontend Node.js dependencies...
cd /d "%~dp0client"
call npm install
if errorlevel 1 (
    echo ERROR: Failed to install frontend dependencies
    pause
    exit /b 1
)

REM Go back to root directory
cd /d "%~dp0"

echo [4/4] Creating environment file...
if not exist "server\.env" (
    echo VIRUSTOTAL_API_KEY=your_api_key_here > server\.env
    echo Created server\.env file
    echo IMPORTANT: Please edit server\.env and add your VirusTotal API key
) else (
    echo Environment file already exists
)

echo.
echo ====================================================
echo           Installation completed successfully!
echo ====================================================
echo.
echo Next steps:
echo 1. Get a free VirusTotal API key from https://www.virustotal.com/gui/join-us
echo 2. Edit server\.env file and replace 'your_api_key_here' with your actual API key
echo 3. Run START.bat to launch the application
echo.
echo Files created:
echo - server\.env (configure your API key here)
echo - All dependencies installed
echo.
echo For detailed instructions, see HOW_TO_RUN.md
echo ====================================================

pause