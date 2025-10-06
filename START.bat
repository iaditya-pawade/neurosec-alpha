@echo off
REM MERN Malware Scanner - Quick Start Script for Windows
REM This script will start both frontend and backend servers

echo ====================================================
echo        MERN Malware Scanner - Quick Start
echo ====================================================
echo.

REM Check if Node.js is installed
node --version >nul 2>&1
if errorlevel 1 (
    echo ERROR: Node.js is not installed or not in PATH
    echo Please install Node.js from https://nodejs.org/
    pause
    exit /b 1
)

REM Check if Python is installed
python --version >nul 2>&1
if errorlevel 1 (
    echo ERROR: Python is not installed or not in PATH
    echo Please install Python from https://python.org/
    pause
    exit /b 1
)

echo Node.js and Python detected. Starting servers...
echo.

REM Start backend server in new window
echo Starting backend server...
start "MERN Malware Scanner - Backend" cmd /k "cd /d \"%~dp0server\" && echo Starting backend on http://localhost:5001 && node server.js"

REM Wait a moment for backend to start
timeout /t 3 /nobreak >nul

REM Start frontend server in new window
echo Starting frontend server...
start "MERN Malware Scanner - Frontend" cmd /k "cd /d \"%~dp0client\" && echo Starting frontend on http://localhost:3000 && npm start"

echo.
echo ====================================================
echo Both servers are starting...
echo.
echo Frontend: http://localhost:3000
echo Backend:  http://localhost:5001
echo.
echo The browser should open automatically.
echo If not, manually navigate to http://localhost:3000
echo.
echo To stop the servers, close both terminal windows.
echo ====================================================

pause