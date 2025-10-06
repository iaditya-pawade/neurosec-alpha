@echo off
echo Installing YARA for Windows...
echo.
echo This script will attempt to install YARA python bindings.
echo If this fails, you'll need to install Visual Studio Build Tools first.
echo.
pause

echo Step 1: Installing Microsoft Visual C++ Build Tools (if needed)
echo You can download from: https://visualstudio.microsoft.com/visual-cpp-build-tools/
echo.

echo Step 2: Installing YARA Python package
pip install --upgrade pip
pip install yara-python

echo Step 3: Testing YARA installation
python -c "import yara; print('YARA successfully installed!')"

echo.
echo If successful, restart your server to enable YARA scanning.
pause