@echo off
echo Installing Website All Details Finder...
echo.

REM Check if Python is installed
python --version >nul 2>&1
if errorlevel 1 (
    echo Error: Python is not installed or not in PATH
    echo Please install Python 3.7+ from https://python.org
    pause
    exit /b 1
)

echo Python found. Installing dependencies...
pip install -r requirements.txt

if errorlevel 1 (
    echo Error: Failed to install dependencies
    pause
    exit /b 1
)

echo.
echo Installation completed successfully!
echo.
echo Usage examples:
echo   python website_scanner.py https://example.com
echo   python website_scanner.py example.com
echo   python website_scanner.py 192.168.1.1
echo.
pause
