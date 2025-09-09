#!/bin/bash

echo "Installing Website All Details Finder..."
echo

# Check if Python is installed
if ! command -v python3 &> /dev/null; then
    echo "Error: Python 3 is not installed"
    echo "Please install Python 3.7+ from your package manager"
    exit 1
fi

echo "Python found. Installing dependencies..."
pip3 install -r requirements.txt

if [ $? -ne 0 ]; then
    echo "Error: Failed to install dependencies"
    exit 1
fi

echo
echo "Installation completed successfully!"
echo
echo "Usage examples:"
echo "  python3 website_scanner.py https://example.com"
echo "  python3 website_scanner.py example.com"
echo "  python3 website_scanner.py 192.168.1.1"
echo
