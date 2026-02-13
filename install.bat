@echo off
echo ========================================
echo OSINT Profiler - Installation Script
echo ========================================
echo.

echo [1/5] Checking Python installation...
python --version
if errorlevel 1 (
    echo ERROR: Python is not installed!
    echo Please install Python 3.8 or higher from python.org
    pause
    exit /b 1
)
echo.

echo [2/5] Creating virtual environment...
python -m venv venv
if errorlevel 1 (
    echo ERROR: Failed to create virtual environment!
    pause
    exit /b 1
)
echo.

echo [3/5] Activating virtual environment...
call venv\Scripts\activate.bat
echo.

echo [4/5] Installing dependencies...
pip install --upgrade pip
pip install -r requirements.txt
if errorlevel 1 (
    echo ERROR: Failed to install dependencies!
    pause
    exit /b 1
)
echo.

echo [5/5] Creating necessary directories...
if not exist "data" mkdir data
if not exist "reports" mkdir reports
if not exist "logs" mkdir logs
if not exist "exports" mkdir exports
echo.

echo ========================================
echo Installation completed successfully!
echo ========================================
echo.
echo To run the application:
echo   1. Activate virtual environment: venv\Scripts\activate
echo   2. Run: python main.py
echo.
echo For API configuration:
echo   - Copy .env.example to .env
echo   - Add your API keys to .env file
echo.
pause
