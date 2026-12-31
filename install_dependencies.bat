@echo off
echo Installing AppLock Guard Python dependencies...
python --version >nul 2>&1
if errorlevel 1 (
    echo ERROR: Python 3 is not installed or not on PATH. Install Python 3.11+ from python.org first.
    pause
    exit /b 1
)
python -m pip install --upgrade pip
python -m pip install -r "%~dp0requirements.txt"
if errorlevel 1 (
    echo ERROR: Failed to install dependencies.
    pause
    exit /b 1
)
echo.
echo Done! Double-click start_applock.vbs to launch AppLock Guard.
pause
