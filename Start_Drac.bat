@echo off
setlocal
cd /d "%~dp0"

where pyw >nul 2>&1
if %errorlevel%==0 (
  start "" pyw "%~dp0main.py" %*
  exit /b 0
)

where pythonw >nul 2>&1
if %errorlevel%==0 (
  start "" pythonw "%~dp0main.py" %*
  exit /b 0
)

where py >nul 2>&1
if %errorlevel%==0 (
  start "" py "%~dp0main.py" %*
  exit /b 0
)

where python >nul 2>&1
if %errorlevel%==0 (
  start "" python "%~dp0main.py" %*
  exit /b 0
)

echo Python 3 was not found on PATH. Please install Python 3.10+ and run: pip install -r requirements.txt
pause
exit /b 1
