@echo off
setlocal
cd /d "%~dp0"

echo Ensuring Drac icon asset exists...
py -c "from core.icons import ensure_app_ico; ensure_app_ico()"
if errorlevel 1 (
  echo Failed to generate assets\drac.ico!
  exit /b 1
)

echo Building Drac.exe with PyInstaller...
py -m PyInstaller --noconfirm --clean ^
  --onefile ^
  --windowed ^
  --noconsole ^
  --uac-admin ^
  --icon="assets\drac.ico" ^
  --add-data "GUI;GUI" ^
  --add-data "assets;assets" ^
  --collect-submodules winrt ^
  --collect-data pydivert ^
  --hidden-import pydivert ^
  --hidden-import pythoncom ^
  --hidden-import pywintypes ^
  --hidden-import win32com.client ^
  --hidden-import win32serviceutil ^
  --hidden-import pystray._win32 ^
  --name "Drac" ^
  main.py

if errorlevel 1 (
  echo.
  echo Build failed! Check the output above.
  exit /b 1
)

echo.
echo Build succeeded: dist\Drac.exe
endlocal
