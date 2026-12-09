@echo off
rem Environment set-up for codescan on Windows. Uses no internet connection.
rem Double-click this file, or run it from the Command Prompt.
setlocal
cd /d "%~dp0"

python --version >nul 2>nul
if not errorlevel 1 goto have_python
py -3 --version >nul 2>nul
if not errorlevel 1 goto have_py

rem Python is missing. Look for an offline installer placed next to this file.
set "INSTALLER="
for %%f in (python-3*.exe) do set "INSTALLER=%%f"
if not defined INSTALLER goto no_python

echo Python was not found. Installing it from %INSTALLER% (no internet needed)...
"%INSTALLER%" /quiet InstallAllUsers=0 PrependPath=1 Include_launcher=1
if errorlevel 1 goto install_failed
echo.
echo Python is installed. Close this window, open a new one, and run setup.bat again.
goto end

:have_python
python setup_env.py
goto end

:have_py
py -3 setup_env.py
goto end

:no_python
echo Python was not found on this computer.
echo.
echo To set up without internet on this computer:
echo   1. On any computer with internet, download the Windows installer
echo      for Python 3.8 or newer from python.org (a file named like
echo      python-3.x.x-amd64.exe).
echo   2. Copy that file into this folder, next to setup.bat.
echo   3. Run setup.bat again. It will install Python from that file.
goto end

:install_failed
echo The Python installer reported an error. Run %INSTALLER% by hand,
echo tick "Add python.exe to PATH", then run setup.bat again.

:end
echo.
pause
endlocal
