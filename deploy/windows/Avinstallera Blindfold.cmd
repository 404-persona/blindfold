@echo off
rem Avinstallera Blindfold.cmd: dubbelklicka for att ta bort Blindfold.
rem
rem Filen startar Windows PowerShell (64-bitars) med avinstallera.ps1 ur samma
rem mapp som den har filen, med -ExecutionPolicy Bypass och -Fonster.
rem avinstallera.ps1 ber sjalv Windows om administratorsrattigheter, sager hur det
rem gick och vantar pa en tangent. Flaggor efter filnamnet skickas vidare
rem till avinstallera.ps1.
rem
rem Texten i den har filen ar bara ASCII, eftersom cmd.exe laser den i
rem konsolens teckentabell. Alla meddelanden pa svenska skrivs av PowerShell.
setlocal DisableDelayedExpansion
set "BF_PS=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"
rem En 32-bitars cmd.exe ser System32 som SysWOW64; Sysnative ar 64-bitars.
if exist "%SystemRoot%\Sysnative\WindowsPowerShell\v1.0\powershell.exe" set "BF_PS=%SystemRoot%\Sysnative\WindowsPowerShell\v1.0\powershell.exe"
if not exist "%~dp0avinstallera.ps1" goto saknas
if not exist "%BF_PS%" goto ingenps
"%BF_PS%" -NoProfile -ExecutionPolicy Bypass -File "%~dp0avinstallera.ps1" -Fonster %*
set "BF_KOD=%ERRORLEVEL%"
rem 0 och 2: PowerShell har redan visat resultatet och vantat pa en tangent.
if "%BF_KOD%"=="0" exit /b 0
if "%BF_KOD%"=="2" exit /b 2
echo.
echo Blindfold: PowerShell avslutades med felkod %BF_KOD%. Se meddelandet ovan.
pause
exit /b %BF_KOD%

:saknas
echo Blindfold: filen avinstallera.ps1 saknas i mappen
echo "%~dp0"
echo Packa upp hela zip-filen med Extrahera alla och dubbelklicka sedan
echo pa filen i den uppackade mappen.
pause
exit /b 1

:ingenps
echo Blindfold: Windows PowerShell saknas: %BF_PS%
pause
exit /b 1
