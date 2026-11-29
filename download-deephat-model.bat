@echo off
setlocal EnableExtensions

rem Download DeepHat-V1-7B (GGUF) next to this script and verify it.
rem The app scans its own folder (and local/ or models/) for *.gguf files.
rem
rem Usage:
rem   download-deephat-model.bat [Q4_K_M^|Q3_K_M^|IQ4_XS^|Q2_K] [destination-folder]

set "SCRIPT_DIR=%~dp0"
if "%SCRIPT_DIR:~-1%"=="\" set "SCRIPT_DIR=%SCRIPT_DIR:~0,-1%"

set "QUANT=%~1"
if "%QUANT%"=="" set "QUANT=Q4_K_M"

set "OUTDIR=%~2"
if "%OUTDIR%"=="" set "OUTDIR=%SCRIPT_DIR%"
if "%OUTDIR:~-1%"=="\" set "OUTDIR=%OUTDIR:~0,-1%"

if /i "%QUANT%"=="Q4_K_M" (
  set "SHA=42e0c2cf595cd9fa93d723b416d33a3a0ccb9b87866067d0f152a97e053a2419"
  set "SIZE=4683075200"
  goto :quant_ready
)
if /i "%QUANT%"=="Q3_K_M" (
  set "SHA=ac152881a9dfa27e9fa6de216ab0ff0f171cb346b6bdff76b240d85d685fc0c3"
  set "SIZE=3808392832"
  goto :quant_ready
)
if /i "%QUANT%"=="IQ4_XS" (
  set "SHA=813c424a137819e2148ac71ecd87c0b8c7e4664d701d5554310e9ae79e69a062"
  set "SIZE=4250300032"
  goto :quant_ready
)
if /i "%QUANT%"=="Q2_K" (
  set "SHA=98e5b4d1215ecd3f4c7e11e5e7a93f1f4660bc6cbb57549f2eb1da4f768eefce"
  set "SIZE=3015941760"
  goto :quant_ready
)

echo Unknown quantization: %QUANT%
echo Use one of: Q4_K_M, Q3_K_M, IQ4_XS, Q2_K
exit /b 2

:quant_ready
set "URL=https://huggingface.co/mradermacher/DeepHat-V1-7B-GGUF/resolve/main/DeepHat-V1-7B.%QUANT%.gguf"
set "OUT=%OUTDIR%\DeepHat-V1-7B.%QUANT%.gguf"

where curl >nul 2>nul
if errorlevel 1 (
  echo curl.exe is required but was not found on this machine.
  exit /b 3
)

if not exist "%OUTDIR%" mkdir "%OUTDIR%"

echo DeepHat-V1-7B (%QUANT%) -^> %OUT%
if exist "%OUT%" (
  call :check_hash
  if defined HASHOK (
    echo Already downloaded and verified.
    goto :done
  )
  echo Existing file found; resuming the download...
)

curl.exe -L --fail --retry 3 --retry-delay 5 -C - -o "%OUT%" "%URL%"
if errorlevel 1 (
  echo Resume failed; restarting the download from zero...
  del /f /q "%OUT%" >nul 2>nul
  curl.exe -L --fail --retry 3 --retry-delay 5 -o "%OUT%" "%URL%"
  if errorlevel 1 (
    echo Download failed.
    exit /b 4
  )
)

call :check_hash
if not defined HASHOK (
  echo Hash mismatch. The file may be incomplete or corrupted:
  echo   %OUT%
  echo Delete it and run this script again.
  exit /b 5
)

:done
echo.
echo Downloaded and verified: %OUT% (%SIZE% bytes expected)
echo.
echo Next steps:
echo   1. Run the app from this folder.
echo   2. Open Members -^> Local GGUF models -^> Refresh models -^> Use as default.
echo.
echo The app scans its own folder and the local/ folder for .gguf files.
exit /b 0

:check_hash
set "HASHOK="
set "HASH="
for /f "delims=" %%H in ('certutil -hashfile "%OUT%" SHA256 ^| findstr /v ":"') do (
  if not defined HASH set "HASH=%%H"
)
set "HASH=%HASH: =%"
if /i "%HASH%"=="%SHA%" set "HASHOK=1"
exit /b 0
