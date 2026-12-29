@echo off
setlocal
cd /d "%~dp0"

:: Runs the Rust modules one after the other: what changed since the last
:: scan (A4), a new scan (A1), what's wrong (A2), and what can be fixed (A3).
:: Changes no settings. Put the five .exe files next to this file first.
for %%F in (a1_discovery a2_rules a3_fix a4_rollback a6_cache) do if not exist %%F.exe (
    echo %%F.exe was not found next to this file.
    pause
    exit /b 1
)

net session >nul 2>&1
if %errorlevel% neq 0 (
    echo Requesting Administrator rights...
    if "%~1"=="" (
        powershell -Command "Start-Process '%~f0' -Verb RunAs"
    ) else (
        powershell -Command "Start-Process '%~f0' -ArgumentList '%~1' -Verb RunAs"
    )
    exit /b
)

:: `run_scan_rust.bat fast` skips the slower internet and broadcast checks.
set SKIP_FLAGS=
if /i "%~1"=="fast" set SKIP_FLAGS=--no-traceroute --no-pmtu --no-throughput --no-nat-type --no-captive-portal --no-mdns --no-dhcp-probe

:: This has to come before the new scan, which becomes the one to compare with.
if exist network_cache.db (
    echo === A4: what changed since the last scan ===
    a4_rollback.exe --diff
    echo.
)

echo === A1: scanning ===
a1_discovery.exe --cache %SKIP_FLAGS%
echo.

echo === A2: what's wrong ===
a2_rules.exe --cache
echo.

echo === A3: what can be fixed ===
a3_fix.exe --list
echo.

pause
