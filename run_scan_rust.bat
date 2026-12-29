@echo off
setlocal
cd /d "%~dp0"

:: Same as run_scan.bat, but A1 is the Rust program. Put a1_discovery.exe
:: next to this file first. A2 and A4 are still Python, and A4 still uses
:: the Python A1 to read this PC's live settings, so keep that file too.
if not exist a1_discovery.exe (
    echo a1_discovery.exe was not found next to this file.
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

echo === Running A1 (Discovery, Rust) ===
a1_discovery.exe --cache %SKIP_FLAGS%
echo.

echo === Running A2 (Rule Engine) ===
python a2_rule_engine_v0.9.0.py --cache
echo.

echo === Running A4 (Diff against last scan) ===
python a4_snapshot_rollback_v0.4.0.py --diff
echo.

pause
