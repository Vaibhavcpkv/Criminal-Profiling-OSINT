@echo off
REM ============================================================
REM  OSINT Profiler v2.0 — Automated Test Runner
REM  Runs the full unit test suite and generates HTML reports.
REM ============================================================

echo.
echo ============================================================
echo   OSINT Profiler v2.0 - Unit Test Suite
echo ============================================================
echo.

cd /d "%~dp0"

REM Activate venv
call .venv\Scripts\activate.bat

REM Create reports directory
if not exist "test_reports" mkdir test_reports

REM Run pytest with all reports
python -m pytest tests/ ^
    --html=test_reports/report.html ^
    --self-contained-html ^
    --cov=app --cov=modules --cov=utils --cov=core ^
    --cov-report=html:test_reports/coverage_html ^
    --cov-report=term-missing ^
    --ignore=tests/test_final_audit.py ^
    -v

echo.
echo ============================================================
echo   Test run complete.
echo.
echo   Reports:
echo     test_reports\report.html          (test results)
echo     test_reports\coverage_html\index.html  (code coverage)
echo ============================================================
echo.

pause
