@echo off
chcp 65001 >nul
set PYTHONUTF8=1
cd /d "%~dp0"
set FAILED=0

echo ============================================================
echo  1. TESTS + COVERAGE
echo     python -m pytest --cov=pwdchecker --cov-report=term-missing -q
echo     Coverage is measured by the same pytest command.
echo ============================================================
python -m pytest --cov=pwdchecker --cov-report=term-missing --cov-fail-under=100 -q
if errorlevel 1 goto tests_failed

echo.
echo ============================================================
echo  2. PYLINT - code quality and style
echo     python -m pylint pwdchecker/
echo ============================================================
python -m pylint pwdchecker/
if errorlevel 1 goto pylint_failed

echo.
echo ============================================================
echo  3. BANDIT - security issues
echo     python -m bandit -r pwdchecker/
echo ============================================================
python -m bandit -r pwdchecker/
if errorlevel 1 goto bandit_failed

goto summary

:tests_failed
echo.
echo [FAIL] Tests failed or coverage is below 100%%.
set FAILED=1
goto summary

:pylint_failed
echo.
echo [FAIL] pylint found issues (score below 10.00/10).
set FAILED=1
goto summary

:bandit_failed
echo.
echo [FAIL] bandit found potential vulnerabilities.
set FAILED=1
goto summary

:summary
echo.
echo ============================================================
if "%FAILED%"=="0" (
    echo  RESULT: ALL CHECKS PASSED
) else (
    echo  RESULT: ERRORS FOUND - see output above
)
echo ============================================================
pause
exit /b %FAILED%
