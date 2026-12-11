@echo off
chcp 65001 >nul
set PYTHONUTF8=1
cd /d "%~dp0"
echo === TESTS + COVERAGE ===
python -m pytest --cov=src --cov-report=term-missing -q
echo.
echo === PYLINT ===
python -m pylint src/
echo.
echo === BANDIT ===
python -m bandit -r src/
echo.
pause
