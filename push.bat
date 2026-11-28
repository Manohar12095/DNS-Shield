@echo off
chcp 65001 >nul
setlocal enabledelayedexpansion

title GitHub Push - DNS Shield

set "REPO_URL=https://github.com/Manohar12095/DNS-Shield.git"

echo ============================================================
echo        PUSHING CODE TO GITHUB REPOSITORY
echo   %REPO_URL%
echo ============================================================
echo.

set "GIT_CMD=C:\Program Files\Git\cmd\git.exe"
if not exist "%GIT_CMD%" (
    set "GIT_CMD=git"
)

for /f "delims=" %%b in ('"%GIT_CMD%" rev-parse --abbrev-ref HEAD 2^>nul') do set "CURRENT_BRANCH=%%b"
if "%CURRENT_BRANCH%"=="" set "CURRENT_BRANCH=main"

set "COMMIT_MSG=%~1"
if "%COMMIT_MSG%"=="" (
    set /p COMMIT_MSG=Enter commit message ^(leave blank for default^): 
)
if "%COMMIT_MSG%"=="" (
    set "COMMIT_MSG=feat: update DNS Shield AI Chat Box, URL Scanner, and branding"
)

echo [*] Current branch: %CURRENT_BRANCH%
echo [*] Ensuring remote origin points to %REPO_URL%...
"%GIT_CMD%" remote get-url origin >nul 2>&1
if errorlevel 1 (
    "%GIT_CMD%" remote add origin %REPO_URL%
) else (
    "%GIT_CMD%" remote set-url origin %REPO_URL%
)

echo [*] Staging changes...
"%GIT_CMD%" add -A

"%GIT_CMD%" diff --cached --quiet
if errorlevel 1 (
    echo [*] Committing staged changes...
    "%GIT_CMD%" commit -m "%COMMIT_MSG%"
    if errorlevel 1 (
        echo [X] Commit failed. Configure git user.name and user.email and retry.
        pause
        exit /b 1
    )
) else (
    echo [*] No new changes to commit.
)

echo [*] Pushing branch "%CURRENT_BRANCH%" to origin...
echo [!] If prompted, please complete GitHub sign-in in your browser.
echo.
"%GIT_CMD%" push -u origin "%CURRENT_BRANCH%"

echo.
if errorlevel 1 (
    echo [X] Push failed. Check your GitHub permissions/sign-in above.
    pause
    exit /b 1
)

echo ============================================================
echo  [OK] Successfully pushed "%CURRENT_BRANCH%" to GitHub!
echo ============================================================

if /I not "%CURRENT_BRANCH%"=="main" (
    echo.
    where gh >nul 2>&1
    if not errorlevel 1 (
        echo [*] Creating Pull Request via GitHub CLI...
        gh pr create --base main --head "%CURRENT_BRANCH%" --fill
    ) else (
        echo [*] Open this URL in your browser to create the Pull Request:
        echo     https://github.com/Manohar12095/DNS-Shield/compare/main...%CURRENT_BRANCH%?expand=1
    )
)

echo.
pause
