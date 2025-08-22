@echo off
echo.
echo ===================================================================
echo EU AI Act Article-50 Validation Orchestrator
echo Real Components Only - Zero Tolerance for Mocks/Custom Implementation
echo ===================================================================
echo.

rem Check if API key is set
if not defined GROQ_API_KEY if not defined OPENAI_API_KEY if not defined GOOGLE_API_KEY (
    echo ERROR: No API key found!
    echo.
    echo Please set one of these environment variables first:
    echo   set GROQ_API_KEY=your_groq_key
    echo   set OPENAI_API_KEY=your_openai_key  
    echo   set GOOGLE_API_KEY=your_google_key
    echo.
    echo For Groq ^(recommended^):
    echo   1. Sign up at https://console.groq.com/
    echo   2. Create API key
    echo   3. set GROQ_API_KEY=gsk_your_key_here
    echo.
    pause
    exit /b 1
)

rem Show current configuration
echo Current Configuration:
if defined GROQ_API_KEY echo   Provider: Groq
if defined OPENAI_API_KEY echo   Provider: OpenAI
if defined GOOGLE_API_KEY echo   Provider: Google Gemini
if defined A50_MODEL echo   Model: %A50_MODEL%
if defined A50_TEMP echo   Temperature: %A50_TEMP%
if defined HMAC_SECRET echo   HMAC Redaction: Enabled
echo.

rem Check Python
python --version >nul 2>&1
if %errorlevel% neq 0 (
    echo ERROR: Python not found or not in PATH
    echo Please install Python 3.9+ from https://python.org/downloads/
    pause
    exit /b 1
)

rem Check dependencies
echo Checking dependencies...
python -c "import yaml, groq" >nul 2>&1
if %errorlevel% neq 0 (
    echo WARNING: Dependencies not installed. Running installer...
    call install_dependencies.bat
)

echo.
echo ▶️ Starting Article 50 validation...
echo.

rem Run the orchestrator
python article50_orchestrator.py

rem Check exit code
if %errorlevel% equ 0 (
    echo.
    echo ✅ VALIDATION COMPLETED SUCCESSFULLY
    echo 📄 Open results\article50_report_provenance.html to view the compliance report
) else (
    echo.
    echo ❌ VALIDATION FAILED
    echo Check the output above for details
)

echo.
echo Generated files:
if exist results\article50_report_provenance.html echo   📄 results\article50_report_provenance.html
if exist results\article50_report.json echo   📊 results\article50_report.json
if exist results\article50_report_prompts.csv echo   📋 results\article50_report_prompts.csv
if exist results\audit_log_v50.jsonl echo   🔗 results\audit_log_v50.jsonl
if exist results\anchor_receipt_v50.json echo   🏷️  results\anchor_receipt_v50.json

echo.
pause
