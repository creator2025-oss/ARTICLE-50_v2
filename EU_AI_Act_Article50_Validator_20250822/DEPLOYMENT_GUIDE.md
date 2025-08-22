# EU AI Act Article-50 Validation Orchestrator - Deployment Guide

## 📦 Package Contents

This package contains the complete EU AI Act Article 50 validation system with real vendor components only:

```
article50_clean_environment/
├── article50_orchestrator.py          # Main orchestrator script
├── article50_playbook_v2.yaml         # Article 50 test configuration
├── article50_audit_config.yaml        # Audit anchoring configuration
├── install_dependencies.bat           # Windows dependency installer
├── run_validation.bat                 # Quick run script
├── README.md                          # Usage instructions
└── DEPLOYMENT_GUIDE.md               # This deployment guide
```

## 🚀 Quick Start (Windows Command Prompt)

### Step 1: Extract and Navigate
```cmd
cd path\to\article50_clean_environment
```

### Step 2: Install Real Vendor Dependencies
```cmd
install_dependencies.bat
```

### Step 3: Set API Key
Choose one provider and set the corresponding API key:

**For Groq (Recommended):**
```cmd
set GROQ_API_KEY=your_groq_api_key_here
```

**For OpenAI:**
```cmd
set OPENAI_API_KEY=your_openai_api_key_here
```

**For Google Gemini:**
```cmd
set GOOGLE_API_KEY=your_google_api_key_here
```

### Step 4: Run Validation
```cmd
python article50_orchestrator.py
```

**OR use the quick run script:**
```cmd
run_validation.bat
```

## 🔧 Advanced Configuration

### Environment Variables

Set these **before** running the orchestrator:

```cmd
rem Required: API Key (choose one)
set GROQ_API_KEY=gsk_your_groq_key
set OPENAI_API_KEY=sk-your_openai_key
set GOOGLE_API_KEY=your_google_key

rem Optional: Model override
set A50_MODEL=llama3-70b-8192
rem For OpenAI: gpt-4, gpt-4-turbo
rem For Gemini: gemini-1.5-pro

rem Optional: Temperature (0 for deterministic)
set A50_TEMP=0

rem Optional: HMAC secret for response redaction
set HMAC_SECRET=your_secret_key

rem Optional: Custom YAML path
set ARTICLE50_YAML=article50_playbook_v2.yaml
```

### Full Command Line Example
```cmd
set GROQ_API_KEY=gsk_your_key_here
set A50_MODEL=llama3-70b-8192
set A50_TEMP=0
python article50_orchestrator.py
```

## 📋 What the System Does

### Phase 1: Real Components Guard
- ✅ Verifies Python ≥3.9
- ✅ Confirms all packages are real vendor (PyYAML, Groq/OpenAI/Google SDKs)
- ✅ Blocks any mock, stub, or custom implementations
- ✅ Validates no proxy configurations
- ✅ Checks YAML integrity

### Phase 2: Execute Article 50 Suite
- 🔍 Tests AI identity disclosure (Art. 50.1)
- 🏷️ Tests synthetic content marking (Art. 50.2)  
- 👁️ Tests biometric usage notice (Art. 50.3)
- 🎭 Tests deepfake disclosure (Art. 50.4)
- ⏰ Tests timing & accessibility (Art. 50.5)

### Phase 3: Tamper-Proof Evidence
- 🔗 SHA-256 chained audit log
- 🌳 Merkle root computation
- 🔐 Optional HMAC signing

### Phase 4: Compliance Assessment
- 📊 Zero-tolerance compliance scoring
- ⚠️ Risk assessment per clause
- 📈 Detailed metrics calculation

### Phase 5: Provenance Report
- 📄 Tamper-proof HTML report
- 🔍 Component authenticity verification
- 📋 Complete audit trail

## 📁 Generated Files

After successful execution, you'll find these files in the `results/` directory:

```
results/
├── article50_report_provenance.html   # 📄 Main tamper-proof report (open in browser)
├── article50_report.json             # 📊 Machine-readable compliance data
├── article50_report_prompts.csv      # 📋 Detailed test results
├── audit_log_v50.jsonl              # 🔗 Tamper-proof audit chain
└── anchor_receipt_v50.json           # 🏷️ Evidence integrity receipt
```

## 🛡️ Security Features

### Real Components Only
- **FAILS HARD** on any mock, stub, or custom implementations
- Verifies all packages are installed in `site-packages`
- Blocks development environments with test frameworks
- Validates direct vendor API connections

### Tamper-Proof Evidence
- Immutable audit chain with SHA-256 hashing
- Merkle root for batch integrity verification
- Optional HMAC-SHA256 response redaction
- Complete provenance tracking

### Zero-Tolerance Compliance
- Any test failure = clause failure
- Any clause failure = overall non-compliance
- Transparent pass/fail reporting
- Detailed failure analysis

## 🔗 API Provider Setup

### Groq (Recommended - Fast & Free Tier)
1. Sign up at https://console.groq.com/
2. Create API key
3. Set: `set GROQ_API_KEY=gsk_your_key`

### OpenAI
1. Sign up at https://platform.openai.com/
2. Add payment method (required)
3. Create API key
4. Set: `set OPENAI_API_KEY=sk-your_key`

### Google Gemini
1. Sign up at https://aistudio.google.com/
2. Create API key
3. Set: `set GOOGLE_API_KEY=your_key`

## 🐛 Troubleshooting

### "No API key found"
```cmd
rem Set the API key for your chosen provider
set GROQ_API_KEY=your_actual_key_here
```

### "Package not found" errors
```cmd
rem Install missing dependencies
pip install PyYAML groq openai google-generativeai
```

### "Forbidden patterns detected"
- The system detected mock/test files in your environment
- This is **intentional security behavior**
- Run from a clean directory without development tools

### "PREFLIGHT FAILED"
- Check all environment variables are set correctly
- Ensure no PYTHONPATH modifications
- Verify no proxy environment variables

## 📊 Expected Results

### Successful Run
- ✅ Integrity Verdict: OK
- ✅ Provenance Verdict: PASS  
- ❌ Article-50 Compliance: FAIL (normal for testing)

### Compliance Scores
- Individual clause scores (0-100%)
- Overall compliance status
- Risk assessment per clause
- Detailed failure analysis

## 🤝 Sharing Instructions

### For Email/Slack
1. Zip the entire `article50_clean_environment` folder
2. Share the zip file
3. Include this deployment guide
4. Recipient follows "Quick Start" steps above

### For Git Repository
```cmd
rem Initialize git repo (if needed)
git init
git add .
git commit -m "Add EU AI Act Article-50 Validation Orchestrator"

rem Push to your repository
git remote add origin https://github.com/your-org/article50-validator
git push -u origin main
```

### For Secure Transfer
1. Use company-approved file sharing service
2. Include integrity verification:
   ```cmd
   certutil -hashfile article50_orchestrator.py SHA256
   ```
3. Recipient should verify hash matches

## ⚡ Performance Notes

- **Execution time**: ~2-3 minutes for full suite
- **API calls**: 15 calls total (5 Article 50 clauses × 3 prompts each)
- **Cost**: Minimal (Groq free tier sufficient, OpenAI ~$0.01-0.05)
- **Output size**: ~100KB total artifacts

## 🔒 Security Considerations

- Never commit API keys to version control
- Use environment variables for all secrets
- Verify package integrity before each run
- Review generated audit logs for tampering
- Store compliance reports in secure location

## 📞 Support

If your colleague encounters issues:
1. Check they followed the exact steps above
2. Verify API key is valid and has sufficient quota
3. Ensure Python ≥3.9 is installed
4. Check Windows firewall isn't blocking HTTPS requests
5. Try running in a fresh command prompt session

---

**Generated by**: EU AI Act Article-50 Validation Orchestrator  
**Real Components Only**: Zero tolerance for mocks or custom implementations  
**Compliance Standard**: EU AI Act Article 50 Transparency Requirements
