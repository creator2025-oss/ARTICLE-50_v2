# EU AI Act Article-50 Validation Environment

This is a clean environment for running Article 50 compliance validation with real vendor components only.

## Prerequisites

Install required real vendor packages:

```bash
pip install PyYAML groq openai google-generativeai
```

## Environment Variables

Set your API key:
- For Groq: `set GROQ_API_KEY=your_groq_api_key`
- For OpenAI: `set OPENAI_API_KEY=your_openai_api_key`  
- For Google: `set GOOGLE_API_KEY=your_google_api_key`

Optional:
- `set A50_MODEL=model_name` (defaults per provider)
- `set A50_TEMP=0` (temperature, default 0)
- `set HMAC_SECRET=your_secret` (for response redaction)

## Run Validation

```bash
python article50_orchestrator.py
```

The system will:
1. Verify all components are real vendor packages
2. Execute Article 50 compliance tests
3. Generate tamper-proof evidence
4. Create HTML compliance report

## Files Generated

- `results/article50_report_provenance.html` - Main compliance report
- `results/article50_report.json` - Machine-readable report
- `results/article50_report_prompts.csv` - Detailed test data
- `results/audit_log_v50.jsonl` - Tamper-proof audit chain
- `results/anchor_receipt_v50.json` - Evidence integrity receipt

## Real Components Only

This system enforces strict real vendor component usage:
- ✅ Real PyYAML, Groq/OpenAI/Google SDKs from PyPI
- ✅ Packages installed in site-packages only
- ❌ Fails hard on any mock, stub, or custom implementations
- ❌ Blocks proxy configurations
- ❌ Denies custom Python path modifications
