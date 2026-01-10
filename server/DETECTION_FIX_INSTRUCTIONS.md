# NeuroSec Malware Scanner - API Configuration Instructions

## Critical Actions Required:

### 1. Configure VirusTotal API (ESSENTIAL)
- Visit: https://www.virustotal.com/gui/join-us
- Create free account 
- Get API key from: https://www.virustotal.com/gui/my-apikey
- Create `.env` file in server directory
- Add: `VIRUSTOTAL_API_KEY=your_actual_api_key_here`

### 2. Optional API Keys (Improve Detection):

#### Hybrid Analysis (Sandbox)
- Visit: https://www.hybrid-analysis.com/register
- Get API key and add: `HYBRID_ANALYSIS_API_KEY=your_key_here`

#### AlienVault OTX (Threat Intel)  
- Visit: https://otx.alienvault.com/
- Get API key and add: `OTX_API_KEY=your_key_here`

### 3. Test After Configuration:
```bash
cd server
python validate_apis.py
python test_improved_scanner.py
```

## Expected Results After Fix:
- VirusTotal detects EICAR as malicious (high confidence)  
- Overall score should be 80-90+ for known malware
- Multiple engines provide validation

## Current Status:
✅ Scoring algorithm improved
✅ API error handling enhanced  
❌ VirusTotal API key missing (critical)
❌ Some engines still need configuration