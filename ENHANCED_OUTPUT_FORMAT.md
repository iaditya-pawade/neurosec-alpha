# Enhanced Scanner Output Format Documentation

## Overview

The malware scanner now provides comprehensive, structured JSON output with detailed analysis, VirusTotal-style scoring, and enhanced explainability features.

## Output Structure

```json
{
  "verdict": "Clean|Suspicious|Malicious",
  "virustotal": {
    "malicious": 0-76,
    "total": 76,
    "clean": 0-76,
    "threat_score": 0-76,
    "percentage": 0.0-100.0
  },
  "scanner": {
    "family": "Ransomware.Generic|Trojan.Powershell|Malware.Generic|etc",
    "family_confidence": 0.0-1.0,
    "engine": "Advanced Static Analysis Scanner v1.0",
    "scan_date": "unix_timestamp",
    "file_info": {
      "size": "file_size_bytes",
      "sha256": "file_hash",
      "file_type": "detected_mime_type",
      "entropy": 0.0-8.0,
      "strings_extracted": "count"
    }
  },
  "reasons": [
    {
      "type": "string|yara|virustotal|etc",
      "category": "powershell_commands|ransomware_keywords|etc",
      "detail": "Human readable explanation",
      "severity": "low|medium|high",
      "confidence": "low|medium|high"
    }
  ],
  "detailed_analysis": {
    "indicators": [...],
    "pe_analysis": {...},
    "entropy_analysis": {...},
    "summary": {...}
  },
  "explainability": {
    "why_flagged": "Human-readable explanation",
    "technical_details": "Technical summary",
    "recommendation": "Security recommendation"
  }
}
```

## Verdict Classifications

### Clean
- **Score**: 0-9 threat points
- **Indicators**: No suspicious patterns detected
- **Recommendation**: File appears safe for normal use

### Suspicious  
- **Score**: 10-29 threat points
- **Indicators**: Some warning patterns found
- **Recommendation**: Exercise caution, consider sandboxed execution

### Malicious
- **Score**: 30+ threat points or high-severity indicators
- **Indicators**: Multiple high-risk patterns detected
- **Recommendation**: Do not execute, quarantine immediately

## Malware Family Classifications

### Ransomware.Generic
- **Triggers**: Keywords like "ransom", "encrypted", "bitcoin", ".onion"
- **Patterns**: File encryption, crypto functions, payment demands
- **Confidence**: Based on number of ransomware-specific indicators

### Trojan.Powershell
- **Triggers**: PowerShell commands, encoded commands, download functions
- **Patterns**: Script execution, process injection, remote access
- **Confidence**: Based on PowerShell-specific malicious patterns

### Malware.Generic
- **Triggers**: General suspicious patterns not fitting specific families
- **Patterns**: Mixed indicators, obfuscation, suspicious APIs
- **Confidence**: Based on overall threat score

## Threat Scoring System

The threat scoring system assigns points based on indicator severity:

- **High Severity**: 15 points per indicator
- **Medium Severity**: 8 points per indicator  
- **Low Severity**: 3 points per indicator

**Maximum Score**: 76 points (simulating VirusTotal-style scoring)

## Explainability Features

### why_flagged
Human-readable explanation of why the file was classified as malicious/suspicious, including:
- Family classification with confidence
- Number of indicators by severity
- Specific threat types detected

### technical_details
Technical summary including:
- Total number of indicators
- High-severity pattern count
- Detection engine information

### recommendation
Security-focused recommendations based on threat level:
- **Clean**: Safe for normal use
- **Suspicious**: Caution advised, sandboxed execution
- **Malicious**: Do not execute, quarantine required

## Usage Examples

### Command Line Testing

```bash
# Summary format (recommended for API integration)
python scanner.py file.exe --output-format summary

# Full JSON format (complete analysis data)
python scanner.py file.exe --output-format json

# Human-readable text format with verbose details
python scanner.py file.exe --output-format text --verbose
```

### API Integration

The enhanced format is automatically used by the `/api/upload` and `/api/test-scanner` endpoints, providing consistent, detailed analysis results for the frontend application.

## Test Files for Validation

Use the provided test files to validate different detection scenarios:

- **Clean Files**: `clean-document.txt` → Score: 0, Verdict: Clean
- **Suspicious Files**: `suspicious-powershell.ps1` → Score: 10-29, Verdict: Suspicious  
- **Malicious Files**: `ransomware-simulation.ps1` → Score: 30+, Verdict: Malicious

## Integration with VirusTotal

The enhanced format seamlessly integrates VirusTotal results with static analysis, providing:
- Combined threat scoring
- Unified verdict determination
- Comprehensive reason aggregation
- Enhanced explainability combining multiple detection sources