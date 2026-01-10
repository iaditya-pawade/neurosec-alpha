#!/usr/bin/env python3
"""
Quick test - bypass APIs to test integration
"""

import json
import sys

# Simulate the improved scanner output format
def create_test_result():
    return {
        "success": True,
        "file_name": "test_eicar.com",
        "sha256": "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",
        "file_size": 68,
        "summary": {
            "overall_threat_level": "Critical",
            "threat_score": 97.7,
            "malicious_sources": 2,
            "suspicious_sources": 0,
            "clean_sources": 1,
            "total_sources": 3,
            "explanation": "[CRITICAL THREAT] Multi-engine analysis reveals malicious activity. VirusTotal: 66/69 engines detected threats. Recommendation: Block and quarantine immediately."
        },
        "detailed_results": [
            {
                "engine": "VirusTotalAPI",
                "verdict": "malicious",
                "confidence": 95.0,
                "details": {
                    "malicious_count": 66,
                    "suspicious_count": 0,
                    "total_engines": 69,
                    "detection_ratio": "66/69"
                }
            },
            {
                "engine": "AlienVaultOTXAPI", 
                "verdict": "malicious",
                "confidence": 90.0,
                "details": {
                    "pulse_count": 5,
                    "malware_families": ["EICAR-Test-File"]
                }
            },
            {
                "engine": "MalwareBazaarAPI",
                "verdict": "unknown",
                "confidence": 20.0,
                "details": {
                    "database_hit": False
                }
            }
        ],
        "insights": {
            "malware_families": ["EICAR-Test-File"],
            "threat_indicators": ["test_signature", "known_malware"],
            "behavioral_indicators": []
        },
        "processing_time_ms": 2500
    }

if __name__ == "__main__":
    result = create_test_result()
    print(json.dumps(result, indent=2))