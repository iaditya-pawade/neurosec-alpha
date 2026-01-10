#!/usr/bin/env python3
"""
Test the improved scanner with EICAR test file
"""

import asyncio
import os
import sys
from pathlib import Path

# Load environment variables first
from dotenv import load_dotenv
load_dotenv()

# Add project root to path
sys.path.append(str(Path(__file__).parent))

from multi_engine_scanner import MultiEngineScanner
from core.logging_system import setup_logging

async def test_eicar_detection():
    """Test EICAR file detection with improved algorithms"""
    
    # Setup logging
    setup_logging(console_level="INFO")
    
    # EICAR test file content
    eicar_content = b'X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*'
    
    # Initialize scanner
    config = {
        "virustotal_api_key": os.getenv("VIRUSTOTAL_API_KEY"),
        "hybrid_analysis_api_key": os.getenv("HYBRID_ANALYSIS_API_KEY"),
        "cache_ttl": 3600
    }
    
    scanner = MultiEngineScanner(config)
    
    print("Testing improved malware detection with EICAR file...")
    print("=" * 60)
    
    # Analyze the file
    result = await scanner.analyze_file(
        file_data=eicar_content,
        file_name="eicar.com",
        use_cache=False
    )
    
    # Display results
    summary = result.get("summary", {})
    
    print(f"\n📊 DETECTION RESULTS:")
    print(f"Threat Level: {summary.get('overall_threat_level', 'Unknown')}")
    print(f"Threat Score: {summary.get('threat_score', 0)}/100")
    print(f"Malicious Sources: {summary.get('malicious_sources', 0)}")
    print(f"Total Sources: {summary.get('total_sources', 0)}")
    
    print(f"\n🔍 EXPLANATION:")
    print(f"{summary.get('explanation', 'No explanation available')}")
    
    # Show detailed results
    print(f"\n🛠️  ENGINE DETAILS:")
    for engine_result in result.get("detailed_results", []):
        engine = engine_result.get("engine", "Unknown")
        verdict = engine_result.get("verdict", "unknown")
        confidence = engine_result.get("confidence", 0)
        print(f"  {engine}: {verdict} ({confidence}% confidence)")
    
    print(f"\n⏱️  Processing Time: {result.get('processing_time_ms', 0)}ms")
    
    # Check if detection improved
    threat_score = summary.get('threat_score', 0)
    if threat_score >= 80:
        print(f"\n✅ SUCCESS: High threat detection achieved ({threat_score}/100)")
    elif threat_score >= 50:
        print(f"\n⚠️  MODERATE: Improved but could be higher ({threat_score}/100)")
    else:
        print(f"\n❌ LOW: Still needs improvement ({threat_score}/100)")
        
    return result

if __name__ == "__main__":
    asyncio.run(test_eicar_detection())