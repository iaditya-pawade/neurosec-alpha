#!/usr/bin/env python3
"""
NeuroSec API Configuration Validator
Tests all API keys and connections before running analysis
"""

import asyncio
import os
import sys
import time
from pathlib import Path
from typing import Dict, List, Tuple

# Add project root to path
sys.path.append(str(Path(__file__).parent))

# Load environment variables
from dotenv import load_dotenv
load_dotenv()

from core.logging_system import setup_logging, get_logger
from apis.threat_intel_apis import VirusTotalAPI, AlienVaultOTXAPI, MalwareBazaarAPI
from apis.sandbox_apis import HybridAnalysisAPI, AnyRunAPI

class APIValidator:
    """Validates all API configurations and connections"""
    
    def __init__(self):
        setup_logging(console_level="INFO")
        self.logger = get_logger("APIValidator")
        
        # Test hash (EICAR test file - harmless test malware)
        self.test_hash = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
        
    async def validate_all_apis(self) -> Dict[str, bool]:
        """Validate all API configurations"""
        print("[SEARCH] NeuroSec API Configuration Validator")
        print("=" * 50)
        
        results = {}
        
        # Test each API
        apis_to_test = [
            ("VirusTotal", self._test_virustotal),
            ("Hybrid Analysis", self._test_hybrid_analysis),
            ("AlienVault OTX", self._test_otx),
            ("MalwareBazaar", self._test_malwarebazaar),
            ("Any.Run", self._test_anyrun)
        ]
        
        for api_name, test_func in apis_to_test:
            print(f"\n[TEST] Testing {api_name}...")
            try:
                success, message = await test_func()
                results[api_name] = success
                
                if success:
                    print(f"   [OK] {message}")
                else:
                    print(f"   [ERROR] {message}")
                    
            except Exception as e:
                results[api_name] = False
                print(f"   [ERROR] Error: {str(e)}")
        
        # Summary
        print("\n" + "=" * 50)
        print("[STATS] Validation Summary:")
        
        working_apis = sum(1 for success in results.values() if success)
        total_apis = len(results)
        
        for api_name, success in results.items():
            status = "[OK] Working" if success else "[ERROR] Failed"
            print(f"   {api_name}: {status}")
        
        print(f"\n[TARGET] Result: {working_apis}/{total_apis} APIs configured correctly")
        
        if working_apis >= 2:
            print("[OK] Multi-engine analysis ready!")
        else:
            print("[WARNING] Limited functionality - consider configuring more APIs")
        
        return results
    
    async def _test_virustotal(self) -> Tuple[bool, str]:
        """Test VirusTotal API"""
        api_key = os.getenv("VIRUSTOTAL_API_KEY")
        
        if not api_key:
            return False, "API key not found in environment variables"
        
        try:
            api = VirusTotalAPI(api_key)
            result = await api.query_hash(self.test_hash)
            
            if result.get("verdict") == "error":
                return False, f"API error: {result.get('error', 'Unknown error')}"
            
            return True, f"Connected successfully (verdict: {result.get('verdict', 'unknown')})"
            
        except Exception as e:
            return False, f"Connection failed: {str(e)}"
    
    async def _test_hybrid_analysis(self) -> Tuple[bool, str]:
        """Test Hybrid Analysis API"""
        api_key = os.getenv("HYBRID_ANALYSIS_API_KEY")
        
        if not api_key:
            return False, "API key not found in environment variables"
        
        try:
            api = HybridAnalysisAPI(api_key)
            result = await api.query_hash(self.test_hash)
            
            if result.get("verdict") == "error":
                return False, f"API error: {result.get('error', 'Unknown error')}"
            
            return True, f"Connected successfully (verdict: {result.get('verdict', 'unknown')})"
            
        except Exception as e:
            return False, f"Connection failed: {str(e)}"
    
    async def _test_otx(self) -> Tuple[bool, str]:
        """Test AlienVault OTX API"""
        api_key = os.getenv("OTX_API_KEY")
        
        if not api_key:
            return False, "API key not found in environment variables"
        
        try:
            api = AlienVaultOTXAPI(api_key)
            result = await api.query_hash(self.test_hash)
            
            if result.get("verdict") == "error":
                return False, f"API error: {result.get('error', 'Unknown error')}"
            
            return True, f"Connected successfully (verdict: {result.get('verdict', 'unknown')})"
            
        except Exception as e:
            return False, f"Connection failed: {str(e)}"
    
    async def _test_malwarebazaar(self) -> Tuple[bool, str]:
        """Test MalwareBazaar API"""
        api_key = os.getenv("MALWAREBAZAAR_API_KEY")  # Optional
        
        try:
            api = MalwareBazaarAPI(api_key)
            result = await api.query_hash(self.test_hash)
            
            if result.get("verdict") == "error":
                return False, f"API error: {result.get('error', 'Unknown error')}"
            
            key_status = " (with API key)" if api_key else " (public access)"
            return True, f"Connected successfully{key_status} (verdict: {result.get('verdict', 'unknown')})"
            
        except Exception as e:
            return False, f"Connection failed: {str(e)}"
    
    async def _test_anyrun(self) -> Tuple[bool, str]:
        """Test Any.Run API"""
        api_key = os.getenv("ANYRUN_API_KEY")  # Optional
        
        try:
            api = AnyRunAPI(api_key)
            result = await api.query_hash(self.test_hash)
            
            if result.get("verdict") == "error":
                return False, f"API error: {result.get('error', 'Unknown error')}"
            
            key_status = " (with API key)" if api_key else " (public access)"
            return True, f"Connected successfully{key_status} (verdict: {result.get('verdict', 'unknown')})"
            
        except Exception as e:
            return False, f"Connection failed: {str(e)}"

async def main():
    """Main validation function"""
    validator = APIValidator()
    results = await validator.validate_all_apis()
    
    # Exit with appropriate code
    working_count = sum(1 for success in results.values() if success)
    exit_code = 0 if working_count >= 2 else 1
    
    sys.exit(exit_code)

if __name__ == "__main__":
    asyncio.run(main())