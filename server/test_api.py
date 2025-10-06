#!/usr/bin/env python3
"""
Test script to verify the malware scanner API is working correctly
"""

import requests
import json
import os

def test_api():
    """Test the API endpoints"""
    base_url = "http://localhost:5001"
    
    # Test files
    test_files = [
        "../test-files/clean-document.txt",
        "../test-files/suspicious-powershell.ps1"
    ]
    
    print("🧪 Testing Malware Scanner API")
    print("=" * 50)
    
    for test_file in test_files:
        if not os.path.exists(test_file):
            print(f"❌ Test file not found: {test_file}")
            continue
            
        print(f"\n📄 Testing file: {os.path.basename(test_file)}")
        
        try:
            with open(test_file, 'rb') as f:
                files = {'file': f}
                response = requests.post(f"{base_url}/api/test-scanner", files=files, timeout=30)
            
            if response.status_code == 200:
                result = response.json()
                print(f"✅ Status: {response.status_code}")
                print(f"🎯 Verdict: {result.get('verdict', 'Unknown')}")
                print(f"🔢 Threat Score: {result.get('virustotal', {}).get('threat_score', 0)}/{result.get('virustotal', {}).get('total', 76)}")
                print(f"🧬 Family: {result.get('scanner', {}).get('family', 'Unknown')}")
                print(f"📊 Confidence: {result.get('scanner', {}).get('family_confidence', 0):.2f}")
                
                if result.get('explainability'):
                    print(f"💡 Explanation: {result['explainability']['why_flagged'][:100]}...")
                
            else:
                print(f"❌ Status: {response.status_code}")
                print(f"❌ Error: {response.text}")
                
        except requests.exceptions.ConnectionError:
            print("❌ Connection failed - Is the server running on port 5001?")
        except requests.exceptions.Timeout:
            print("❌ Request timeout - Server might be busy")
        except Exception as e:
            print(f"❌ Error: {str(e)}")
    
    print("\n" + "=" * 50)
    print("🏁 API Test Complete")

if __name__ == "__main__":
    test_api()