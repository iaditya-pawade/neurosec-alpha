import requests
import json
import time

def test_server():
    # Test the server endpoint
    try:
        response = requests.get("http://localhost:5001/api/multi-engine/status", timeout=10)
        print(f"Server status: {response.status_code}")
        if response.status_code == 200:
            print("✅ Server is responsive")
            data = response.json()
            print(f"Configured engines: {data.get('configured_engines', 'Unknown')}")
        else:
            print(f"❌ Server error: {response.text}")
    except requests.exceptions.RequestException as e:
        print(f"❌ Cannot connect to server: {e}")

def test_real_api_analysis():
    """Test that we get REAL results from ALL engines, not mock data"""
    try:
        # Create a test file
        test_content = b"This is a test file for comprehensive malware scanning with all 5 engines."
        
        files = {'file': ('test.txt', test_content, 'text/plain')}
        
        print("🔬 Testing REAL multi-engine analysis...")
        print("⏱️ This should take 5-7 minutes to query ALL engines...")
        
        start_time = time.time()
        response = requests.post("http://localhost:5001/api/multi-engine/analyze", files=files, timeout=450)  # 7.5 min timeout
        analysis_time = time.time() - start_time
        
        print(f"Analysis completed in {analysis_time:.1f} seconds")
        print(f"Response status: {response.status_code}")
        
        if response.status_code == 200:
            result = response.json()
            print("✅ Multi-engine analysis successful!")
            
            # Check summary
            summary = result.get('summary', {})
            print(f"\\n📊 ANALYSIS SUMMARY:")
            print(f"   Threat Level: {summary.get('overall_threat_level', 'Unknown')}")
            print(f"   Threat Score: {summary.get('threat_score', 'Unknown')}/100")
            print(f"   Malicious Sources: {summary.get('malicious_sources', 0)}")
            print(f"   Total Sources: {summary.get('total_sources', 0)}")
            print(f"   Explanation: {summary.get('explanation', 'No explanation')}")
            
            # Check engine status
            engine_status = result.get('engine_status', {})
            print(f"\\n🔧 ENGINE STATUS:")
            print(f"   Total Configured: {engine_status.get('total_configured', 0)}")
            print(f"   Completed Successfully: {engine_status.get('completed', 0)}")
            print(f"   Technical Failures: {engine_status.get('technical_failures', 0)}")
            print(f"   Timeouts: {engine_status.get('timeouts', 0)}")
            print(f"   Success Rate: {engine_status.get('success_rate', 'Unknown')}")
            
            # Check detailed results from each engine
            detailed_results = result.get('detailed_results', [])
            print(f"\\n🛡️ DETAILED ENGINE RESULTS:")
            for i, engine_result in enumerate(detailed_results, 1):
                engine_name = engine_result.get('engine', 'Unknown')
                verdict = engine_result.get('verdict', 'Unknown')
                confidence = engine_result.get('confidence', 0)
                status = engine_result.get('status', 'Unknown')
                
                print(f"   {i}. {engine_name}:")
                print(f"      Verdict: {verdict}")
                print(f"      Confidence: {confidence}%")
                print(f"      Status: {status}")
                
                # Check if this is real data (not mock)
                details = engine_result.get('details', {})
                if 'simulated' in details or 'mock' in str(details).lower():
                    print("      ⚠️ WARNING: This appears to be MOCK data!")
                else:
                    print("      ✅ Real API response")
            
            # Verify requirements
            print(f"\\n✅ REQUIREMENT VERIFICATION:")
            print(f"   ✓ Real-time results: {'YES' if analysis_time > 30 else 'NO (too fast, might be mock)'}")
            print(f"   ✓ All engines queried: {'YES' if engine_status.get('total_configured', 0) >= 5 else 'NO'}")
            print(f"   ✓ Combined results: {'YES' if len(detailed_results) > 1 else 'NO'}")
            print(f"   ✓ No timeout issues: {'YES' if analysis_time < 450 else 'TIMEOUT'}")
            print(f"   ✓ Real API data: {'YES' if not any('simulated' in str(r.get('details', {})) for r in detailed_results) else 'NO - MOCK DATA DETECTED'}")
            
        else:
            print(f"❌ Analysis failed: {response.text}")
            
    except requests.exceptions.Timeout:
        print("❌ Analysis timed out - this should NOT happen with proper timeout handling!")
    except requests.exceptions.RequestException as e:
        print(f"❌ Analysis test failed: {e}")

if __name__ == "__main__":
    print("🧪 Testing NeuroSec REAL Multi-Engine Analysis")
    print("=" * 50)
    print("Requirements to verify:")
    print("1. Real-time results from ALL available engines")
    print("2. Waits for complete results (not just 1 engine)")
    print("3. No timeout issues, combined results")
    print("4. Handles engine failures gracefully")
    print("5. Real API data (no mock results)")
    print("=" * 50)
    
    test_server()
    print()
    test_real_api_analysis()