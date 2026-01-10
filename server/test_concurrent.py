#!/usr/bin/env python3
import asyncio
import time
import os
from dotenv import load_dotenv
load_dotenv()

async def test_all_engines_concurrent():
    from apis.sandbox_apis import HybridAnalysisAPI
    from apis.threat_intel_apis import MalwareBazaarAPI, VirusTotalAPI, AlienVaultOTXAPI
    
    test_hash = '3ec72fd1a8006fe4dbcf49efb66740981ea9e9498cb7580cc909694c27548112'
    
    # Create all engines
    engines = []
    if os.getenv('VIRUSTOTAL_API_KEY'):
        engines.append(('VirusTotal', VirusTotalAPI(os.getenv('VIRUSTOTAL_API_KEY'))))
    if os.getenv('HYBRID_ANALYSIS_API_KEY'):
        engines.append(('Hybrid', HybridAnalysisAPI(os.getenv('HYBRID_ANALYSIS_API_KEY'))))
    if os.getenv('OTX_API_KEY'):
        engines.append(('OTX', AlienVaultOTXAPI(os.getenv('OTX_API_KEY'))))
    if os.getenv('MALWAREBAZAAR_API_KEY'):
        engines.append(('MalwareBazaar', MalwareBazaarAPI(os.getenv('MALWAREBAZAAR_API_KEY'))))
    
    print(f'[TEST] Running concurrent test with {len(engines)} engines')
    
    # Run all concurrently with long timeout
    start_time = time.time()
    tasks = [asyncio.create_task(engine.query_hash(test_hash)) for name, engine in engines]
    
    try:
        results = await asyncio.wait_for(asyncio.gather(*tasks, return_exceptions=True), timeout=600)
        elapsed = time.time() - start_time
        
        print(f'[RESULT] All engines completed in {elapsed:.2f}s:')
        for i, result in enumerate(results):
            engine_name = engines[i][0]
            if isinstance(result, Exception):
                print(f'  {engine_name}: ERROR - {str(result)}')
            else:
                print(f'  {engine_name}: {result.get("verdict", "unknown")} (conf: {result.get("confidence", 0)})')
        
        return len([r for r in results if not isinstance(r, Exception)])
        
    except asyncio.TimeoutError:
        elapsed = time.time() - start_time
        print(f'[TIMEOUT] Test timed out after {elapsed:.2f}s')
        return 0

if __name__ == "__main__":
    working_engines = asyncio.run(test_all_engines_concurrent())
    print(f'\n[SUMMARY] {working_engines} engines working successfully')