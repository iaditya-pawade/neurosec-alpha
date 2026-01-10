#!/usr/bin/env python3
import asyncio
import os
import time
from dotenv import load_dotenv
load_dotenv()
from apis.sandbox_apis import HybridAnalysisAPI
from apis.threat_intel_apis import MalwareBazaarAPI

async def test_slow_engines():
    test_hash = '3ec72fd1a8006fe4dbcf49efb66740981ea9e9498cb7580cc909694c27548112'
    
    print('[DIAGNOSTIC] Testing slow engines with detailed timing...')
    print(f'Test hash: {test_hash}')
    
    # Test Hybrid Analysis
    print('\n[TEST] Testing Hybrid Analysis with timeout tracking...')
    start_time = time.time()
    try:
        hybrid = HybridAnalysisAPI(os.getenv('HYBRID_ANALYSIS_API_KEY'))
        hybrid_result = await hybrid.query_hash(test_hash)
        elapsed = time.time() - start_time
        print(f'✅ Hybrid completed in {elapsed:.2f}s: {hybrid_result.get("verdict", "error")}')
        if 'error' in hybrid_result:
            print(f'   Error: {hybrid_result.get("error", "Unknown")}')
    except asyncio.TimeoutError:
        elapsed = time.time() - start_time
        print(f'❌ Hybrid timed out after {elapsed:.2f}s')
    except Exception as e:
        elapsed = time.time() - start_time
        print(f'❌ Hybrid failed after {elapsed:.2f}s: {str(e)}')
    
    # Test MalwareBazaar
    print('\n[TEST] Testing MalwareBazaar with timeout tracking...')
    start_time = time.time()
    try:
        mb = MalwareBazaarAPI(os.getenv('MALWAREBAZAAR_API_KEY'))
        mb_result = await mb.query_hash(test_hash)
        elapsed = time.time() - start_time
        print(f'✅ MalwareBazaar completed in {elapsed:.2f}s: {mb_result.get("verdict", "error")}')
        if 'error' in mb_result:
            print(f'   Error: {mb_result.get("error", "Unknown")}')
    except asyncio.TimeoutError:
        elapsed = time.time() - start_time
        print(f'❌ MalwareBazaar timed out after {elapsed:.2f}s')
    except Exception as e:
        elapsed = time.time() - start_time
        print(f'❌ MalwareBazaar failed after {elapsed:.2f}s: {str(e)}')

if __name__ == "__main__":
    asyncio.run(test_slow_engines())