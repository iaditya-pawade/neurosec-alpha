#!/usr/bin/env python3
import asyncio
import os
from dotenv import load_dotenv
load_dotenv()
from apis.sandbox_apis import HybridAnalysisAPI
from apis.threat_intel_apis import MalwareBazaarAPI

async def test_engines():
    test_hash = 'c319e1ff7600f1641942705dd03a9b9f1f5d0820f40e3c6ed217114d38c07c73'
    
    print('[TEST] Testing Hybrid Analysis...')
    hybrid = HybridAnalysisAPI(os.getenv('HYBRID_ANALYSIS_API_KEY'))
    hybrid_result = await hybrid.query_hash(test_hash)
    print(f'Hybrid result: {hybrid_result.get("verdict", "error")}')
    print(f'Hybrid details: {hybrid_result}')
    
    print('\n[TEST] Testing MalwareBazaar...')
    mb = MalwareBazaarAPI(os.getenv('MALWAREBAZAAR_API_KEY'))
    mb_result = await mb.query_hash(test_hash)
    print(f'MalwareBazaar result: {mb_result.get("verdict", "error")}')
    print(f'MalwareBazaar details: {mb_result}')

if __name__ == "__main__":
    asyncio.run(test_engines())