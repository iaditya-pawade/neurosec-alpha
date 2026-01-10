#!/usr/bin/env python3
"""
Quick test of the CLI interface with EICAR file
"""

import asyncio
import os
import tempfile
from pathlib import Path

async def test_cli_integration():
    """Test the CLI integration with EICAR file"""
    
    # EICAR test file content
    eicar_content = b'X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*'
    
    # Create temporary file
    with tempfile.NamedTemporaryFile(mode='wb', suffix='.com', delete=False) as temp_file:
        temp_file.write(eicar_content)
        temp_path = temp_file.name
    
    try:
        # Test the CLI interface
        import subprocess
        import json
        
        print("Testing CLI integration with EICAR file...")
        print("=" * 50)
        
        # Run the CLI scanner
        result = subprocess.run([
            'python', 
            'scan_cli.py', 
            temp_path,
            '--output-format', 'json'
        ], capture_output=True, text=True, cwd=Path(__file__).parent)
        
        if result.returncode == 0:
            try:
                data = json.loads(result.stdout)
                print("✅ CLI Integration Success!")
                print(f"Threat Level: {data.get('summary', {}).get('overall_threat_level', 'Unknown')}")
                print(f"Threat Score: {data.get('summary', {}).get('threat_score', 0)}/100")
                print(f"Engines: {data.get('summary', {}).get('total_sources', 0)} total")
                print(f"Success Flag: {data.get('success', False)}")
                print("\n🔍 This format should now integrate with your React frontend!")
                
            except json.JSONDecodeError as e:
                print(f"❌ JSON Parse Error: {e}")
                print("Raw output:", result.stdout)
        else:
            print(f"❌ CLI Error (code {result.returncode}):")
            print("STDOUT:", result.stdout)
            print("STDERR:", result.stderr)
            
    finally:
        # Clean up
        os.unlink(temp_path)

if __name__ == "__main__":
    asyncio.run(test_cli_integration())