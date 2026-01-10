#!/usr/bin/env python3
import asyncio
import json
import sys
import os
from pathlib import Path

async def simple_test(file_path):
    """Simple test that just reads a file and returns immediately"""
    try:
        # Test file reading
        path_obj = Path(file_path)
        if not path_obj.exists():
            return {"error": "File not found", "success": False}
        
        with open(file_path, 'rb') as f:
            data = f.read()
        
        return {
            "success": True,
            "message": "File read successfully",
            "file_size": len(data),
            "file_name": path_obj.name
        }
    except Exception as e:
        return {"error": str(e), "success": False}

async def main():
    if len(sys.argv) < 2:
        print(json.dumps({"error": "No file path provided", "success": False}))
        return
    
    file_path = sys.argv[1].replace('\\\\', '\\')  # Fix double escaping
    
    try:
        result = await asyncio.wait_for(simple_test(file_path), timeout=10)
        print(json.dumps(result))
    except asyncio.TimeoutError:
        print(json.dumps({"error": "Timeout after 10 seconds", "success": False}))
    except Exception as e:
        print(json.dumps({"error": str(e), "success": False}))

if __name__ == "__main__":
    asyncio.run(main())