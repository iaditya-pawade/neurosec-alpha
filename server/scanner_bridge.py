#!/usr/bin/env python3
"""
NeuroSec Multi-Engine Scanner - Node.js Bridge
Bridge script to integrate Python multi-engine scanner with Node.js server
"""

import sys
import json
import asyncio
import argparse
import tempfile
import os
from pathlib import Path

# Add project root to path
sys.path.append(str(Path(__file__).parent))

try:
    from multi_engine_scanner import create_scanner
    from core.logging_system import setup_logging
except ImportError as e:
    print(json.dumps({
        "error": f"Failed to import scanner modules: {str(e)}",
        "suggestion": "Run: pip install -r requirements-enhanced.txt"
    }))
    sys.exit(1)

async def analyze_file_buffer(file_data: bytes, file_name: str, config: dict) -> dict:
    """
    Analyze file data using multi-engine scanner
    
    Args:
        file_data: Raw file bytes
        file_name: Original filename
        config: Scanner configuration
        
    Returns:
        Analysis results dictionary
    """
    try:
        # Initialize scanner with configuration
        scanner = create_scanner(**config)
        
        # Perform analysis
        result = await scanner.analyze_file(
            file_data=file_data,
            file_name=file_name,
            use_cache=config.get('use_cache', True)
        )
        
        return result
        
    except Exception as e:
        return {
            "error": str(e),
            "file_name": file_name,
            "analysis_timestamp": int(asyncio.get_event_loop().time()),
            "summary": {
                "overall_threat_level": "Error",
                "threat_score": 0.0,
                "explanation": f"Multi-engine analysis failed: {str(e)}"
            }
        }

async def analyze_hash_only(file_hash: str, hash_type: str, config: dict) -> dict:
    """
    Analyze file by hash only
    
    Args:
        file_hash: Hash value to analyze
        hash_type: Type of hash (sha256 or blake3)
        config: Scanner configuration
        
    Returns:
        Analysis results dictionary
    """
    try:
        scanner = create_scanner(**config)
        result = await scanner.analyze_hash(file_hash, hash_type)
        return result
        
    except Exception as e:
        return {
            "error": str(e),
            "hash": file_hash,
            "hash_type": hash_type,
            "summary": {
                "overall_threat_level": "Error",
                "explanation": f"Hash analysis failed: {str(e)}"
            }
        }

async def get_scanner_status(config: dict) -> dict:
    """Get status of all scanner engines"""
    try:
        scanner = create_scanner(**config)
        status = scanner.get_engine_status()
        health = await scanner.health_check()
        
        return {
            "status": status,
            "health": health,
            "timestamp": int(asyncio.get_event_loop().time())
        }
        
    except Exception as e:
        return {
            "error": str(e),
            "status": "failed"
        }

def main():
    """Main entry point for Node.js bridge"""
    parser = argparse.ArgumentParser(description="NeuroSec Multi-Engine Scanner Bridge")
    parser.add_argument("--action", required=True, choices=[
        "analyze_file", "analyze_hash", "status", "health_check"
    ])
    parser.add_argument("--file", help="Path to file to analyze")
    parser.add_argument("--file_name", help="Original filename")
    parser.add_argument("--hash", help="Hash value to analyze")
    parser.add_argument("--hash_type", default="sha256", choices=["sha256", "blake3"])
    parser.add_argument("--config", help="JSON configuration string")
    parser.add_argument("--output", choices=["json", "summary"], default="json")
    parser.add_argument("--log_level", default="INFO", choices=["DEBUG", "INFO", "WARNING", "ERROR"])
    parser.add_argument("--stdin", action="store_true", help="Read file data from stdin")
    
    args = parser.parse_args()
    
    # Setup logging
    setup_logging(console_level=args.log_level, file_level="DEBUG")
    
    # Parse configuration
    config = {}
    if args.config:
        try:
            config = json.loads(args.config)
        except json.JSONDecodeError as e:
            print(json.dumps({"error": f"Invalid config JSON: {str(e)}"}))
            sys.exit(1)
    
    # Add environment variables to config
    env_mapping = {
        "VIRUSTOTAL_API_KEY": "virustotal_api_key",
        "HYBRID_ANALYSIS_API_KEY": "hybrid_analysis_api_key",
        "ANYRUN_API_KEY": "anyrun_api_key",
        "OTX_API_KEY": "otx_api_key"
    }
    
    for env_var, config_key in env_mapping.items():
        if env_var in os.environ and config_key not in config:
            config[config_key] = os.environ[env_var]
    
    async def run_action():
        try:
            if args.action == "analyze_file":
                if args.stdin:
                    # Read file data from stdin (for Node.js integration)
                    file_data = sys.stdin.buffer.read()
                    file_name = args.file_name or "stdin_file"
                elif args.file:
                    # Read file from disk
                    with open(args.file, 'rb') as f:
                        file_data = f.read()
                    file_name = args.file_name or Path(args.file).name
                else:
                    raise ValueError("Either --file or --stdin must be provided for analyze_file")
                
                result = await analyze_file_buffer(file_data, file_name, config)
                
            elif args.action == "analyze_hash":
                if not args.hash:
                    raise ValueError("--hash required for analyze_hash action")
                
                result = await analyze_hash_only(args.hash, args.hash_type, config)
                
            elif args.action in ["status", "health_check"]:
                result = await get_scanner_status(config)
                
            else:
                raise ValueError(f"Unknown action: {args.action}")
            
            # Output results
            if args.output == "json":
                print(json.dumps(result, indent=2 if sys.stdout.isatty() else None))
            else:  # summary
                summary = result.get("summary", {})
                print(f"Threat Level: {summary.get('overall_threat_level', 'Unknown')}")
                print(f"Threat Score: {summary.get('threat_score', 0):.1f}%")
                print(f"Sources: {summary.get('total_sources', 0)}")
                if "explanation" in summary:
                    print(f"Explanation: {summary['explanation']}")
            
        except Exception as e:
            error_result = {
                "error": str(e),
                "action": args.action,
                "timestamp": int(asyncio.get_event_loop().time())
            }
            print(json.dumps(error_result))
            sys.exit(1)
    
    # Run the async function
    try:
        asyncio.run(run_action())
    except KeyboardInterrupt:
        print(json.dumps({"error": "Operation cancelled by user"}))
        sys.exit(1)

if __name__ == "__main__":
    main()