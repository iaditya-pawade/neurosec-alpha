#!/usr/bin/env python3
"""
NeuroSec Multi-Engine Scanner - Command Line Interface
Provides command-line interface for the Node.js server integration
"""

import asyncio
import sys
import json
import argparse
from pathlib import Path

# Load environment variables
from dotenv import load_dotenv
load_dotenv()

# Add project root to path
sys.path.append(str(Path(__file__).parent))

from multi_engine_scanner import MultiEngineScanner
from core.logging_system import setup_logging
import os

async def main():
    """Main CLI function"""
    parser = argparse.ArgumentParser(description='NeuroSec Multi-Engine Malware Scanner')
    parser.add_argument('file_path', help='Path to file to analyze')
    parser.add_argument('--output-format', choices=['json', 'text'], default='json', 
                       help='Output format (default: json)')
    parser.add_argument('--use-cache', action='store_true', default=True,
                       help='Use cached results if available')
    parser.add_argument('--skip-apis', nargs='+', default=[],
                       help='APIs to skip during analysis')
    parser.add_argument('--log-level', choices=['DEBUG', 'INFO', 'WARNING', 'ERROR'], 
                       default='WARNING', help='Logging level')
    parser.add_argument('--timeout', type=int, default=480,
                       help='Analysis timeout in seconds (default: 480 - 8 minutes for all engines)')
    
    args = parser.parse_args()
    
    # Setup logging (suppress most output for JSON mode)
    if args.output_format == 'json':
        setup_logging(console_level='ERROR')
    else:
        setup_logging(console_level=args.log_level)
    
    try:
        # Read file
        file_path = Path(args.file_path).resolve()
        if not file_path.exists():
            error_result = {
                "error": "File not found",
                "file_path": str(file_path),
                "success": False
            }
            print(json.dumps(error_result))
            sys.exit(1)
        
        # Read file content - handle Windows paths properly
        try:
            # Normalize the path for Windows
            normalized_path = os.path.normpath(str(file_path))
            with open(normalized_path, 'rb') as f:
                file_data = f.read()
        except Exception as e:
            error_result = {
                "error": f"Failed to read file: {str(e)}",
                "file_path": str(file_path),
                "success": False
            }
            print(json.dumps(error_result))
            sys.exit(1)
        
        # Initialize scanner with environment configuration
        config = {
            "virustotal_api_key": os.getenv("VIRUSTOTAL_API_KEY"),
            "hybrid_analysis_api_key": os.getenv("HYBRID_ANALYSIS_API_KEY"),
            "otx_api_key": os.getenv("OTX_API_KEY"),
            "malwarebazaar_api_key": os.getenv("MALWAREBAZAAR_API_KEY"),
            "anyrun_api_key": os.getenv("ANYRUN_API_KEY"),
            "abuseipdb_api_key": os.getenv("ABUSEIPDB_API_KEY"),
            "metadefender_api_key": os.getenv("METADEFENDER_API_KEY"),
            "cache_ttl": int(os.getenv("CACHE_TTL", "86400"))
        }
        
        scanner = MultiEngineScanner(config)
        
        # Real analysis with extended timeout for all engines
        print(f"🔍 Starting comprehensive multi-engine analysis for {file_path.name}...", file=sys.stderr)
        result = await asyncio.wait_for(
            scanner.analyze_file(
                file_data=file_data,
                file_name=file_path.name,
                use_cache=args.use_cache,
                skip_apis=args.skip_apis
            ),
            timeout=args.timeout
        )
        
        # Format output
        if args.output_format == 'json':
            # Add success flag for Node.js integration
            result["success"] = True
            result["file_path"] = str(file_path)
            print(json.dumps(result, indent=2))
        else:
            # Text format for debugging
            summary = result.get("summary", {})
            print(f"File: {file_path.name}")
            print(f"Threat Level: {summary.get('overall_threat_level', 'Unknown')}")
            print(f"Threat Score: {summary.get('threat_score', 0)}/100")
            print(f"Engines: {summary.get('malicious_sources', 0)} malicious, {summary.get('total_sources', 0)} total")
            print(f"Explanation: {summary.get('explanation', 'No explanation')}")
    
    except Exception as e:
        error_result = {
            "error": str(e),
            "file_path": args.file_path,
            "success": False
        }
        if args.output_format == 'json':
            print(json.dumps(error_result))
        else:
            print(f"Error: {e}")
        sys.exit(1)

if __name__ == "__main__":
    asyncio.run(main())