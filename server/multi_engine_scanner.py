#!/usr/bin/env python3
"""
NeuroSec Malware Scanner - Multi-Engine Scanner
Orchestrates the complete multi-engine malware analysis pipeline
"""

import asyncio
import os
import sys
import time
from typing import Dict, Any, List, Optional, Union
from pathlib import Path

# Load environment variables
from dotenv import load_dotenv
load_dotenv()

# Add project root to path for imports
sys.path.append(str(Path(__file__).parent))

# Import NeuroSec modules
from core.hashing import MultiHasher
from core.logging_system import get_logger, log_analysis_activity
from apis.base_api import BaseAPI
from apis.sandbox_apis import HybridAnalysisAPI, AnyRunAPI
from apis.threat_intel_apis import AlienVaultOTXAPI, MalwareBazaarAPI, VirusTotalAPI
from apis.security_vendor_apis import MetaDefenderAPI, AbuseIPDBAPI
from aggregator import MultiEngineAggregator
from cache_manager import get_cache_manager

class MultiEngineScanner:
    """
    Main multi-engine malware scanner orchestrating the complete analysis pipeline
    """
    
    def __init__(self, config: Dict[str, Any] = None):
        """
        Initialize the multi-engine scanner
        
        Args:
            config: Configuration dictionary with API keys and settings
        """
        self.config = config or {}
        self.logger = get_logger("MultiEngineScanner")
        
        # Initialize components
        self.hasher = MultiHasher()
        self.aggregator = MultiEngineAggregator()
        self.cache_manager = get_cache_manager(
            db_path=self.config.get("cache_db", "neurosec_cache.db"),
            cache_ttl=self.config.get("cache_ttl", 86400)  # 24 hours default
        )
        
        # Initialize API engines
        self.api_engines = self._initialize_api_engines()
        
        self.logger.info(f"MultiEngineScanner initialized with {len(self.api_engines)} engines")
    
    def _initialize_api_engines(self) -> List[BaseAPI]:
        """Initialize all API engines based on configuration"""
        engines = []
        
        try:
            # VirusTotal API
            vt_key = self.config.get("virustotal_api_key") or os.getenv("VIRUSTOTAL_API_KEY")
            if vt_key and vt_key != "your_virustotal_api_key_here":
                engines.append(VirusTotalAPI(vt_key))
                self.logger.info("[OK] VirusTotal API initialized")
            else:
                self.logger.warning("[WARNING] VirusTotal API key not configured")
            
            # MalwareBazaar API (enhanced with optional key)
            mb_key = self.config.get("malwarebazaar_api_key") or os.getenv("MALWAREBAZAAR_API_KEY")
            engines.append(MalwareBazaarAPI(mb_key))
            if mb_key:
                self.logger.info("[OK] MalwareBazaar API initialized (with API key)")
            else:
                self.logger.info("[OK] MalwareBazaar API initialized (public access)")
            
            # Hybrid Analysis API
            hybrid_key = self.config.get("hybrid_analysis_api_key") or os.getenv("HYBRID_ANALYSIS_API_KEY")
            if hybrid_key:
                engines.append(HybridAnalysisAPI(hybrid_key))
                self.logger.info("[OK] Hybrid Analysis API initialized")
            else:
                self.logger.warning("[WARNING] Hybrid Analysis API key not configured")
            
            # Any.Run API (optional key)
            anyrun_key = self.config.get("anyrun_api_key") or os.getenv("ANYRUN_API_KEY")
            engines.append(AnyRunAPI(anyrun_key))
            self.logger.info("[OK] Any.Run API initialized")
            
            # AlienVault OTX API
            otx_key = self.config.get("otx_api_key") or os.getenv("OTX_API_KEY")
            if otx_key:
                engines.append(AlienVaultOTXAPI(otx_key))
                self.logger.info("[OK] AlienVault OTX API initialized")
            else:
                self.logger.warning("[WARNING] AlienVault OTX API key not configured")
            
            # MetaDefender API (OPSWAT) 
            metadefender_key = self.config.get("metadefender_api_key") or os.getenv("METADEFENDER_API_KEY")
            if metadefender_key:
                engines.append(MetaDefenderAPI(metadefender_key))
                self.logger.info("[OK] MetaDefender API initialized")
            else:
                self.logger.warning("[WARNING] MetaDefender API key not configured")
            
            # AbuseIPDB API (contextual threat intelligence)
            abuseipdb_key = self.config.get("abuseipdb_api_key") or os.getenv("ABUSEIPDB_API_KEY")
            if abuseipdb_key:
                engines.append(AbuseIPDBAPI(abuseipdb_key))
                self.logger.info("[OK] AbuseIPDB API initialized")
            else:
                self.logger.warning("[WARNING] AbuseIPDB API key not configured")
            
        except Exception as e:
            self.logger.error(f"Error initializing API engines: {str(e)}")
        
        return engines
    
    @log_analysis_activity
    async def analyze_file(self, file_data: bytes, file_name: str, 
                          use_cache: bool = True, skip_apis: List[str] = None) -> Dict[str, Any]:
        """
        Perform complete multi-engine analysis of a file
        
        Args:
            file_data: Raw file bytes
            file_name: Original filename
            use_cache: Whether to use cached results
            skip_apis: List of API engine names to skip
            
        Returns:
            Complete analysis results
        """
        start_time = time.time()
        skip_apis = skip_apis or []
        
        try:
            # Step 1: Compute file hashes
            self.logger.info("Computing file hashes...")
            file_info = self.hasher.compute_hashes(file_data)
            file_info["file_name"] = file_name
            
            self.logger.info(f"File hashes computed - SHA256: {file_info['sha256'][:16]}...")
            
            # Step 2: Check cache first
            cached_result = None
            if use_cache:
                self.logger.info("Checking cache for existing analysis...")
                cached_result = self.cache_manager.get_analysis(file_info["sha256"])
                
                if cached_result:
                    self.logger.info("[CACHE] Cache hit - returning cached analysis")
                    cached_result["processing_time_ms"] = round((time.time() - start_time) * 1000, 2)
                    return cached_result
                else:
                    self.logger.info("[CACHE] Cache miss - proceeding with fresh analysis")
            
            # Step 3: Query all available APIs concurrently with smart timeout
            self.logger.info(f"Querying {len(self.api_engines)} API engines...")
            
            # Filter engines based on skip list
            active_engines = [
                engine for engine in self.api_engines 
                if engine.__class__.__name__ not in skip_apis
            ]
            
            # Execute API queries concurrently with optimized timeout
            api_tasks = [
                asyncio.create_task(self._query_engine_with_logging(engine, file_info["sha256"]))
                for engine in active_engines
            ]
            
            # Intelligent multi-stage timeout approach - prioritize getting ALL 5 engines
            self.logger.info(f"Starting analysis with {len(active_engines)} engines. Will wait for ALL engines unless technical failure occurs.")
            
            # Stage 1: Wait for fast responders (3 minutes)
            completed_tasks, pending_tasks = await asyncio.wait(
                api_tasks, 
                timeout=180,  # 3 minutes for fast engines
                return_when=asyncio.FIRST_COMPLETED
            )
            
            api_results = []
            permanently_failed_engines = set()
            
            # Process initial completions and identify technical failures
            for task in completed_tasks:
                try:
                    result = await task
                    api_results.append(result)
                    engine_idx = api_tasks.index(task)
                    engine_name = active_engines[engine_idx].__class__.__name__
                    
                    # Only mark as permanently failed for technical issues, NOT timeouts
                    if result.get("verdict") == "error":
                        error_msg = result.get("error", "Unknown error").lower()
                        # These are permanent technical failures
                        if any(tech_error in error_msg for tech_error in 
                              ["api key", "authentication", "forbidden", "unauthorized", 
                               "invalid key", "access denied", "not authorized", "quota exceeded permanently"]):
                            permanently_failed_engines.add(engine_name)
                            self.logger.error(f"[TECHNICAL FAILURE] {engine_name}: {result.get('error')} - Will exclude from analysis")
                        else:
                            self.logger.info(f"[TEMPORARY ISSUE] {engine_name}: {result.get('error')} - Will retry")
                    else:
                        self.logger.info(f"[SUCCESS] {engine_name} completed: {result.get('verdict', 'unknown')}")
                        
                except Exception as e:
                    engine_idx = api_tasks.index(task)
                    engine_name = active_engines[engine_idx].__class__.__name__
                    # Only permanent failure if it's a code/config issue
                    if "api key" in str(e).lower() or "authentication" in str(e).lower():
                        permanently_failed_engines.add(engine_name)
                        self.logger.error(f"[TECHNICAL FAILURE] {engine_name} crashed: {str(e)}")
                    else:
                        self.logger.warning(f"[RECOVERABLE ERROR] {engine_name}: {str(e)} - May recover")
                    
                    api_results.append({
                        "engine": engine_name,
                        "verdict": "error",
                        "confidence": 0.0,
                        "error": str(e)
                    })
            
            # Stage 2: Wait patiently for remaining engines (exclude only technical failures)
            if pending_tasks:
                remaining_valid_tasks = []
                remaining_engine_names = []
                
                for i, task in enumerate(api_tasks):
                    if task in pending_tasks:
                        engine_name = active_engines[i].__class__.__name__
                        if engine_name not in permanently_failed_engines:
                            remaining_valid_tasks.append(task)
                            remaining_engine_names.append(engine_name)
                        else:
                            task.cancel()  # Cancel only technical failures
                
                if remaining_valid_tasks:
                    self.logger.info(f"Waiting patiently for {len(remaining_engine_names)} engines: {', '.join(remaining_engine_names)}")
                    self.logger.info("These engines are working but may be slow - will wait up to 5 more minutes total")
                    
                        # Stage 2A: Give slow engines more time (4 more minutes)
                        try:
                            additional_completed, still_pending = await asyncio.wait(
                                remaining_valid_tasks, 
                                timeout=240,  # 4 more minutes for slow but working engines
                                return_when=asyncio.ALL_COMPLETED  # Wait for ALL remaining
                            )                        for task in additional_completed:
                            try:
                                result = await task
                                api_results.append(result)
                                engine_idx = api_tasks.index(task)
                                engine_name = active_engines[engine_idx].__class__.__name__
                                self.logger.info(f"[PATIENT SUCCESS] {engine_name}: {result.get('verdict', 'unknown')} (worth the wait!)")
                            except Exception as e:
                                engine_idx = api_tasks.index(task)
                                engine_name = active_engines[engine_idx].__class__.__name__
                                self.logger.warning(f"[SLOW ENGINE ERROR] {engine_name}: {str(e)}")
                                api_results.append({
                                    "engine": engine_name,
                                    "verdict": "error", 
                                    "confidence": 0.0,
                                    "error": f"Slow engine error: {str(e)}"
                                })
                        
                        # Stage 2B: Final patience for extremely slow engines (2 more minutes)
                        if still_pending:
                            remaining_names = [active_engines[api_tasks.index(task)].__class__.__name__ for task in still_pending]
                            self.logger.info(f"Final patience for {len(still_pending)} very slow engines: {', '.join(remaining_names)}")
                            
                            try:
                                final_completed, truly_hanging = await asyncio.wait(
                                    still_pending, 
                                    timeout=60,  # Final 1 minute
                                    return_when=asyncio.ALL_COMPLETED
                                )
                                
                                for task in final_completed:
                                    try:
                                        result = await task
                                        api_results.append(result)
                                        engine_idx = api_tasks.index(task)
                                        engine_name = active_engines[engine_idx].__class__.__name__
                                        self.logger.info(f"[ULTRA PATIENT SUCCESS] {engine_name}: {result.get('verdict', 'unknown')} (extremely slow but got result!)")
                                    except Exception as e:
                                        engine_idx = api_tasks.index(task)
                                        engine_name = active_engines[engine_idx].__class__.__name__
                                        api_results.append({
                                            "engine": engine_name,
                                            "verdict": "error", 
                                            "confidence": 0.0,
                                            "error": f"Ultra-slow engine error: {str(e)}"
                                        })
                                
                                # Only now give up on truly hanging engines
                                for task in truly_hanging:
                                    task.cancel()
                                    engine_idx = api_tasks.index(task)
                                    engine_name = active_engines[engine_idx].__class__.__name__
                                    self.logger.error(f"[EXTREME TIMEOUT] {engine_name} appears to be hanging (>7 minutes total)")
                                    api_results.append({
                                        "engine": engine_name,
                                        "verdict": "error", 
                                        "confidence": 0.0,
                                        "error": "Engine appears to be hanging after 7+ minutes"
                                    })
                                    
                            except asyncio.TimeoutError:
                                for task in still_pending:
                                    task.cancel()
                                    
                    except asyncio.TimeoutError:
                        self.logger.warning("Some engines exceeded extended timeout")
                        for task in remaining_valid_tasks:
                            task.cancel()
            
            # Count successful results
            final_successful = [r for r in api_results if r.get("verdict") != "error"]
            self.logger.info(f"[SUCCESS] {len(final_successful)}/{len(active_engines)} engines responded successfully")
            
            # Step 4: Include local scanner results if available
            local_scanner_result = await self._run_local_scanner(file_data, file_name)
            if local_scanner_result:
                api_results.append(local_scanner_result)
                self.logger.info("[OK] Local scanner analysis included")
            
            # Step 5: Aggregate all results
            self.logger.info("Aggregating results...")
            final_result = await self.aggregator.aggregate_results(file_info, api_results)
            
            # Step 6: Cache the result
            if use_cache and final_successful:
                self.logger.info("[CACHE] Caching analysis result...")
                self.cache_manager.store_analysis(file_info, final_result)
            
            # Add processing metadata
            processing_time = time.time() - start_time
            final_result["processing_time_ms"] = round(processing_time * 1000, 2)
            final_result["cache_info"] = {"cached": False, "fresh_analysis": True}
            
            self.logger.info(f"[SUCCESS] Analysis complete - Threat Level: {final_result['summary']['overall_threat_level']}")
            return final_result
            
        except Exception as e:
            self.logger.error(f"[ERROR] Analysis failed: {str(e)}")
            processing_time = time.time() - start_time
            
            return {
                "file_name": file_name,
                "sha256": "",
                "blake3": "",
                "analysis_timestamp": int(time.time()),
                "processing_time_ms": round(processing_time * 1000, 2),
                "summary": {
                    "overall_threat_level": "Error",
                    "threat_score": 0.0,
                    "explanation": f"Analysis failed: {str(e)}"
                },
                "detailed_results": [],
                "error": str(e)
            }
    
    async def _query_engine_with_logging(self, engine: BaseAPI, file_hash: str) -> Dict[str, Any]:
        """Query an API engine with detailed logging"""
        engine_name = engine.__class__.__name__
        start_time = time.time()
        
        try:
            self.logger.info(f"[QUERY] Querying {engine_name}...")
            result = await engine.query_hash(file_hash)
            
            response_time = time.time() - start_time
            verdict = result.get("verdict", "unknown")
            
            if verdict == "error":
                self.logger.warning(f"[WARNING] {engine_name} returned error: {result.get('error', 'Unknown error')}")
            else:
                self.logger.info(f"[OK] {engine_name} completed - Verdict: {verdict} ({response_time:.2f}s)")
            
            return result
            
        except Exception as e:
            response_time = time.time() - start_time
            self.logger.error(f"[ERROR] {engine_name} failed after {response_time:.2f}s: {str(e)}")
            raise
    
    async def _run_local_scanner(self, file_data: bytes, file_name: str) -> Optional[Dict[str, Any]]:
        """Run local static analysis scanner"""
        try:
            from scanner import MalwareScanner  # Import existing local scanner
            
            # Write file temporarily for local scanner
            import tempfile
            with tempfile.NamedTemporaryFile(delete=False, suffix=f"_{file_name}") as temp_file:
                temp_file.write(file_data)
                temp_file_path = temp_file.name
            
            try:
                # Run local scanner
                scanner = MalwareScanner()
                result = scanner.scan_file(temp_file_path)
                
                # Convert to standard format
                verdict = result.get("verdict", "unknown").lower()
                confidence = 0.8 if verdict in ["malicious", "suspicious"] else 0.6
                
                return {
                    "engine": "LocalScanner",
                    "verdict": verdict,
                    "confidence": confidence,
                    "timestamp": int(time.time()),
                    "details": result,
                    "error": None
                }
                
            finally:
                # Clean up temporary file
                os.unlink(temp_file_path)
                
        except ImportError:
            self.logger.warning("Local scanner not available")
            return None
        except Exception as e:
            self.logger.error(f"Local scanner failed: {str(e)}")
            return {
                "engine": "LocalScanner",
                "verdict": "error",
                "confidence": 0.0,
                "error": str(e)
            }
    
    async def analyze_hash(self, file_hash: str, hash_type: str = "sha256") -> Dict[str, Any]:
        """
        Analyze a file by hash only (no file data available)
        
        Args:
            file_hash: Hash value to analyze
            hash_type: Type of hash (sha256 or blake3)
            
        Returns:
            Analysis results based on hash lookup only
        """
        start_time = time.time()
        
        try:
            self.logger.info(f"Starting hash-only analysis for {hash_type}: {file_hash[:16]}...")
            
            # Check cache first
            cached_result = self.cache_manager.get_analysis(file_hash, hash_type)
            if cached_result:
                self.logger.info("[OK] Cache hit for hash analysis")
                return cached_result
            
            # Query all APIs for hash information
            api_tasks = [
                engine.query_hash(file_hash if hash_type == "sha256" else file_hash)
                for engine in self.api_engines
            ]
            
            api_results = await asyncio.gather(*api_tasks, return_exceptions=True)
            
            # Process results
            formatted_results = []
            for i, result in enumerate(api_results):
                engine_name = self.api_engines[i].__class__.__name__
                
                if isinstance(result, Exception):
                    formatted_results.append({
                        "engine": engine_name,
                        "verdict": "error",
                        "confidence": 0.0,
                        "error": str(result)
                    })
                else:
                    formatted_results.append(result)
            
            # Create file info for aggregation
            file_info = {
                "sha256": file_hash if hash_type == "sha256" else "",
                "blake3": file_hash if hash_type == "blake3" else "",
                "file_name": f"hash_analysis_{file_hash[:8]}",
                "file_size": 0
            }
            
            # Aggregate results
            final_result = await self.aggregator.aggregate_results(file_info, formatted_results)
            
            # Cache the result
            self.cache_manager.store_analysis(file_info, final_result)
            
            processing_time = time.time() - start_time
            final_result["processing_time_ms"] = round(processing_time * 1000, 2)
            final_result["analysis_type"] = "hash_only"
            
            return final_result
            
        except Exception as e:
            self.logger.error(f"Hash analysis failed: {str(e)}")
            return {
                "error": str(e),
                "analysis_type": "hash_only",
                "processing_time_ms": round((time.time() - start_time) * 1000, 2)
            }
    
    def get_engine_status(self) -> Dict[str, Any]:
        """Get status of all API engines"""
        status = {
            "total_engines": len(self.api_engines),
            "engines": [],
            "cache_stats": self.cache_manager.get_cache_stats()
        }
        
        for engine in self.api_engines:
            engine_info = {
                "name": engine.__class__.__name__,
                "configured": bool(engine.api_key) if hasattr(engine, 'api_key') else True,
                "base_url": getattr(engine, 'base_url', 'N/A'),
                "rate_limit": getattr(engine, 'rate_limit_delay', 'N/A')
            }
            status["engines"].append(engine_info)
        
        return status
    
    async def health_check(self) -> Dict[str, Any]:
        """Perform health check on all engines"""
        self.logger.info("Performing health check...")
        
        # Test with a known clean hash (empty file SHA-256)
        test_hash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        
        health_status = {
            "timestamp": int(time.time()),
            "overall_status": "healthy",
            "engines": {},
            "cache_status": "unknown"
        }
        
        # Test each engine
        for engine in self.api_engines:
            engine_name = engine.__class__.__name__
            
            try:
                start_time = time.time()
                result = await engine.query_hash(test_hash)
                response_time = time.time() - start_time
                
                health_status["engines"][engine_name] = {
                    "status": "healthy" if result.get("verdict") != "error" else "degraded",
                    "response_time_ms": round(response_time * 1000, 2),
                    "error": result.get("error")
                }
                
            except Exception as e:
                health_status["engines"][engine_name] = {
                    "status": "unhealthy",
                    "error": str(e)
                }
        
        # Test cache
        try:
            cache_stats = self.cache_manager.get_cache_stats()
            health_status["cache_status"] = "healthy"
            health_status["cache_info"] = cache_stats
        except Exception as e:
            health_status["cache_status"] = "unhealthy"
            health_status["cache_error"] = str(e)
        
        # Determine overall status
        engine_statuses = [e["status"] for e in health_status["engines"].values()]
        if "unhealthy" in engine_statuses:
            health_status["overall_status"] = "degraded"
        elif all(s == "healthy" for s in engine_statuses):
            health_status["overall_status"] = "healthy"
        else:
            health_status["overall_status"] = "degraded"
        
        return health_status

# Factory function for easy initialization
def create_scanner(config_file: str = None, **kwargs) -> MultiEngineScanner:
    """
    Create and initialize a MultiEngineScanner instance
    
    Args:
        config_file: Path to JSON configuration file
        **kwargs: Configuration overrides
        
    Returns:
        Initialized scanner instance
    """
    # Load environment variables from .env file
    try:
        from dotenv import load_dotenv
        load_dotenv()
    except ImportError:
        pass  # dotenv not required for basic functionality
    
    config = {}
    
    # Load config file if provided
    if config_file and Path(config_file).exists():
        import json
        with open(config_file) as f:
            config = json.load(f)
    
    # Apply overrides
    config.update(kwargs)
    
    return MultiEngineScanner(config)

if __name__ == "__main__":
    import sys
    import argparse
    
    # Parse command line arguments
    parser = argparse.ArgumentParser(description="NeuroSec Multi-Engine Malware Scanner")
    parser.add_argument("--demo", action="store_true", help="Run demo mode with API tests")
    parser.add_argument("--quick-demo", action="store_true", help="Run quick demo without API calls")
    parser.add_argument("--status", action="store_true", help="Show engine status only")
    
    args = parser.parse_args()
    
    if args.demo:
        # Full demo with API calls
        print("[DEMO] Running FULL DEMO mode (with API calls)...")
        
        async def full_demo():
            try:
                # Initialize scanner with minimal config
                scanner = create_scanner(
                    virustotal_api_key=os.getenv("VIRUSTOTAL_API_KEY", "demo_key"),
                    cache_ttl=3600  # 1 hour for demo
                )
                
                # Show engine status
                status = scanner.get_engine_status()
                print("=== Engine Status ===")
                for engine in status["engines"]:
                    print(f"• {engine['name']}: {'[OK]' if engine['configured'] else '[ERROR]'}")
                
                # Perform health check with timeout
                print("\n=== Health Check ===")
                try:
                    health = await asyncio.wait_for(scanner.health_check(), timeout=30.0)
                    print(f"Overall Status: {health['overall_status']}")
                except asyncio.TimeoutError:
                    print("Health check timed out after 30 seconds")
                
                # Demo hash analysis with timeout
                print("\n=== Hash Analysis Demo ===")
                test_hash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"  # Empty file
                try:
                    result = await asyncio.wait_for(scanner.analyze_hash(test_hash), timeout=60.0)
                    print(f"Threat Level: {result['summary']['overall_threat_level']}")
                    print(f"Sources: {result['summary']['total_sources']}")
                except asyncio.TimeoutError:
                    print("Hash analysis timed out after 60 seconds")
                    
            except Exception as e:
                print(f"Demo error: {str(e)}")
        
        import asyncio
        asyncio.run(full_demo())
        
    elif args.quick_demo:
        # Quick demo without API calls
        print("[DEMO] Running QUICK DEMO mode (no API calls)...")
        
        try:
            # Initialize scanner with minimal config
            scanner = create_scanner(
                virustotal_api_key=os.getenv("VIRUSTOTAL_API_KEY", "demo_key"),
                cache_ttl=3600
            )
            
            # Show engine status only
            status = scanner.get_engine_status()
            print("=== Engine Status ===")
            for engine in status["engines"]:
                print(f"• {engine['name']}: {'[OK]' if engine['configured'] else '[ERROR]'}")
            
            print(f"[OK] Scanner initialized with {len(status['engines'])} engines")
            print("[INFO] Use --demo flag for full API testing")
            
        except Exception as e:
            print(f"Quick demo error: {str(e)}")
            
    elif args.status:
        # Status check only
        print("[STATUS] Engine Status Check...")
        
        try:
            scanner = create_scanner()
            status = scanner.get_engine_status()
            
            print("=== Engine Configuration ===")
            for engine in status["engines"]:
                status_icon = "[OK]" if engine['configured'] else "[ERROR]"
                print(f"{status_icon} {engine['name']}: {'Configured' if engine['configured'] else 'Not configured'}")
            
        except Exception as e:
            print(f"Status check error: {str(e)}")
    
    else:
        # Default behavior - just show module info
        print("[INFO] NeuroSec Multi-Engine Scanner - Module loaded successfully")
        print("[INFO] Available commands:")
        print("   python multi_engine_scanner.py --status      # Show engine status")
        print("   python multi_engine_scanner.py --quick-demo  # Quick demo (no API calls)")
        print("   python multi_engine_scanner.py --demo        # Full demo (with API calls)")
        print("[INFO] Use via Node.js server for actual file analysis")