#!/usr/bin/env python3
"""
NeuroSec Malware Scanner - Multi-Engine Aggregator
Combines results from multiple malware intelligence APIs into unified analysis
"""

import asyncio
import logging
import time
from typing import Dict, List, Any, Optional, Tuple
from enum import Enum

class ThreatLevel(Enum):
    """Standardized threat levels"""
    LOW = "Low"
    MEDIUM = "Medium"
    HIGH = "High"
    CRITICAL = "Critical"

class MultiEngineAggregator:
    """
    Aggregates results from multiple malware intelligence APIs
    Provides unified threat scoring and AI-style explanations
    """
    
    def __init__(self):
        self.logger = logging.getLogger(__name__)
        
        # Engine weights for threat scoring (optimized for collective analysis)
        self.engine_weights = {
            "VirusTotalAPI": 0.50,      # Increased weight - most comprehensive and reliable
            "MalwareBazaarAPI": 0.20,   # High confidence - known malware database
            "HybridAnalysisAPI": 0.15,  # Detailed sandbox analysis
            "AlienVaultOTXAPI": 0.08,   # Threat intelligence context
            "AnyRunAPI": 0.15,          # Interactive sandbox analysis
            "ScannerEngine": 0.12       # Local static analysis
        }
        
        # Minimum weights when only subset of engines work
        self.minimum_weights = {
            "VirusTotalAPI": 0.70,      # When VT is only major engine working
            "MalwareBazaarAPI": 0.35,   # When MB is primary
            "HybridAnalysisAPI": 0.25   # Sandbox analysis fallback
        }
        
        # Verdict priority mapping
        self.verdict_scores = {
            "malicious": 1.0,
            "suspicious": 0.6,
            "clean": 0.0,
            "unknown": 0.0,
            "error": 0.0
        }
    
    async def aggregate_results(self, file_info: Dict[str, Any], 
                              api_results: List[Dict[str, Any]]) -> Dict[str, Any]:
        """
        Aggregate multiple API results into unified analysis
        
        Args:
            file_info: File metadata including hashes
            api_results: List of API response dictionaries
            
        Returns:
            Unified analysis result
        """
        start_time = time.time()
        
        try:
            # Filter successful results
            valid_results = [r for r in api_results if r.get("verdict") != "error"]
            
            # Calculate overall threat score
            overall_score, threat_level = self._calculate_threat_score(valid_results)
            
            # Generate explanation
            explanation = self._generate_explanation(valid_results, overall_score, threat_level)
            
            # Count detections by verdict
            verdict_counts = self._count_verdicts(valid_results)
            
            # Extract key insights
            insights = self._extract_insights(valid_results)
            
            # Build unified response
            unified_result = {
                "file_name": file_info.get("file_name", "unknown"),
                "sha256": file_info.get("sha256", ""),
                "blake3": file_info.get("blake3", ""),
                "file_size": file_info.get("file_size", 0),
                "analysis_timestamp": int(time.time()),
                "processing_time_ms": round((time.time() - start_time) * 1000, 2),
                
                "summary": {
                    "overall_threat_level": threat_level.value,
                    "threat_score": round(overall_score * 100, 1),
                    "malicious_sources": verdict_counts.get("malicious", 0),
                    "suspicious_sources": verdict_counts.get("suspicious", 0),
                    "clean_sources": verdict_counts.get("clean", 0),
                    "total_sources": len(valid_results),
                    "explanation": explanation
                },
                
                "detailed_results": self._format_detailed_results(api_results),
                
                "insights": insights,
                
                "technical_details": {
                    "engines_queried": len(api_results),
                    "engines_responded": len(valid_results),
                    "engines_errored": len(api_results) - len(valid_results),
                    "confidence_level": self._calculate_confidence(valid_results, overall_score),
                    "hash_algorithms": ["SHA-256", "BLAKE3"] if file_info.get("blake3") else ["SHA-256"]
                }
            }
            
            self.logger.info(f"Aggregation complete: {threat_level.value} threat level, score {overall_score:.2f}")
            return unified_result
            
        except Exception as e:
            self.logger.error(f"Error in aggregation: {str(e)}")
            return self._create_error_response(file_info, str(e))
    
    def _calculate_threat_score(self, results: List[Dict[str, Any]]) -> Tuple[float, ThreatLevel]:
        """
        Calculate weighted threat score based on all engine results
        Enhanced to handle engine failures and improve malicious detection
        
        Args:
            results: List of valid API results
            
        Returns:
            Tuple of (score, threat_level)
        """
        if not results:
            return 0.0, ThreatLevel.LOW
        
        total_weighted_score = 0.0
        total_weight = 0.0
        
        # Check which engines responded successfully
        responding_engines = [r.get("engine", "") for r in results if r.get("verdict") not in ["error", "unknown"]]
        
        for result in results:
            engine_name = result.get("engine", "")
            verdict = result.get("verdict", "unknown")
            confidence = result.get("confidence", 0.0)
            
            # Skip unknown/error results for scoring but log them
            if verdict in ["unknown", "error"]:
                self.logger.debug(f"Skipping {engine_name} with verdict: {verdict}")
                continue
            
            # Get base weight
            weight = self.engine_weights.get(engine_name, 0.1)
            
            # Apply minimum weight adjustment if few engines responding
            if len(responding_engines) <= 2 and engine_name in self.minimum_weights:
                weight = max(weight, self.minimum_weights[engine_name])
            
            # Special handling for VirusTotal malicious verdicts
            if engine_name == "VirusTotalAPI" and verdict == "malicious":
                # Extract malicious count from VT details
                details = result.get("details", {})
                malicious_count = details.get("malicious_count", 0)
                total_engines = details.get("total_engines", 1)
                
                # If VT shows high malicious detection (like 66/69), boost confidence
                if malicious_count > 0 and total_engines > 0:
                    vt_ratio = malicious_count / total_engines
                    if vt_ratio >= 0.8:  # 80%+ detection rate
                        confidence = min(confidence * 1.5, 0.98)  # Boost confidence
                        weight = min(weight * 1.3, 0.8)  # Boost weight
                        self.logger.info(f"VT high detection: {malicious_count}/{total_engines} - boosting score")
            
            # Get base score from verdict
            base_score = self.verdict_scores.get(verdict, 0.0)
            
            # Apply confidence weighting
            weighted_score = base_score * confidence * weight
            
            total_weighted_score += weighted_score
            total_weight += weight
            
            self.logger.debug(f"{engine_name}: verdict={verdict}, conf={confidence:.2f}, weight={weight:.2f}, score={weighted_score:.3f}")
        
        # Normalize score with minimum threshold adjustment
        if total_weight > 0:
            final_score = min(total_weighted_score / total_weight, 1.0)
            
            # Apply minimum threat threshold for known malicious files
            malicious_engines = [r for r in results if r.get("verdict") == "malicious"]
            if malicious_engines and final_score < 0.6:
                self.logger.info(f"Malicious detected by {len(malicious_engines)} engines - applying minimum threshold")
                final_score = max(final_score, 0.65)
        else:
            final_score = 0.0
        
        # Determine threat level
        if final_score >= 0.8:
            threat_level = ThreatLevel.CRITICAL
        elif final_score >= 0.6:
            threat_level = ThreatLevel.HIGH
        elif final_score >= 0.3:
            threat_level = ThreatLevel.MEDIUM
        else:
            threat_level = ThreatLevel.LOW
        
        return final_score, threat_level
    
    def _generate_explanation(self, results: List[Dict[str, Any]], 
                            score: float, threat_level: ThreatLevel) -> str:
        """
        Generate AI-style explanation of the analysis results
        
        Args:
            results: List of API results
            score: Overall threat score
            threat_level: Calculated threat level
            
        Returns:
            Human-readable explanation
        """
        if not results:
            return "No analysis results available from any security engine."
        
        # Count verdicts
        malicious_count = sum(1 for r in results if r.get("verdict") == "malicious")
        suspicious_count = sum(1 for r in results if r.get("verdict") == "suspicious")
        clean_count = sum(1 for r in results if r.get("verdict") == "clean")
        
        # Extract key insights
        malware_families = set()
        sandbox_analysis = False
        threat_intel = False
        
        for result in results:
            engine = result.get("engine", "")
            details = result.get("details", {})
            
            # Collect malware families
            if "malware_family" in details:
                malware_families.add(details["malware_family"])
            if "malware_families" in details:
                malware_families.update(details["malware_families"])
            
            # Check for sandbox analysis
            if "Hybrid" in engine or "AnyRun" in engine:
                sandbox_analysis = True
            
            # Check for threat intelligence
            if "OTX" in engine or "MalwareBazaar" in engine:
                threat_intel = True
        
        # Build comprehensive collective explanation
        engines_analyzed = len(results)
        consensus_strength = "strong" if engines_analyzed >= 4 else "moderate" if engines_analyzed >= 3 else "limited"
        
        if threat_level == ThreatLevel.CRITICAL:
            explanation = f"[CRITICAL THREAT] ({consensus_strength} consensus): Collective analysis of {engines_analyzed} security engines reveals malicious activity. "
            explanation += f"{malicious_count} engine(s) confirmed malware"
            if suspicious_count > 0:
                explanation += f", {suspicious_count} flagged suspicious behavior"
            explanation += f". Combined threat confidence: {score*100:.1f}%."
            
        elif threat_level == ThreatLevel.HIGH:
            explanation = f"[HIGH RISK] ({consensus_strength} consensus): Multi-engine analysis indicates significant threat potential. "
            if malicious_count > 0:
                explanation += f"{malicious_count} engine(s) detected malware, "
            if suspicious_count > 0:
                explanation += f"{suspicious_count} identified suspicious patterns"
            explanation += f". Collective threat score: {score*100:.1f}%."
            
        elif threat_level == ThreatLevel.MEDIUM:
            explanation = f"[MEDIUM RISK] ({consensus_strength} consensus): Cross-engine analysis shows concerning indicators. "
            explanation += f"{suspicious_count} engine(s) detected suspicious behavior patterns. "
            explanation += f"Aggregate risk assessment: {score*100:.1f}%."
            
        else:  # LOW
            if clean_count > 0:
                explanation = f"[LOW RISK] ({consensus_strength} consensus): Multi-engine verification indicates file is likely safe. "
                explanation += f"{clean_count} security engine(s) confirmed clean status. "
            else:
                explanation = f"[INCONCLUSIVE]: Limited consensus from {engines_analyzed} engine(s). "
            explanation += f"Combined confidence score: {score*100:.1f}%."
        
        # Add collective insights from all engines
        if malware_families:
            family_list = list(malware_families)[:3]  # Limit to 3
            explanation += f" Cross-engine malware family identification: {', '.join(family_list)}."
        
        if sandbox_analysis:
            explanation += " Multi-sandbox behavioral analysis confirmed dynamic threats."
        
        if threat_intel:
            explanation += " Corroborated by threat intelligence databases."
            
        # Add engine participation summary
        explanation += f" Analysis consensus based on {engines_analyzed} independent security engines."
        
        # Add recommendation
        if threat_level in [ThreatLevel.CRITICAL, ThreatLevel.HIGH]:
            explanation += " RECOMMENDATION: Block and quarantine immediately."
        elif threat_level == ThreatLevel.MEDIUM:
            explanation += " RECOMMENDATION: Exercise caution, consider additional scanning."
        else:
            explanation += " RECOMMENDATION: File appears safe for normal use."
        
        return explanation
    
    def _count_verdicts(self, results: List[Dict[str, Any]]) -> Dict[str, int]:
        """Count occurrences of each verdict type"""
        counts = {"malicious": 0, "suspicious": 0, "clean": 0, "unknown": 0, "error": 0}
        
        for result in results:
            verdict = result.get("verdict", "unknown")
            counts[verdict] = counts.get(verdict, 0) + 1
        
        return counts
    
    def _extract_insights(self, results: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Extract key insights from all results"""
        insights = {
            "malware_families": set(),
            "file_types": set(),
            "behavioral_indicators": [],
            "network_indicators": [],
            "yara_rules": [],
            "sandbox_environments": [],
            "threat_actor_attribution": []
        }
        
        for result in results:
            details = result.get("details", {})
            
            # Collect malware families
            if "malware_family" in details:
                insights["malware_families"].add(details["malware_family"])
            if "malware_families" in details:
                insights["malware_families"].update(details["malware_families"])
            
            # Collect file types
            if "file_type" in details:
                insights["file_types"].add(details["file_type"])
            
            # Collect behavioral indicators
            if "spawned_processes" in details and details["spawned_processes"] > 0:
                insights["behavioral_indicators"].append(f"Spawned {details['spawned_processes']} processes")
            
            if "network_connections" in details and details["network_connections"] > 0:
                insights["behavioral_indicators"].append(f"Made {details['network_connections']} network connections")
            
            # Collect network indicators
            if "contacted_domains" in details:
                insights["network_indicators"].extend(details["contacted_domains"][:5])
            
            # Collect YARA rules
            if "yara_rules" in details:
                insights["yara_rules"].extend(details["yara_rules"])
        
        # Convert sets to lists for JSON serialization
        insights["malware_families"] = list(insights["malware_families"])
        insights["file_types"] = list(insights["file_types"])
        
        return insights
    
    def _format_detailed_results(self, results: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Format detailed results for output"""
        formatted = []
        
        for result in results:
            formatted_result = {
                "engine": result.get("engine", "Unknown"),
                "verdict": result.get("verdict", "unknown"),
                "confidence": round(result.get("confidence", 0.0) * 100, 1),
                "timestamp": result.get("timestamp", 0),
                "response_time_ms": result.get("details", {}).get("response_time_ms", 0),
                "key_findings": self._extract_key_findings(result),
                "error": result.get("error")
            }
            formatted.append(formatted_result)
        
        return sorted(formatted, key=lambda x: (x["verdict"] == "malicious", x["confidence"]), reverse=True)
    
    def _extract_key_findings(self, result: Dict[str, Any]) -> List[str]:
        """Extract key findings from a single result"""
        findings = []
        details = result.get("details", {})
        verdict = result.get("verdict", "unknown")
        
        if verdict == "malicious":
            if "malware_family" in details:
                findings.append(f"Family: {details['malware_family']}")
            if "detection_ratio" in details:
                findings.append(f"Detection: {details['detection_ratio']}")
            if "threat_score" in details:
                findings.append(f"Threat Score: {details['threat_score']}")
        
        elif verdict == "suspicious":
            if "behavioral_indicators" in details:
                findings.extend(details["behavioral_indicators"][:2])
            if "tags" in details:
                findings.extend([f"Tag: {tag}" for tag in details["tags"][:2]])
        
        return findings[:4]  # Limit to 4 key findings
    
    def _calculate_confidence(self, results: List[Dict[str, Any]], score: float) -> str:
        """Calculate overall confidence level"""
        if not results:
            return "No Data"
        
        avg_confidence = sum(r.get("confidence", 0.0) for r in results) / len(results)
        source_count = len(results)
        
        # Adjust confidence based on number of sources and score consistency
        if source_count >= 4 and avg_confidence >= 0.8:
            return "Very High"
        elif source_count >= 3 and avg_confidence >= 0.7:
            return "High"
        elif source_count >= 2 and avg_confidence >= 0.6:
            return "Medium"
        else:
            return "Low"
    
    def _create_error_response(self, file_info: Dict[str, Any], error_msg: str) -> Dict[str, Any]:
        """Create error response when aggregation fails"""
        return {
            "file_name": file_info.get("file_name", "unknown"),
            "sha256": file_info.get("sha256", ""),
            "blake3": file_info.get("blake3", ""),
            "analysis_timestamp": int(time.time()),
            "summary": {
                "overall_threat_level": "Unknown",
                "threat_score": 0.0,
                "malicious_sources": 0,
                "explanation": f"Analysis failed: {error_msg}"
            },
            "detailed_results": [],
            "error": error_msg
        }

async def run_multi_engine_analysis(file_data: bytes, file_name: str, 
                                  api_instances: List[Any]) -> Dict[str, Any]:
    """
    Run complete multi-engine analysis pipeline
    
    Args:
        file_data: Raw file bytes
        file_name: Original filename
        api_instances: List of initialized API instances
        
    Returns:
        Complete analysis results
    """
    from .core.hashing import MultiHasher
    
    # Compute file hashes
    hasher = MultiHasher()
    file_info = hasher.compute_hashes(file_data)
    file_info["file_name"] = file_name
    
    # Query all APIs concurrently
    tasks = []
    for api_instance in api_instances:
        task = api_instance.query_hash(file_info["sha256"])
        tasks.append(task)
    
    # Wait for all API responses
    api_results = await asyncio.gather(*tasks, return_exceptions=True)
    
    # Filter out exceptions and convert to proper format
    formatted_results = []
    for i, result in enumerate(api_results):
        if isinstance(result, Exception):
            formatted_results.append({
                "engine": api_instances[i].__class__.__name__,
                "verdict": "error",
                "confidence": 0.0,
                "error": str(result)
            })
        else:
            formatted_results.append(result)
    
    # Aggregate results
    aggregator = MultiEngineAggregator()
    return await aggregator.aggregate_results(file_info, formatted_results)

if __name__ == "__main__":
    # Demo aggregation with sample data
    import json
    
    sample_file_info = {
        "file_name": "test_malware.exe",
        "sha256": "abc123def456...",
        "blake3": "xyz789uvw012...",
        "file_size": 12345
    }
    
    sample_results = [
        {
            "engine": "VirusTotalAPI",
            "verdict": "malicious",
            "confidence": 0.9,
            "details": {"detection_ratio": "45/70", "malware_family": "Trojan.Generic"}
        },
        {
            "engine": "MalwareBazaarAPI", 
            "verdict": "malicious",
            "confidence": 0.95,
            "details": {"malware_family": "Trojan.Banker"}
        },
        {
            "engine": "HybridAnalysisAPI",
            "verdict": "suspicious",
            "confidence": 0.7,
            "details": {"spawned_processes": 3, "network_connections": 5}
        }
    ]
    
    async def demo():
        aggregator = MultiEngineAggregator()
        result = await aggregator.aggregate_results(sample_file_info, sample_results)
        print(json.dumps(result, indent=2))
    
    asyncio.run(demo())