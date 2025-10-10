#!/usr/bin/env python3
"""
NeuroSec Malware Scanner - Hybrid Analysis API Integration
CrowdStrike Sandbox v2 API for advanced malware analysis
"""

import asyncio
from typing import Dict, Any, Optional
from .base_api import BaseAPI

class HybridAnalysisAPI(BaseAPI):
    """
    Hybrid Analysis (CrowdStrike) API integration
    Provides sandbox analysis results and threat intelligence
    """
    
    def __init__(self, api_key: Optional[str] = None):
        super().__init__(api_key, timeout=25)  # Reduced from 45s
        self.base_url = "https://www.hybrid-analysis.com/api/v2"
        self.rate_limit_delay = 2  # 2 seconds between requests
        
    async def query_hash(self, file_hash: str) -> Dict[str, Any]:
        """
        Query Hybrid Analysis for file hash information
        
        Args:
            file_hash: SHA-256 hash to query
            
        Returns:
            Normalized analysis results
        """
        if not self.api_key:
            return self.get_standard_response("error", 0.0, {}, "API key not configured")
        
        url = f"{self.base_url}/search/hash"
        headers = {
            "api-key": self.api_key,
            "user-agent": "NeuroSec-Malware-Scanner"
        }
        params = {"hash": file_hash}
        
        self.logger.info(f"Querying Hybrid Analysis for hash: {file_hash[:16]}...")
        
        raw_response = await self._make_request(url, headers, params)
        
        if not raw_response:
            return self.get_standard_response("error", 0.0, {}, "No response from API")
        
        if "error" in raw_response:
            if raw_response["error"] == "not_found":
                return self.get_standard_response("unknown", 0.0, {"message": "Hash not found"})
            return self.get_standard_response("error", 0.0, raw_response, raw_response.get("error", "Unknown error"))
        
        return self.normalize_response(raw_response)
    
    def normalize_response(self, raw_response: Dict[str, Any]) -> Dict[str, Any]:
        """
        Normalize Hybrid Analysis response to standard format
        
        Args:
            raw_response: Raw API response
            
        Returns:
            Normalized response
        """
        try:
            # Hybrid Analysis returns a list of results
            results = raw_response.get("result", [])
            
            if not results:
                return self.get_standard_response("unknown", 0.0, {"message": "No analysis results"})
            
            # Use the most recent analysis
            latest_result = max(results, key=lambda x: x.get("analysis_start_time", 0))
            
            # Extract key information
            verdict = latest_result.get("verdict", "").lower()
            threat_score = latest_result.get("threat_score", 0)
            
            # Map verdict to standard format
            if verdict in ["malicious", "suspicious"]:
                normalized_verdict = verdict
                confidence = min(threat_score / 100.0, 1.0) if threat_score else 0.7
            elif verdict == "no specific threat":
                normalized_verdict = "clean"
                confidence = 0.8
            else:
                normalized_verdict = "unknown"
                confidence = 0.0
            
            # Extract detailed information
            details = {
                "verdict": verdict,
                "threat_score": threat_score,
                "analysis_start_time": latest_result.get("analysis_start_time"),
                "environment_id": latest_result.get("environment_id"),
                "job_id": latest_result.get("job_id"),
                "submit_name": latest_result.get("submit_name", ""),
                "file_type": latest_result.get("type_short", ""),
                "file_size": latest_result.get("size", 0),
                "sha256": latest_result.get("sha256", ""),
                "md5": latest_result.get("md5", ""),
                "malware_families": latest_result.get("vx_family", ""),
                "tags": latest_result.get("tags", []),
                "total_network_connections": latest_result.get("total_network_connections", 0),
                "total_processes": latest_result.get("total_processes", 0),
                "total_signatures": latest_result.get("total_signatures", 0)
            }
            
            # Add sandbox-specific insights
            if latest_result.get("domains"):
                details["contacted_domains"] = latest_result["domains"]
            
            if latest_result.get("compromised_hosts"):
                details["compromised_hosts"] = latest_result["compromised_hosts"]
                
            if latest_result.get("processes"):
                details["spawned_processes"] = len(latest_result["processes"])
            
            return self.get_standard_response(normalized_verdict, confidence, details)
            
        except Exception as e:
            self.logger.error(f"Error normalizing Hybrid Analysis response: {str(e)}")
            return self.get_standard_response("error", 0.0, {"raw_response": raw_response}, str(e))

class AnyRunAPI(BaseAPI):
    """
    Any.Run public hash database API integration
    Provides sandbox analysis results from the Any.Run platform
    """
    
    def __init__(self, api_key: Optional[str] = None):
        super().__init__(api_key, timeout=20)  # Reduced from 30s
        self.base_url = "https://api.any.run/v1"
        self.rate_limit_delay = 1.5
        
    async def query_hash(self, file_hash: str) -> Dict[str, Any]:
        """
        Query Any.Run for file hash information
        
        Args:
            file_hash: SHA-256 hash to query
            
        Returns:
            Normalized analysis results
        """
        # Any.Run public API often doesn't require API key for hash lookups
        url = f"{self.base_url}/analysis"
        headers = {
            "Accept": "application/json",
            "User-Agent": "NeuroSec-Malware-Scanner"
        }
        
        if self.api_key:
            headers["Authorization"] = f"API-Key {self.api_key}"
        
        params = {"hash": file_hash, "limit": 5}
        
        self.logger.info(f"Querying Any.Run for hash: {file_hash[:16]}...")
        
        raw_response = await self._make_request(url, headers, params)
        
        if not raw_response:
            return self.get_standard_response("error", 0.0, {}, "No response from API")
        
        if "error" in raw_response:
            if raw_response["error"] == "not_found":
                return self.get_standard_response("unknown", 0.0, {"message": "Hash not found"})
            return self.get_standard_response("error", 0.0, raw_response, raw_response.get("error", "Unknown error"))
        
        return self.normalize_response(raw_response)
    
    def normalize_response(self, raw_response: Dict[str, Any]) -> Dict[str, Any]:
        """
        Normalize Any.Run response to standard format
        
        Args:
            raw_response: Raw API response
            
        Returns:
            Normalized response
        """
        try:
            results = raw_response.get("data", [])
            
            if not results:
                return self.get_standard_response("unknown", 0.0, {"message": "No analysis results"})
            
            # Use the most recent analysis
            latest_result = results[0] if results else {}
            
            # Extract threat information
            threats = latest_result.get("threats", [])
            verdict = "clean"
            confidence = 0.5
            
            if threats:
                # Determine overall verdict based on threat level
                max_threat_level = max((t.get("threatLevel", 0) for t in threats), default=0)
                
                if max_threat_level >= 3:  # High threat
                    verdict = "malicious"
                    confidence = 0.9
                elif max_threat_level >= 2:  # Medium threat
                    verdict = "suspicious"
                    confidence = 0.7
                else:  # Low threat or clean
                    verdict = "suspicious"
                    confidence = 0.5
            
            # Extract detailed information
            details = {
                "analysis_date": latest_result.get("date", ""),
                "file_name": latest_result.get("name", ""),
                "file_type": latest_result.get("type", ""),
                "analysis_id": latest_result.get("uuid", ""),
                "os": latest_result.get("os", ""),
                "threats": threats,
                "threat_count": len(threats),
                "tags": latest_result.get("tags", []),
                "significant": latest_result.get("significant", False),
                "mitre_matrix": latest_result.get("mitre", [])
            }
            
            # Add behavior analysis if available
            if latest_result.get("processes"):
                details["processes_analyzed"] = len(latest_result["processes"])
            
            if latest_result.get("connections"):
                details["network_connections"] = len(latest_result["connections"])
            
            return self.get_standard_response(verdict, confidence, details)
            
        except Exception as e:
            self.logger.error(f"Error normalizing Any.Run response: {str(e)}")
            return self.get_standard_response("error", 0.0, {"raw_response": raw_response}, str(e))