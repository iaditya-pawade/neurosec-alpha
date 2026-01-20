#!/usr/bin/env python3
"""
NeuroSec Malware Scanner - Security Vendor APIs
MetaDefender (OPSWAT) and AbuseIPDB integrations for additional security vendor coverage
"""

import asyncio
from typing import Dict, Any, Optional
from .base_api import BaseAPI

class MetaDefenderAPI(BaseAPI):
    """
    MetaDefender (OPSWAT) API integration
    Provides multi-engine antivirus scanning results from multiple security vendors
    """
    
    def __init__(self, api_key: Optional[str] = None):
        super().__init__(api_key, timeout=300)  # 5 minutes for comprehensive scanning
        self.base_url = "https://api.metadefender.com/v4"
        self.rate_limit_delay = 2  # Free tier limitations
        
    async def query_hash(self, file_hash: str) -> Dict[str, Any]:
        """
        Query MetaDefender for file hash information
        
        Args:
            file_hash: SHA-256 hash to query
            
        Returns:
            Normalized MetaDefender multi-engine results
        """
        if not self.api_key:
            return self.get_standard_response("error", 0.0, {}, "API key not configured")
        
        url = f"{self.base_url}/hash/{file_hash}"
        headers = {
            "apikey": self.api_key,
            "User-Agent": "NeuroSec-Malware-Scanner"
        }
        
        self.logger.info(f"Querying MetaDefender for hash: {file_hash[:16]}...")
        
        raw_response = await self._make_request(url, headers)
        
        if not raw_response:
            return self.get_standard_response("error", 0.0, {}, "No response from API")
        
        if "error" in raw_response:
            if raw_response["error"] == "not_found" or raw_response.get("error", {}).get("code") == 404000:
                return self.get_standard_response("unknown", 0.0, {"message": "Hash not found"})
            return self.get_standard_response("error", 0.0, raw_response, raw_response.get("error", "Unknown error"))
        
        return self.normalize_response(raw_response)
    
    def normalize_response(self, raw_response: Dict[str, Any]) -> Dict[str, Any]:
        """
        Normalize MetaDefender response to standard format
        
        Args:
            raw_response: Raw API response
            
        Returns:
            Normalized response with detailed security vendor results
        """
        try:
            scan_results = raw_response.get("scan_results", {})
            scan_details = scan_results.get("scan_details", {})
            
            # Extract scan statistics
            total_avs = scan_results.get("total_avs", 0)
            total_detected_avs = scan_results.get("total_detected_avs", 0)
            
            # Determine verdict
            if total_detected_avs > 0:
                verdict = "malicious"
                confidence = min(0.7 + (total_detected_avs / total_avs * 0.25), 0.95)
            else:
                verdict = "clean"
                confidence = 0.85
            
            # Extract detailed vendor results
            vendor_results = {}
            vendor_detections = []
            
            for engine_name, engine_data in scan_details.items():
                if isinstance(engine_data, dict):
                    threat_found = engine_data.get("threat_found", "")
                    scan_result = engine_data.get("scan_result_i", 0)
                    def_time = engine_data.get("def_time", "")
                    
                    # Map scan result codes to readable status
                    if scan_result == 0:
                        status = "Clean"
                    elif scan_result == 1:
                        status = "Infected"
                    elif scan_result == 2:
                        status = "Suspicious"
                    else:
                        status = "Unknown"
                    
                    vendor_results[engine_name] = {
                        "status": status,
                        "threat_name": threat_found or "Clean",
                        "definition_time": def_time,
                        "result_code": scan_result
                    }
                    
                    if threat_found:
                        vendor_detections.append({
                            "engine": engine_name,
                            "threat": threat_found,
                            "status": status
                        })
            
            # Extract file information
            file_info = raw_response.get("file_info", {})
            
            details = {
                "total_engines": total_avs,
                "detected_engines": total_detected_avs,
                "detection_ratio": f"{total_detected_avs}/{total_avs}",
                "scan_time": scan_results.get("scan_time_iso", ""),
                "vendor_results": vendor_results,
                "vendor_detections": vendor_detections,
                "file_type": file_info.get("file_type_description", ""),
                "file_size": file_info.get("file_size", 0),
                "md5": file_info.get("md5", ""),
                "sha1": file_info.get("sha1", ""),
                "sha256": file_info.get("sha256", ""),
                "display_name": file_info.get("display_name", ""),
                "upload_timestamp": file_info.get("upload_timestamp", "")
            }
            
            # Add scan configuration details if available
            scan_all_result = scan_results.get("scan_all_result_a", "")
            if scan_all_result:
                details["overall_result"] = scan_all_result
            
            return self.get_standard_response(verdict, confidence, details)
            
        except Exception as e:
            self.logger.error(f"Error normalizing MetaDefender response: {str(e)}")
            return self.get_standard_response("error", 0.0, {"raw_response": raw_response}, str(e))

class AbuseIPDBAPI(BaseAPI):
    """
    AbuseIPDB API integration  
    Provides IP reputation and threat intelligence data
    Note: This is primarily for IP analysis but can provide context for file origins
    """
    
    def __init__(self, api_key: Optional[str] = None):
        super().__init__(api_key, timeout=60)  # 1 minute timeout
        self.base_url = "https://api.abuseipdb.com/api/v2"
        self.rate_limit_delay = 1
        
    async def query_hash(self, file_hash: str) -> Dict[str, Any]:
        """
        Query AbuseIPDB for threat intelligence context
        Note: AbuseIPDB doesn't directly analyze files, but we can use it for threat context
        
        Args:
            file_hash: SHA-256 hash (used for logging only)
            
        Returns:
            Contextual threat intelligence results
        """
        if not self.api_key:
            return self.get_standard_response("error", 0.0, {}, "API key not configured")
        
        # AbuseIPDB doesn't analyze file hashes directly, so we'll return contextual info
        # In a real implementation, you might use this to check IPs found in file metadata
        # or network connections, but for now we'll provide a baseline response
        
        self.logger.info(f"AbuseIPDB context check for hash: {file_hash[:16]}...")
        
        # Since AbuseIPDB doesn't analyze files directly, we'll provide a neutral response
        # with information about the API's capabilities
        details = {
            "note": "AbuseIPDB provides IP reputation data, not direct file analysis",
            "service_type": "IP reputation and threat intelligence",
            "capabilities": [
                "IP address reputation scoring",
                "Historical abuse reports",
                "Geolocation data",
                "ISP information",
                "Usage confidence scoring"
            ],
            "api_status": "active",
            "integration_note": "This API would be used to check IPs found in file network activity or metadata"
        }
        
        return self.get_standard_response("unknown", 0.1, details, "API ready for IP analysis when needed")
    
    def normalize_response(self, raw_response: Dict[str, Any]) -> Dict[str, Any]:
        """
        Normalize AbuseIPDB response to standard format
        Note: This is a placeholder since AbuseIPDB doesn't analyze files directly
        
        Args:
            raw_response: Raw API response
            
        Returns:
            Normalized response
        """
        try:
            # This would be implemented if we were analyzing IPs extracted from files
            return self.get_standard_response("unknown", 0.0, raw_response, "No file analysis capability")
            
        except Exception as e:
            self.logger.error(f"Error normalizing AbuseIPDB response: {str(e)}")
            return self.get_standard_response("error", 0.0, {"raw_response": raw_response}, str(e))