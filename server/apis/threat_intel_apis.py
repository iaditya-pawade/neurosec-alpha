#!/usr/bin/env python3
"""
NeuroSec Malware Scanner - Threat Intelligence APIs
AlienVault OTX and MalwareBazaar integrations for threat intelligence
"""

import asyncio
from typing import Dict, Any, Optional
from .base_api import BaseAPI

class AlienVaultOTXAPI(BaseAPI):
    """
    AlienVault Open Threat Exchange (OTX) API integration
    Provides crowd-sourced threat intelligence data
    """
    
    def __init__(self, api_key: Optional[str] = None):
        super().__init__(api_key, timeout=300)  # 5 minutes for threat intel
        self.base_url = "https://otx.alienvault.com/api/v1"
        self.rate_limit_delay = 1
        
    async def query_hash(self, file_hash: str) -> Dict[str, Any]:
        """
        Query AlienVault OTX for file hash information
        
        Args:
            file_hash: SHA-256 hash to query
            
        Returns:
            Normalized threat intelligence results
        """
        if not self.api_key:
            return self.get_standard_response("error", 0.0, {}, "API key not configured")
        
        url = f"{self.base_url}/indicators/file/{file_hash}/general"
        headers = {
            "X-OTX-API-KEY": self.api_key,
            "Content-Type": "application/json",
            "User-Agent": "NeuroSec-Malware-Scanner"
        }
        
        self.logger.info(f"Querying AlienVault OTX for hash: {file_hash[:16]}...")
        
        raw_response = await self._make_request(url, headers)
        
        if not raw_response:
            return self.get_standard_response("error", 0.0, {}, "No response from API")
        
        if "error" in raw_response:
            if raw_response["error"] == "not_found":
                return self.get_standard_response("unknown", 0.0, {"message": "Hash not found"})
            return self.get_standard_response("error", 0.0, raw_response, raw_response.get("error", "Unknown error"))
        
        return self.normalize_response(raw_response)
    
    def normalize_response(self, raw_response: Dict[str, Any]) -> Dict[str, Any]:
        """
        Normalize AlienVault OTX response to standard format
        
        Args:
            raw_response: Raw API response
            
        Returns:
            Normalized response
        """
        try:
            # Extract pulse information (threat intelligence reports)
            pulse_info = raw_response.get("pulse_info", {})
            pulses = pulse_info.get("pulses", [])
            
            # Determine verdict based on pulse data
            verdict = "clean"
            confidence = 0.3
            
            if pulses:
                # If found in threat intelligence pulses, likely malicious
                verdict = "malicious"
                confidence = min(0.7 + (len(pulses) * 0.1), 0.95)
            
            # Extract malware families and tags - handle different data types
            malware_families = []
            tags = []
            
            for pulse in pulses:
                families = pulse.get("malware_families", [])
                if isinstance(families, list):
                    for family in families:
                        if isinstance(family, str):
                            malware_families.append(family)
                        elif isinstance(family, dict) and "display_name" in family:
                            malware_families.append(family["display_name"])
                elif isinstance(families, str):
                    malware_families.append(families)
                    
                pulse_tags = pulse.get("tags", [])
                if isinstance(pulse_tags, list):
                    for tag in pulse_tags:
                        if isinstance(tag, str):
                            tags.append(tag)
                        elif isinstance(tag, dict) and "name" in tag:
                            tags.append(tag["name"])
                elif isinstance(pulse_tags, str):
                    tags.append(pulse_tags)
            
            # Extract detailed information
            details = {
                "pulse_count": len(pulses),
                "malware_families": malware_families,
                "tags": tags,
                "pulses": [
                    {
                        "name": p.get("name", ""),
                        "description": p.get("description", "")[:200],  # Truncate
                        "created": p.get("created", ""),
                        "author_name": p.get("author_name", ""),
                        "tlp": p.get("TLP", ""),
                        "adversary": p.get("adversary", "")
                    }
                    for p in pulses[:5]  # Limit to first 5 pulses
                ]
            }
            
            # Add file metadata if available
            if "file_type" in raw_response:
                details["file_type"] = raw_response["file_type"]
            if "file_class" in raw_response:
                details["file_class"] = raw_response["file_class"]
            
            return self.get_standard_response(verdict, confidence, details)
            
        except Exception as e:
            self.logger.error(f"Error normalizing OTX response: {str(e)}")
            return self.get_standard_response("error", 0.0, {"raw_response": raw_response}, str(e))

class MalwareBazaarAPI(BaseAPI):
    """
    MalwareBazaar (abuse.ch) API integration
    Provides malware sample database lookup
    """
    
    def __init__(self, api_key: Optional[str] = None):
        super().__init__(api_key, timeout=300)  # 5 minutes for threat intel
        self.base_url = "https://mb-api.abuse.ch/api/v1"
        self.rate_limit_delay = 1
        
    async def query_hash(self, file_hash: str) -> Dict[str, Any]:
        """
        Query MalwareBazaar for file hash information
        
        Args:
            file_hash: SHA-256 hash to query
            
        Returns:
            Normalized malware database results
        """
        url = f"{self.base_url}/"
        headers = {
            "Content-Type": "application/json",
            "User-Agent": "NeuroSec-Malware-Scanner"
        }
        
        # MalwareBazaar uses POST requests with form data
        data = {
            "query": "get_info",
            "hash": file_hash
        }
        
        self.logger.info(f"Querying MalwareBazaar for hash: {file_hash[:16]}...")
        
        try:
            import aiohttp
            await self._rate_limit()
            
            # Use form data instead of JSON for MalwareBazaar API
            form_data = aiohttp.FormData()
            form_data.add_field("query", "get_info")
            form_data.add_field("hash", file_hash)
            
            async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=self.timeout)) as session:
                async with session.post(url, headers=headers, data=form_data) as response:
                    if response.status == 200:
                        raw_response = await response.json()
                    else:
                        # Try without API key for public access
                        self.logger.warning(f"MalwareBazaar returned {response.status}, trying public access")
                        return self.get_standard_response("unknown", 0.2, {"message": "Public API access limited"})
                        
        except Exception as e:
            self.logger.error(f"Exception querying MalwareBazaar: {str(e)}")
            return self.get_standard_response("unknown", 0.1, {}, f"Connection error: {str(e)}")
        
        if not raw_response:
            return self.get_standard_response("error", 0.0, {}, "No response from API")
        
        # Check for API-specific errors
        query_status = raw_response.get("query_status")
        if query_status == "hash_not_found":
            return self.get_standard_response("unknown", 0.0, {"message": "Hash not found"})
        elif query_status != "ok":
            return self.get_standard_response("error", 0.0, raw_response, f"Query failed: {query_status}")
        
        return self.normalize_response(raw_response)
    
    def normalize_response(self, raw_response: Dict[str, Any]) -> Dict[str, Any]:
        """
        Normalize MalwareBazaar response to standard format
        
        Args:
            raw_response: Raw API response
            
        Returns:
            Normalized response
        """
        try:
            data = raw_response.get("data", [])
            
            if not data:
                return self.get_standard_response("unknown", 0.0, {"message": "No sample data"})
            
            # MalwareBazaar returns sample information
            sample = data[0] if data else {}
            
            # If found in MalwareBazaar, it's definitely malicious
            verdict = "malicious"
            confidence = 0.95  # High confidence for known malware samples
            
            # Extract detailed information
            details = {
                "first_seen": sample.get("first_seen", ""),
                "last_seen": sample.get("last_seen", ""),
                "file_name": sample.get("file_name", ""),
                "file_size": sample.get("file_size", 0),
                "file_type": sample.get("file_type", ""),
                "mime_type": sample.get("file_type_mime", ""),
                "malware_family": sample.get("signature", ""),
                "tags": sample.get("tags", []),
                "delivery_method": sample.get("delivery_method", ""),
                "intelligence": sample.get("intelligence", {}),
                "sandbox_reports": sample.get("sandbox", []),
                "yara_rules": sample.get("yara_rules", []),
                "imphash": sample.get("imphash", ""),
                "ssdeep": sample.get("ssdeep", ""),
                "tlsh": sample.get("tlsh", "")
            }
            
            # Add ClamAV detection if available
            if sample.get("clamav"):
                details["clamav_signature"] = sample["clamav"]
            
            # Add vendor detections
            if sample.get("vendor_intel"):
                details["vendor_detections"] = sample["vendor_intel"]
            
            return self.get_standard_response(verdict, confidence, details)
            
        except Exception as e:
            self.logger.error(f"Error normalizing MalwareBazaar response: {str(e)}")
            return self.get_standard_response("error", 0.0, {"raw_response": raw_response}, str(e))

class VirusTotalAPI(BaseAPI):
    """
    Enhanced VirusTotal API integration
    Extends existing VirusTotal functionality with new response format
    """
    
    def __init__(self, api_key: Optional[str] = None):
        super().__init__(api_key, timeout=300)  # 5 minutes for comprehensive VT analysis
        self.base_url = "https://www.virustotal.com/api/v3"
        self.rate_limit_delay = 15  # Free tier limitation
        
    async def query_hash(self, file_hash: str) -> Dict[str, Any]:
        """
        Query VirusTotal for file hash information
        
        Args:
            file_hash: SHA-256 hash to query
            
        Returns:
            Normalized VirusTotal results
        """
        if not self.api_key:
            return self.get_standard_response("error", 0.0, {}, "API key not configured")
        
        url = f"{self.base_url}/files/{file_hash}"
        headers = {
            "x-apikey": self.api_key,
            "User-Agent": "NeuroSec-Malware-Scanner"
        }
        
        self.logger.info(f"Querying VirusTotal for hash: {file_hash[:16]}...")
        
        raw_response = await self._make_request(url, headers)
        
        if not raw_response:
            return self.get_standard_response("error", 0.0, {}, "No response from API")
        
        if "error" in raw_response:
            if raw_response["error"] == "not_found":
                return self.get_standard_response("unknown", 0.0, {"message": "Hash not found"})
            return self.get_standard_response("error", 0.0, raw_response, raw_response.get("error", "Unknown error"))
        
        return self.normalize_response(raw_response)
    
    def normalize_response(self, raw_response: Dict[str, Any]) -> Dict[str, Any]:
        """
        Normalize VirusTotal response to standard format
        
        Args:
            raw_response: Raw API response
            
        Returns:
            Normalized response
        """
        try:
            data = raw_response.get("data", {})
            attributes = data.get("attributes", {})
            
            # Extract scan statistics
            stats = attributes.get("last_analysis_stats", {})
            malicious = stats.get("malicious", 0)
            suspicious = stats.get("suspicious", 0)
            undetected = stats.get("undetected", 0)
            harmless = stats.get("harmless", 0)
            
            total_engines = malicious + suspicious + undetected + harmless
            
            # Determine verdict
            if malicious > 0:
                verdict = "malicious"
                confidence = min(0.7 + (malicious / total_engines * 0.3), 0.95)
            elif suspicious > 0:
                verdict = "suspicious"
                confidence = min(0.5 + (suspicious / total_engines * 0.3), 0.8)
            else:
                verdict = "clean"
                confidence = 0.8
            
            # Extract detailed information
            details = {
                "scan_date": attributes.get("last_analysis_date", 0),
                "malicious_count": malicious,
                "suspicious_count": suspicious,
                "undetected_count": undetected,
                "harmless_count": harmless,
                "total_engines": total_engines,
                "detection_ratio": f"{malicious + suspicious}/{total_engines}",
                "file_size": attributes.get("size", 0),
                "file_type": attributes.get("type_description", ""),
                "magic": attributes.get("magic", ""),
                "md5": attributes.get("md5", ""),
                "sha1": attributes.get("sha1", ""),
                "sha256": attributes.get("sha256", ""),
                "vhash": attributes.get("vhash", ""),
                "authentihash": attributes.get("authentihash", ""),
                "imphash": attributes.get("imphash", ""),
                "ssdeep": attributes.get("ssdeep", ""),
                "tlsh": attributes.get("tlsh", "")
            }
            
            # Add comprehensive vendor results from VirusTotal scan results
            last_analysis_results = attributes.get("last_analysis_results", {})
            if last_analysis_results:
                positive_detections = {}
                all_detections = {}
                
                for engine_name, result_data in last_analysis_results.items():
                    category = result_data.get("category", "")
                    result_text = result_data.get("result", "Clean")
                    engine_version = result_data.get("engine_version", "")
                    engine_update = result_data.get("engine_update", "")
                    
                    # Store all detection results for comprehensive vendor analysis
                    all_detections[engine_name] = {
                        "category": category,
                        "result": result_text,
                        "engine_version": engine_version,
                        "engine_update": engine_update,
                        "method": result_data.get("method", ""),
                        "engine_name": engine_name
                    }
                    
                    # Collect positive detections (malicious/suspicious)
                    if category in ["malicious", "suspicious"]:
                        positive_detections[engine_name] = {
                            "category": category,
                            "result": result_text,
                            "engine_version": engine_version,
                            "engine_update": engine_update
                        }
                
                # Add comprehensive vendor results - THIS IS THE KEY FIX
                details["vendor_analysis"] = all_detections
                details["positive_detections"] = positive_detections
                details["total_vendor_engines"] = len(all_detections)
                details["positive_vendor_count"] = len(positive_detections)
                
                # Also add a structured format for easier frontend consumption
                details["vendor_results_list"] = [
                    {
                        "engine_name": engine_name,
                        "category": engine_data["category"],
                        "result": engine_data["result"],
                        "engine_version": engine_data["engine_version"],
                        "engine_update": engine_data["engine_update"],
                        "verdict": "malicious" if engine_data["category"] == "malicious" else
                                 "suspicious" if engine_data["category"] == "suspicious" else "clean"
                    }
                    for engine_name, engine_data in all_detections.items()
                ]
            
            # Legacy scan format support (for older API versions)
            scans = attributes.get("scans", {})
            if scans and not last_analysis_results:
                positive_detections = {
                    engine: result for engine, result in scans.items()
                    if result.get("category") in ["malicious", "suspicious"]
                }
                details["top_detections"] = dict(list(positive_detections.items())[:10])
            
            # Add reputation and popularity
            if "reputation" in attributes:
                details["reputation"] = attributes["reputation"]
            
            if "times_submitted" in attributes:
                details["times_submitted"] = attributes["times_submitted"]
            
            return self.get_standard_response(verdict, confidence, details)
            
        except Exception as e:
            self.logger.error(f"Error normalizing VirusTotal response: {str(e)}")
            return self.get_standard_response("error", 0.0, {"raw_response": raw_response}, str(e))