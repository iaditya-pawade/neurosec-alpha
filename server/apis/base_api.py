#!/usr/bin/env python3
"""
NeuroSec Malware Scanner - API Base Class
Base class for all malware intelligence API integrations
"""

import asyncio
import aiohttp
import logging
import time
from typing import Dict, Optional, Any
from abc import ABC, abstractmethod

class BaseAPI(ABC):
    """
    Abstract base class for all malware intelligence APIs
    Provides common functionality and interface
    """
    
    def __init__(self, api_key: Optional[str] = None, timeout: int = 20):
        self.api_key = api_key
        self.timeout = timeout
        self.logger = logging.getLogger(self.__class__.__name__)
        self.rate_limit_delay = 1  # Seconds between requests
        self.last_request_time = 0
        
    @abstractmethod
    async def query_hash(self, file_hash: str) -> Dict[str, Any]:
        """
        Query the API for information about a file hash
        
        Args:
            file_hash: SHA-256 hash of the file
            
        Returns:
            Normalized response dictionary
        """
        pass
    
    @abstractmethod
    def normalize_response(self, raw_response: Dict[str, Any]) -> Dict[str, Any]:
        """
        Normalize the API response to standard format
        
        Args:
            raw_response: Raw API response
            
        Returns:
            Normalized response dictionary
        """
        pass
    
    async def _rate_limit(self):
        """Implement rate limiting between requests"""
        current_time = time.time()
        time_since_last = current_time - self.last_request_time
        
        if time_since_last < self.rate_limit_delay:
            await asyncio.sleep(self.rate_limit_delay - time_since_last)
        
        self.last_request_time = time.time()
    
    async def _make_request(self, url: str, headers: Dict[str, str], 
                          params: Optional[Dict[str, str]] = None) -> Optional[Dict[str, Any]]:
        """
        Make HTTP request with error handling and rate limiting
        
        Args:
            url: Request URL
            headers: Request headers
            params: Query parameters
            
        Returns:
            Response JSON or None if failed
        """
        await self._rate_limit()
        
        try:
            async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=self.timeout)) as session:
                async with session.get(url, headers=headers, params=params) as response:
                    if response.status == 200:
                        return await response.json()
                    elif response.status == 404:
                        self.logger.info(f"Hash not found in {self.__class__.__name__}")
                        return {"error": "not_found", "status": 404}
                    elif response.status == 429:
                        self.logger.warning(f"Rate limit hit for {self.__class__.__name__}")
                        return {"error": "rate_limit", "status": 429}
                    else:
                        self.logger.error(f"API error {response.status}: {await response.text()}")
                        return {"error": "api_error", "status": response.status}
                        
        except asyncio.TimeoutError:
            self.logger.error(f"Timeout querying {self.__class__.__name__}")
            return {"error": "timeout"}
        except Exception as e:
            self.logger.error(f"Exception querying {self.__class__.__name__}: {str(e)}")
            return {"error": "exception", "details": str(e)}
    
    def get_standard_response(self, verdict: str, confidence: float, 
                            details: Dict[str, Any], error: Optional[str] = None) -> Dict[str, Any]:
        """
        Create standardized response format
        
        Args:
            verdict: clean, suspicious, malicious, unknown, error
            confidence: 0.0 to 1.0
            details: Additional details from the API
            error: Error message if applicable
            
        Returns:
            Standardized response dictionary
        """
        return {
            "engine": self.__class__.__name__,
            "verdict": verdict,
            "confidence": confidence,
            "timestamp": int(time.time()),
            "details": details,
            "error": error
        }