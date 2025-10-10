#!/usr/bin/env python3
"""
NeuroSec Malware Scanner - Multi-Hash System
Provides both SHA-256 and BLAKE3 hashing for file fingerprinting
"""

import hashlib
import time
import logging
from typing import Dict, Tuple, Union, BinaryIO

try:
    import blake3
    BLAKE3_AVAILABLE = True
except ImportError:
    BLAKE3_AVAILABLE = False
    logging.warning("BLAKE3 not available. Install with: pip install blake3")

class MultiHasher:
    """
    Multi-hash system supporting SHA-256 and BLAKE3
    Provides compatibility with VirusTotal (SHA-256) and modern fast hashing (BLAKE3)
    """
    
    def __init__(self):
        self.logger = logging.getLogger(__name__)
        
    def compute_hashes(self, data: bytes) -> Dict[str, str]:
        """
        Compute both SHA-256 and BLAKE3 hashes for the given data
        
        Args:
            data: File data as bytes
            
        Returns:
            Dictionary containing both hash values and metadata
        """
        start_time = time.time()
        
        try:
            # Compute SHA-256 (required for VirusTotal compatibility)
            sha256_hash = hashlib.sha256(data).hexdigest()
            
            # Compute BLAKE3 if available (faster, more modern)
            blake3_hash = None
            if BLAKE3_AVAILABLE:
                blake3_hash = blake3.blake3(data).hexdigest()
            else:
                # Fallback to SHA-1 if BLAKE3 unavailable
                blake3_hash = hashlib.sha1(data).hexdigest()
                self.logger.warning("Using SHA-1 fallback for BLAKE3")
            
            computation_time = time.time() - start_time
            
            result = {
                'sha256': sha256_hash,
                'blake3': blake3_hash if BLAKE3_AVAILABLE else f"sha1:{blake3_hash}",
                'file_size': len(data),
                'computation_time_ms': round(computation_time * 1000, 2),
                'blake3_available': BLAKE3_AVAILABLE,
                'timestamp': int(time.time())
            }
            
            self.logger.info(f"Hash computation completed in {computation_time:.3f}s")
            self.logger.debug(f"SHA256: {sha256_hash[:16]}...")
            if BLAKE3_AVAILABLE:
                self.logger.debug(f"BLAKE3: {blake3_hash[:16]}...")
            
            return result
            
        except Exception as e:
            self.logger.error(f"Hash computation failed: {str(e)}")
            raise
    
    def compute_hashes_from_file(self, file_path: str) -> Dict[str, str]:
        """
        Compute hashes from a file path
        
        Args:
            file_path: Path to the file
            
        Returns:
            Dictionary containing hash values and metadata
        """
        try:
            with open(file_path, 'rb') as f:
                data = f.read()
            return self.compute_hashes(data)
        except Exception as e:
            self.logger.error(f"Failed to read file {file_path}: {str(e)}")
            raise
    
    def get_cache_key(self, hashes: Dict[str, str]) -> str:
        """
        Generate a primary cache key for lookups
        Uses SHA-256 for compatibility with existing systems
        
        Args:
            hashes: Dictionary containing hash values
            
        Returns:
            Primary cache key (SHA-256)
        """
        return hashes.get('sha256', '')
    
    def get_alternative_key(self, hashes: Dict[str, str]) -> str:
        """
        Generate alternative cache key for fast lookups
        Uses BLAKE3 for modern systems
        
        Args:
            hashes: Dictionary containing hash values
            
        Returns:
            Alternative cache key (BLAKE3 or fallback)
        """
        blake3_value = hashes.get('blake3', '')
        if blake3_value.startswith('sha1:'):
            return blake3_value[5:]  # Remove sha1: prefix
        return blake3_value
    
    def validate_hashes(self, hashes: Dict[str, str]) -> bool:
        """
        Validate hash dictionary format and content
        
        Args:
            hashes: Dictionary to validate
            
        Returns:
            True if valid, False otherwise
        """
        required_fields = ['sha256', 'blake3', 'file_size', 'timestamp']
        
        for field in required_fields:
            if field not in hashes:
                self.logger.error(f"Missing required field: {field}")
                return False
        
        # Validate SHA-256 format (64 hex characters)
        sha256 = hashes.get('sha256', '')
        if not (len(sha256) == 64 and all(c in '0123456789abcdef' for c in sha256)):
            self.logger.error("Invalid SHA-256 format")
            return False
        
        # Validate BLAKE3 format (64 hex characters or sha1: prefix)
        blake3 = hashes.get('blake3', '')
        if blake3.startswith('sha1:'):
            blake3 = blake3[5:]
            if not (len(blake3) == 40 and all(c in '0123456789abcdef' for c in blake3)):
                self.logger.error("Invalid SHA-1 fallback format")
                return False
        else:
            if not (len(blake3) == 64 and all(c in '0123456789abcdef' for c in blake3)):
                self.logger.error("Invalid BLAKE3 format")
                return False
        
        return True

def quick_hash(data: bytes) -> Tuple[str, str]:
    """
    Quick hash function for simple use cases
    Returns (sha256, blake3) tuple
    
    Args:
        data: File data as bytes
        
    Returns:
        Tuple of (sha256_hash, blake3_hash)
    """
    hasher = MultiHasher()
    result = hasher.compute_hashes(data)
    return result['sha256'], result['blake3']

def hash_file(file_path: str) -> Dict[str, str]:
    """
    Convenience function to hash a file
    
    Args:
        file_path: Path to the file
        
    Returns:
        Complete hash dictionary
    """
    hasher = MultiHasher()
    return hasher.compute_hashes_from_file(file_path)

# Performance benchmark function
def benchmark_hashing(data: bytes, iterations: int = 100) -> Dict[str, float]:
    """
    Benchmark hashing performance
    
    Args:
        data: Test data
        iterations: Number of iterations
        
    Returns:
        Performance metrics
    """
    import time
    
    # Benchmark SHA-256
    start = time.time()
    for _ in range(iterations):
        hashlib.sha256(data).hexdigest()
    sha256_time = time.time() - start
    
    # Benchmark BLAKE3 if available
    blake3_time = 0
    if BLAKE3_AVAILABLE:
        start = time.time()
        for _ in range(iterations):
            blake3.blake3(data).hexdigest()
        blake3_time = time.time() - start
    
    return {
        'sha256_time': sha256_time,
        'blake3_time': blake3_time,
        'blake3_speedup': sha256_time / blake3_time if blake3_time > 0 else 0,
        'iterations': iterations,
        'data_size': len(data)
    }

if __name__ == "__main__":
    # Demo and testing
    logging.basicConfig(level=logging.INFO)
    
    # Test with sample data
    test_data = b"This is a test file for the NeuroSec malware scanner"
    
    hasher = MultiHasher()
    result = hasher.compute_hashes(test_data)
    
    print("=== NeuroSec Multi-Hash System Demo ===")
    print(f"SHA-256: {result['sha256']}")
    print(f"BLAKE3:  {result['blake3']}")
    print(f"Size:    {result['file_size']} bytes")
    print(f"Time:    {result['computation_time_ms']} ms")
    print(f"BLAKE3:  {'Available' if result['blake3_available'] else 'Not Available'}")
    
    # Performance benchmark
    print("\n=== Performance Benchmark ===")
    perf = benchmark_hashing(test_data * 1000, 50)  # ~50KB test
    print(f"SHA-256: {perf['sha256_time']:.4f}s")
    print(f"BLAKE3:  {perf['blake3_time']:.4f}s")
    if perf['blake3_speedup'] > 0:
        print(f"Speedup: {perf['blake3_speedup']:.2f}x faster")