#!/usr/bin/env python3
"""
NeuroSec Malware Scanner - Cache Manager
SQLite-based caching system for analysis results to avoid redundant API calls
"""

import sqlite3
import json
import time
import hashlib
import logging
import threading
from typing import Dict, Any, Optional, List
from contextlib import contextmanager
from pathlib import Path

class CacheManager:
    """
    SQLite-based cache manager for malware analysis results
    Provides efficient storage and retrieval of API responses
    """
    
    def __init__(self, db_path: str = "neurosec_cache.db", cache_ttl: int = 86400):
        """
        Initialize cache manager
        
        Args:
            db_path: Path to SQLite database file
            cache_ttl: Time-to-live for cache entries in seconds (default: 24 hours)
        """
        self.db_path = Path(db_path)
        self.cache_ttl = cache_ttl
        self.logger = logging.getLogger(__name__)
        self._lock = threading.Lock()
        
        # Create database and tables
        self._initialize_database()
        
        self.logger.info(f"Cache manager initialized with TTL: {cache_ttl}s")
    
    def _initialize_database(self):
        """Create database tables if they don't exist"""
        with self._get_connection() as conn:
            cursor = conn.cursor()
            
            # Main cache table for analysis results
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS analysis_cache (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    sha256 TEXT NOT NULL,
                    blake3 TEXT,
                    file_name TEXT,
                    file_size INTEGER,
                    analysis_data TEXT NOT NULL,
                    created_at INTEGER NOT NULL,
                    accessed_at INTEGER NOT NULL,
                    access_count INTEGER DEFAULT 1,
                    UNIQUE(sha256)
                )
            """)
            
            # API response cache for individual engine results
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS api_cache (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    hash_value TEXT NOT NULL,
                    engine_name TEXT NOT NULL,
                    response_data TEXT NOT NULL,
                    created_at INTEGER NOT NULL,
                    accessed_at INTEGER NOT NULL,
                    is_valid INTEGER DEFAULT 1,
                    UNIQUE(hash_value, engine_name)
                )
            """)
            
            # Statistics table for cache performance
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS cache_stats (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    date TEXT NOT NULL,
                    cache_hits INTEGER DEFAULT 0,
                    cache_misses INTEGER DEFAULT 0,
                    total_queries INTEGER DEFAULT 0,
                    UNIQUE(date)
                )
            """)
            
            # Create indexes for better performance
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_sha256 ON analysis_cache(sha256)")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_blake3 ON analysis_cache(blake3)")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_api_hash ON api_cache(hash_value)")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_api_engine ON api_cache(engine_name)")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_created_at ON analysis_cache(created_at)")
            
            conn.commit()
            self.logger.info("Database initialized successfully")
    
    @contextmanager
    def _get_connection(self):
        """Get database connection with proper locking"""
        with self._lock:
            conn = sqlite3.connect(self.db_path)
            conn.row_factory = sqlite3.Row  # Enable column access by name
            try:
                yield conn
            finally:
                conn.close()
    
    def store_analysis(self, file_info: Dict[str, Any], analysis_result: Dict[str, Any]) -> bool:
        """
        Store complete analysis result in cache
        
        Args:
            file_info: File metadata including hashes
            analysis_result: Complete analysis result from aggregator
            
        Returns:
            True if stored successfully, False otherwise
        """
        try:
            sha256 = file_info.get("sha256", "")
            blake3 = file_info.get("blake3", "")
            
            if not sha256:
                self.logger.error("Cannot store analysis: missing SHA-256 hash")
                return False
            
            with self._get_connection() as conn:
                cursor = conn.cursor()
                
                # Store analysis result
                cursor.execute("""
                    INSERT OR REPLACE INTO analysis_cache 
                    (sha256, blake3, file_name, file_size, analysis_data, created_at, accessed_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                """, (
                    sha256,
                    blake3,
                    file_info.get("file_name", ""),
                    file_info.get("file_size", 0),
                    json.dumps(analysis_result),
                    int(time.time()),
                    int(time.time())
                ))
                
                conn.commit()
                self.logger.info(f"Stored analysis for hash: {sha256[:16]}...")
                return True
                
        except Exception as e:
            self.logger.error(f"Error storing analysis: {str(e)}")
            return False
    
    def get_analysis(self, file_hash: str, hash_type: str = "sha256") -> Optional[Dict[str, Any]]:
        """
        Retrieve analysis result from cache
        
        Args:
            file_hash: Hash value to lookup
            hash_type: Type of hash (sha256 or blake3)
            
        Returns:
            Cached analysis result or None if not found/expired
        """
        try:
            current_time = int(time.time())
            cutoff_time = current_time - self.cache_ttl
            
            with self._get_connection() as conn:
                cursor = conn.cursor()
                
                # Query based on hash type
                if hash_type == "sha256":
                    cursor.execute("""
                        SELECT analysis_data, created_at, access_count
                        FROM analysis_cache 
                        WHERE sha256 = ? AND created_at > ?
                    """, (file_hash, cutoff_time))
                else:  # blake3
                    cursor.execute("""
                        SELECT analysis_data, created_at, access_count
                        FROM analysis_cache 
                        WHERE blake3 = ? AND created_at > ?
                    """, (file_hash, cutoff_time))
                
                row = cursor.fetchone()
                
                if row:
                    # Update access statistics
                    cursor.execute("""
                        UPDATE analysis_cache 
                        SET accessed_at = ?, access_count = access_count + 1
                        WHERE {} = ?
                    """.format("sha256" if hash_type == "sha256" else "blake3"), (current_time, file_hash))
                    
                    conn.commit()
                    
                    # Update daily statistics
                    self._update_stats("cache_hits")
                    
                    analysis_data = json.loads(row["analysis_data"])
                    analysis_data["cache_info"] = {
                        "cached": True,
                        "cache_age_hours": round((current_time - row["created_at"]) / 3600, 1),
                        "access_count": row["access_count"] + 1
                    }
                    
                    self.logger.info(f"Cache hit for hash: {file_hash[:16]}...")
                    return analysis_data
                else:
                    self._update_stats("cache_misses")
                    self.logger.info(f"Cache miss for hash: {file_hash[:16]}...")
                    return None
                    
        except Exception as e:
            self.logger.error(f"Error retrieving from cache: {str(e)}")
            self._update_stats("cache_misses")
            return None
    
    def store_api_response(self, file_hash: str, engine_name: str, response_data: Dict[str, Any]) -> bool:
        """
        Store individual API response for partial cache hits
        
        Args:
            file_hash: SHA-256 hash
            engine_name: Name of the API engine
            response_data: API response data
            
        Returns:
            True if stored successfully
        """
        try:
            with self._get_connection() as conn:
                cursor = conn.cursor()
                
                cursor.execute("""
                    INSERT OR REPLACE INTO api_cache 
                    (hash_value, engine_name, response_data, created_at, accessed_at)
                    VALUES (?, ?, ?, ?, ?)
                """, (
                    file_hash,
                    engine_name,
                    json.dumps(response_data),
                    int(time.time()),
                    int(time.time())
                ))
                
                conn.commit()
                return True
                
        except Exception as e:
            self.logger.error(f"Error storing API response: {str(e)}")
            return False
    
    def get_api_responses(self, file_hash: str) -> Dict[str, Dict[str, Any]]:
        """
        Get cached API responses for a hash
        
        Args:
            file_hash: SHA-256 hash
            
        Returns:
            Dictionary mapping engine names to cached responses
        """
        try:
            current_time = int(time.time())
            cutoff_time = current_time - self.cache_ttl
            
            with self._get_connection() as conn:
                cursor = conn.cursor()
                
                cursor.execute("""
                    SELECT engine_name, response_data, created_at
                    FROM api_cache 
                    WHERE hash_value = ? AND created_at > ? AND is_valid = 1
                """, (file_hash, cutoff_time))
                
                responses = {}
                for row in cursor.fetchall():
                    try:
                        response_data = json.loads(row["response_data"])
                        response_data["cached"] = True
                        response_data["cache_age"] = current_time - row["created_at"]
                        responses[row["engine_name"]] = response_data
                    except json.JSONDecodeError:
                        continue
                
                return responses
                
        except Exception as e:
            self.logger.error(f"Error retrieving API responses: {str(e)}")
            return {}
    
    def cleanup_expired(self) -> int:
        """
        Remove expired cache entries
        
        Returns:
            Number of entries removed
        """
        try:
            cutoff_time = int(time.time()) - self.cache_ttl
            
            with self._get_connection() as conn:
                cursor = conn.cursor()
                
                # Clean analysis cache
                cursor.execute("DELETE FROM analysis_cache WHERE created_at < ?", (cutoff_time,))
                analysis_deleted = cursor.rowcount
                
                # Clean API cache
                cursor.execute("DELETE FROM api_cache WHERE created_at < ?", (cutoff_time,))
                api_deleted = cursor.rowcount
                
                conn.commit()
                
                total_deleted = analysis_deleted + api_deleted
                if total_deleted > 0:
                    self.logger.info(f"Cleaned up {total_deleted} expired cache entries")
                
                return total_deleted
                
        except Exception as e:
            self.logger.error(f"Error cleaning up cache: {str(e)}")
            return 0
    
    def get_cache_stats(self) -> Dict[str, Any]:
        """
        Get cache performance statistics
        
        Returns:
            Dictionary with cache statistics
        """
        try:
            with self._get_connection() as conn:
                cursor = conn.cursor()
                
                # Get total entries
                cursor.execute("SELECT COUNT(*) as count FROM analysis_cache")
                total_analysis = cursor.fetchone()["count"]
                
                cursor.execute("SELECT COUNT(*) as count FROM api_cache")
                total_api = cursor.fetchone()["count"]
                
                # Get today's stats
                today = time.strftime("%Y-%m-%d")
                cursor.execute("""
                    SELECT cache_hits, cache_misses, total_queries 
                    FROM cache_stats WHERE date = ?
                """, (today,))
                
                today_stats = cursor.fetchone()
                if today_stats:
                    hits = today_stats["cache_hits"]
                    misses = today_stats["cache_misses"]
                    total = today_stats["total_queries"]
                    hit_rate = (hits / total * 100) if total > 0 else 0
                else:
                    hits = misses = total = hit_rate = 0
                
                # Get database size
                db_size_mb = self.db_path.stat().st_size / (1024 * 1024) if self.db_path.exists() else 0
                
                return {
                    "total_analysis_entries": total_analysis,
                    "total_api_entries": total_api,
                    "database_size_mb": round(db_size_mb, 2),
                    "cache_ttl_hours": round(self.cache_ttl / 3600, 1),
                    "today_stats": {
                        "cache_hits": hits,
                        "cache_misses": misses,
                        "total_queries": total,
                        "hit_rate_percent": round(hit_rate, 1)
                    }
                }
                
        except Exception as e:
            self.logger.error(f"Error getting cache stats: {str(e)}")
            return {}
    
    def _update_stats(self, stat_type: str):
        """Update daily statistics"""
        try:
            today = time.strftime("%Y-%m-%d")
            
            with self._get_connection() as conn:
                cursor = conn.cursor()
                
                cursor.execute("""
                    INSERT OR IGNORE INTO cache_stats (date, cache_hits, cache_misses, total_queries)
                    VALUES (?, 0, 0, 0)
                """, (today,))
                
                if stat_type == "cache_hits":
                    cursor.execute("""
                        UPDATE cache_stats 
                        SET cache_hits = cache_hits + 1, total_queries = total_queries + 1
                        WHERE date = ?
                    """, (today,))
                elif stat_type == "cache_misses":
                    cursor.execute("""
                        UPDATE cache_stats 
                        SET cache_misses = cache_misses + 1, total_queries = total_queries + 1
                        WHERE date = ?
                    """, (today,))
                
                conn.commit()
                
        except Exception as e:
            self.logger.error(f"Error updating stats: {str(e)}")
    
    def clear_cache(self) -> bool:
        """
        Clear all cache entries
        
        Returns:
            True if successful
        """
        try:
            with self._get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute("DELETE FROM analysis_cache")
                cursor.execute("DELETE FROM api_cache")
                cursor.execute("DELETE FROM cache_stats")
                conn.commit()
                
                self.logger.info("Cache cleared successfully")
                return True
                
        except Exception as e:
            self.logger.error(f"Error clearing cache: {str(e)}")
            return False
    
    def export_cache(self, export_path: str) -> bool:
        """
        Export cache data to JSON file
        
        Args:
            export_path: Path to export file
            
        Returns:
            True if successful
        """
        try:
            with self._get_connection() as conn:
                cursor = conn.cursor()
                
                # Export analysis cache
                cursor.execute("SELECT * FROM analysis_cache")
                analysis_data = [dict(row) for row in cursor.fetchall()]
                
                # Export API cache
                cursor.execute("SELECT * FROM api_cache")
                api_data = [dict(row) for row in cursor.fetchall()]
                
                export_data = {
                    "export_timestamp": int(time.time()),
                    "cache_ttl": self.cache_ttl,
                    "analysis_cache": analysis_data,
                    "api_cache": api_data
                }
                
                with open(export_path, 'w') as f:
                    json.dump(export_data, f, indent=2)
                
                self.logger.info(f"Cache exported to {export_path}")
                return True
                
        except Exception as e:
            self.logger.error(f"Error exporting cache: {str(e)}")
            return False

# Singleton cache manager instance
_cache_manager = None

def get_cache_manager(db_path: str = "neurosec_cache.db", cache_ttl: int = 86400) -> CacheManager:
    """
    Get singleton cache manager instance
    
    Args:
        db_path: Database file path
        cache_ttl: Cache time-to-live in seconds
        
    Returns:
        CacheManager instance
    """
    global _cache_manager
    if _cache_manager is None:
        _cache_manager = CacheManager(db_path, cache_ttl)
    return _cache_manager

if __name__ == "__main__":
    # Demo cache functionality
    import tempfile
    import os
    
    # Create temporary database for testing
    with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as tmp:
        test_db = tmp.name
    
    try:
        cache = CacheManager(test_db, cache_ttl=3600)  # 1 hour TTL
        
        # Test data
        file_info = {
            "sha256": "abc123def456789",
            "blake3": "xyz789uvw012345",
            "file_name": "test.exe",
            "file_size": 12345
        }
        
        analysis_result = {
            "summary": {
                "overall_threat_level": "High",
                "threat_score": 85.5
            },
            "detailed_results": []
        }
        
        # Store and retrieve
        print("Storing analysis result...")
        cache.store_analysis(file_info, analysis_result)
        
        print("Retrieving analysis result...")
        cached_result = cache.get_analysis(file_info["sha256"])
        
        if cached_result:
            print("[OK] Cache hit!")
            print(f"Threat level: {cached_result['summary']['overall_threat_level']}")
            print(f"Cache age: {cached_result['cache_info']['cache_age_hours']} hours")
        else:
            print("[ERROR] Cache miss")
        
        # Show statistics
        stats = cache.get_cache_stats()
        print(f"\nCache Statistics:")
        print(f"Total entries: {stats['total_analysis_entries']}")
        print(f"Hit rate: {stats['today_stats']['hit_rate_percent']}%")
        
    finally:
        # Cleanup
        os.unlink(test_db)