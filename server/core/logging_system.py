#!/usr/bin/env python3
"""
Ne    LEVEL_ICONS = {
        'DEBUG': '[DEBUG]',
        'INFO': '[INFO]',
        'WARNING': '[WARNING]',
        'ERROR': '[ERROR]',
        'CRITICAL': '[CRITICAL]'
    }Malware Scanner - Enhanced Logging System
Comprehensive logging for console and file outputs with structured formatting
"""

import logging
import logging.handlers
import json
import time
import os
import sys
from typing import Dict, Any, Optional
from pathlib import Path
from datetime import datetime

class NeuroSecFormatter(logging.Formatter):
    """
    Custom formatter for NeuroSec with colored console output and structured logging
    """
    
    # ANSI color codes
    COLORS = {
        'DEBUG': '\033[36m',     # Cyan
        'INFO': '\033[32m',      # Green
        'WARNING': '\033[33m',   # Yellow
        'ERROR': '\033[31m',     # Red
        'CRITICAL': '\033[35m',  # Magenta
        'RESET': '\033[0m'       # Reset
    }
    
    ICONS = {
        'DEBUG': '[SEARCH]',
        'INFO': '[OK]',
        'WARNING': '[WARNING]',
        'ERROR': '[ERROR]',
        'CRITICAL': '[CRITICAL]'
    }
    
    def __init__(self, use_colors: bool = True, use_icons: bool = True, include_module: bool = True):
        super().__init__()
        self.use_colors = use_colors and sys.stdout.isatty()  # Only use colors in terminal
        self.use_icons = use_icons
        self.include_module = include_module
    
    def format(self, record):
        # Create base format
        timestamp = datetime.fromtimestamp(record.created).strftime('%Y-%m-%d %H:%M:%S.%f')[:-3]
        level = record.levelname
        message = record.getMessage()
        
        # Add module info if requested
        module_info = ""
        if self.include_module:
            module_info = f"[{record.name}]"
        
        # Add icon if requested
        icon = self.ICONS.get(level, '') if self.use_icons else ''
        
        # Format base message
        formatted = f"{timestamp} {icon} {level:<8} {module_info} {message}"
        
        # Add color if requested
        if self.use_colors:
            color = self.COLORS.get(level, '')
            reset = self.COLORS['RESET']
            formatted = f"{color}{formatted}{reset}"
        
        # Add exception info if present
        if record.exc_info:
            formatted += '\n' + self.formatException(record.exc_info)
        
        return formatted

class StructuredFileFormatter(logging.Formatter):
    """
    JSON-structured formatter for file logging
    """
    
    def format(self, record):
        log_entry = {
            'timestamp': datetime.fromtimestamp(record.created).isoformat(),
            'level': record.levelname,
            'logger': record.name,
            'module': record.module,
            'function': record.funcName,
            'line': record.lineno,
            'message': record.getMessage(),
            'thread': record.thread,
            'process': record.process
        }
        
        # Add exception info if present
        if record.exc_info:
            log_entry['exception'] = self.formatException(record.exc_info)
        
        # Add extra fields if present
        if hasattr(record, 'analysis_id'):
            log_entry['analysis_id'] = record.analysis_id
        if hasattr(record, 'file_hash'):
            log_entry['file_hash'] = record.file_hash
        if hasattr(record, 'api_engine'):
            log_entry['api_engine'] = record.api_engine
        if hasattr(record, 'processing_time'):
            log_entry['processing_time_ms'] = record.processing_time
        
        return json.dumps(log_entry)

class NeuroSecLogger:
    """
    Enhanced logger for NeuroSec malware scanner with multiple output formats
    """
    
    def __init__(self, name: str = "NeuroSec", log_dir: str = "logs", 
                 console_level: str = "INFO", file_level: str = "DEBUG"):
        """
        Initialize the NeuroSec logger
        
        Args:
            name: Logger name
            log_dir: Directory for log files
            console_level: Logging level for console output
            file_level: Logging level for file output
        """
        self.name = name
        self.log_dir = Path(log_dir)
        self.log_dir.mkdir(exist_ok=True)
        
        # Create main logger
        self.logger = logging.getLogger(name)
        self.logger.setLevel(logging.DEBUG)  # Capture all levels
        
        # Clear any existing handlers
        self.logger.handlers.clear()
        
        # Setup handlers
        self._setup_console_handler(console_level)
        self._setup_file_handlers(file_level)
        self._setup_analysis_handler()
        
        # Log startup
        self.logger.info(f"NeuroSec Logger initialized - Console: {console_level}, File: {file_level}")
    
    def _setup_console_handler(self, level: str):
        """Setup colored console output handler"""
        console_handler = logging.StreamHandler(sys.stdout)
        console_handler.setLevel(getattr(logging, level.upper()))
        console_handler.setFormatter(NeuroSecFormatter(use_colors=True, use_icons=True))
        self.logger.addHandler(console_handler)
    
    def _setup_file_handlers(self, level: str):
        """Setup rotating file handlers"""
        # Main application log (rotating)
        main_log_file = self.log_dir / "neurosec.log"
        main_handler = logging.handlers.RotatingFileHandler(
            main_log_file, maxBytes=10*1024*1024, backupCount=5  # 10MB, 5 backups
        )
        main_handler.setLevel(getattr(logging, level.upper()))
        main_handler.setFormatter(NeuroSecFormatter(use_colors=False, use_icons=False))
        self.logger.addHandler(main_handler)
        
        # Structured JSON log (for analysis)
        json_log_file = self.log_dir / "neurosec_structured.log"
        json_handler = logging.handlers.RotatingFileHandler(
            json_log_file, maxBytes=50*1024*1024, backupCount=3  # 50MB, 3 backups
        )
        json_handler.setLevel(logging.INFO)
        json_handler.setFormatter(StructuredFileFormatter())
        self.logger.addHandler(json_handler)
        
        # Error-only log
        error_log_file = self.log_dir / "neurosec_errors.log"
        error_handler = logging.handlers.RotatingFileHandler(
            error_log_file, maxBytes=5*1024*1024, backupCount=3  # 5MB, 3 backups
        )
        error_handler.setLevel(logging.ERROR)
        error_handler.setFormatter(NeuroSecFormatter(use_colors=False, use_icons=False))
        self.logger.addHandler(error_handler)
    
    def _setup_analysis_handler(self):
        """Setup handler for analysis-specific logs"""
        analysis_log_file = self.log_dir / "analysis_activity.log"
        analysis_handler = logging.handlers.TimedRotatingFileHandler(
            analysis_log_file, when='midnight', interval=1, backupCount=30  # Daily rotation, 30 days
        )
        analysis_handler.setLevel(logging.INFO)
        
        # Custom filter for analysis events
        analysis_filter = AnalysisLogFilter()
        analysis_handler.addFilter(analysis_filter)
        
        # Custom formatter for analysis logs
        analysis_formatter = AnalysisFormatter()
        analysis_handler.setFormatter(analysis_formatter)
        
        self.logger.addHandler(analysis_handler)
    
    def get_logger(self, module_name: str = None) -> logging.Logger:
        """
        Get a logger instance for a specific module
        
        Args:
            module_name: Name of the module
            
        Returns:
            Logger instance
        """
        if module_name:
            return logging.getLogger(f"{self.name}.{module_name}")
        return self.logger
    
    def log_analysis_start(self, file_hash: str, file_name: str, engines: list):
        """Log the start of an analysis"""
        analysis_id = self._generate_analysis_id()
        self.logger.info(
            f"Analysis started for file: {file_name}",
            extra={
                'analysis_id': analysis_id,
                'file_hash': file_hash[:16] + '...',
                'file_name': file_name,
                'engines': engines,
                'event_type': 'analysis_start'
            }
        )
        return analysis_id
    
    def log_analysis_complete(self, analysis_id: str, result: Dict[str, Any], processing_time: float):
        """Log the completion of an analysis"""
        self.logger.info(
            f"Analysis completed - Threat Level: {result.get('summary', {}).get('overall_threat_level', 'Unknown')}",
            extra={
                'analysis_id': analysis_id,
                'threat_level': result.get('summary', {}).get('overall_threat_level'),
                'threat_score': result.get('summary', {}).get('threat_score'),
                'sources_count': result.get('summary', {}).get('total_sources'),
                'processing_time': round(processing_time * 1000, 2),
                'event_type': 'analysis_complete'
            }
        )
    
    def log_api_call(self, engine: str, file_hash: str, response_time: float, success: bool):
        """Log API call details"""
        status = "SUCCESS" if success else "FAILED"
        self.logger.info(
            f"API call to {engine}: {status} ({response_time:.2f}s)",
            extra={
                'api_engine': engine,
                'file_hash': file_hash[:16] + '...',
                'response_time': round(response_time * 1000, 2),
                'success': success,
                'event_type': 'api_call'
            }
        )
    
    def log_cache_event(self, event_type: str, file_hash: str, details: Dict[str, Any] = None):
        """Log cache-related events"""
        message = f"Cache {event_type} for hash {file_hash[:16]}..."
        self.logger.info(
            message,
            extra={
                'file_hash': file_hash[:16] + '...',
                'cache_event': event_type,
                'details': details or {},
                'event_type': 'cache_operation'
            }
        )
    
    def _generate_analysis_id(self) -> str:
        """Generate unique analysis ID"""
        return f"analysis_{int(time.time())}_{os.getpid()}"

class AnalysisLogFilter(logging.Filter):
    """Filter to only capture analysis-related log entries"""
    
    def filter(self, record):
        return hasattr(record, 'event_type') and record.event_type in [
            'analysis_start', 'analysis_complete', 'api_call', 'cache_operation'
        ]

class AnalysisFormatter(logging.Formatter):
    """Specialized formatter for analysis activity logs"""
    
    def format(self, record):
        timestamp = datetime.fromtimestamp(record.created).strftime('%Y-%m-%d %H:%M:%S')
        event_type = getattr(record, 'event_type', 'unknown')
        message = record.getMessage()
        
        # Build structured line
        line_parts = [timestamp, event_type.upper(), message]
        
        # Add specific details based on event type
        if event_type == 'analysis_start':
            engines = getattr(record, 'engines', [])
            line_parts.append(f"ENGINES:{','.join(engines)}")
        
        elif event_type == 'analysis_complete':
            threat_level = getattr(record, 'threat_level', 'Unknown')
            processing_time = getattr(record, 'processing_time', 0)
            line_parts.append(f"LEVEL:{threat_level}")
            line_parts.append(f"TIME:{processing_time}ms")
        
        elif event_type == 'api_call':
            api_engine = getattr(record, 'api_engine', 'Unknown')
            response_time = getattr(record, 'response_time', 0)
            success = getattr(record, 'success', False)
            line_parts.append(f"ENGINE:{api_engine}")
            line_parts.append(f"TIME:{response_time}ms")
            line_parts.append(f"STATUS:{'OK' if success else 'FAIL'}")
        
        return " | ".join(line_parts)

# Global logger instance
_global_logger = None

def setup_logging(log_dir: str = "logs", console_level: str = "INFO", file_level: str = "DEBUG") -> NeuroSecLogger:
    """
    Setup global NeuroSec logging
    
    Args:
        log_dir: Directory for log files
        console_level: Console logging level
        file_level: File logging level
        
    Returns:
        NeuroSecLogger instance
    """
    global _global_logger
    _global_logger = NeuroSecLogger("NeuroSec", log_dir, console_level, file_level)
    return _global_logger

def get_logger(module_name: str = None) -> logging.Logger:
    """
    Get logger instance for module
    
    Args:
        module_name: Name of the calling module
        
    Returns:
        Logger instance
    """
    global _global_logger
    if _global_logger is None:
        _global_logger = NeuroSecLogger()
    
    return _global_logger.get_logger(module_name)

def log_analysis_activity(func):
    """
    Decorator to automatically log analysis function calls
    """
    def wrapper(*args, **kwargs):
        logger = get_logger(func.__module__)
        func_name = func.__name__
        
        # Extract file info if available
        file_info = ""
        if args and isinstance(args[0], dict) and 'file_name' in args[0]:
            file_info = f" for {args[0]['file_name']}"
        
        start_time = time.time()
        logger.info(f"Starting {func_name}{file_info}")
        
        try:
            result = func(*args, **kwargs)
            processing_time = time.time() - start_time
            logger.info(f"Completed {func_name} in {processing_time:.2f}s")
            return result
            
        except Exception as e:
            processing_time = time.time() - start_time
            logger.error(f"Failed {func_name} after {processing_time:.2f}s: {str(e)}")
            raise
    
    return wrapper

if __name__ == "__main__":
    # Demo logging functionality
    import tempfile
    import shutil
    
    with tempfile.TemporaryDirectory() as temp_dir:
        # Setup logging
        logger_system = setup_logging(log_dir=temp_dir, console_level="DEBUG")
        logger = get_logger("demo")
        
        # Demo different log levels
        logger.debug("This is a debug message")
        logger.info("This is an info message")
        logger.warning("This is a warning message")
        logger.error("This is an error message")
        logger.critical("This is a critical message")
        
        # Demo analysis logging
        analysis_id = logger_system.log_analysis_start(
            "abc123def456", "test.exe", ["VirusTotal", "MalwareBazaar"]
        )
        
        # Simulate API calls
        logger_system.log_api_call("VirusTotal", "abc123def456", 2.5, True)
        logger_system.log_api_call("MalwareBazaar", "abc123def456", 1.2, True)
        
        # Simulate cache event
        logger_system.log_cache_event("hit", "abc123def456", {"age_hours": 2.5})
        
        # Complete analysis
        result = {
            "summary": {
                "overall_threat_level": "High",
                "threat_score": 85.5,
                "total_sources": 2
            }
        }
        logger_system.log_analysis_complete(analysis_id, result, 3.7)
        
        print(f"\nLog files created in: {temp_dir}")
        for log_file in Path(temp_dir).glob("*.log"):
            print(f"- {log_file.name} ({log_file.stat().st_size} bytes)")
        
        # Show sample log content
        print("\nSample structured log entry:")
        structured_log = Path(temp_dir) / "neurosec_structured.log"
        if structured_log.exists():
            with open(structured_log) as f:
                lines = f.readlines()
                if lines:
                    import json
                    print(json.dumps(json.loads(lines[0]), indent=2))