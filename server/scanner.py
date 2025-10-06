#!/usr/bin/env python3
"""
Advanced Malware Scanner
Performs static analysis, YARA rule matching, and suspicious content detection
"""

import sys
import os
import json
import hashlib
import re
import math
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Dict, List, Any, Tuple
import argparse

# Import libraries (will be installed via requirements)
try:
    import yara
except ImportError:
    yara = None
    
try:
    import pefile
except ImportError:
    pefile = None
    
try:
    import magic
except ImportError:
    magic = None

class MalwareScanner:
    def __init__(self, rules_dir: str = None):
        self.rules_dir = rules_dir or os.path.join(os.path.dirname(__file__), 'rules')
        self.yara_rules = None
        self.load_yara_rules()
        
    def load_yara_rules(self):
        """Load YARA rules from the rules directory"""
        if not yara:
            print("Info: YARA not available. Using built-in pattern matching instead.", file=sys.stderr)
            return
            
        try:
            rule_files = {}
            rules_path = Path(self.rules_dir)
            
            if rules_path.exists():
                for rule_file in rules_path.glob('*.yar'):
                    rule_files[rule_file.stem] = str(rule_file)
                    
            if rule_files:
                self.yara_rules = yara.compile(filepaths=rule_files)
                print(f"Success: Loaded {len(rule_files)} YARA rule files", file=sys.stderr)
            else:
                print("Info: No YARA rules found in rules directory", file=sys.stderr)
                
        except Exception as e:
            print(f"Warning: YARA rules failed to load: {e}. Using pattern matching fallback.", file=sys.stderr)
            self.yara_rules = None
    
    def calculate_entropy(self, data: bytes) -> float:
        """Calculate Shannon entropy of data"""
        if not data:
            return 0
            
        entropy = 0
        for i in range(256):
            p = data.count(i) / len(data)
            if p > 0:
                entropy -= p * math.log2(p)
        return entropy
    
    def extract_strings(self, data: bytes, min_length: int = 4) -> List[str]:
        """Extract printable strings from binary data"""
        strings = []
        current_string = ""
        
        for byte in data:
            if 32 <= byte <= 126:  # Printable ASCII
                current_string += chr(byte)
            else:
                if len(current_string) >= min_length:
                    strings.append(current_string)
                current_string = ""
                
        if len(current_string) >= min_length:
            strings.append(current_string)
            
        return strings
    
    def detect_suspicious_strings(self, strings: List[str]) -> List[Dict[str, Any]]:
        """Detect suspicious strings and patterns"""
        suspicious = []
        
        # Suspicious patterns
        patterns = {
            'powershell_commands': [
                r'powershell.*-enc',
                r'powershell.*-EncodedCommand',
                r'IEX\s*\(',
                r'Invoke-Expression',
                r'DownloadString',
                r'System\.Net\.WebClient'
            ],
            'cmd_injection': [
                r'cmd\.exe',
                r'/c\s+["\']',
                r'&\s*echo',
                r'\|\s*findstr'
            ],
            'suspicious_apis': [
                r'VirtualAlloc',
                r'WriteProcessMemory',
                r'CreateRemoteThread',
                r'SetWindowsHookEx',
                r'GetProcAddress',
                r'LoadLibrary'
            ],
            'crypto_patterns': [
                r'CryptAcquireContext',
                r'CryptGenKey',
                r'CryptEncrypt',
                r'CryptDecrypt'
            ],
            'base64_patterns': [
                r'FromBase64String',
                r'ToBase64String',
                r'[A-Za-z0-9+/]{50,}={0,2}'
            ],
            'urls': [
                r'https?://[^\s"\'<>]+',
                r'ftp://[^\s"\'<>]+',
                r'[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}'
            ],
            'ransomware_keywords': [
                r'encrypted?',
                r'decrypt',
                r'ransom',
                r'bitcoin',
                r'payment',
                r'your files.*encrypted',
                r'pay.*bitcoin',
                r'\.onion',
                r'README.*DECRYPT',
                r'files.*locked'
            ]
        }
        
        for i, string in enumerate(strings):
            for category, pattern_list in patterns.items():
                for pattern in pattern_list:
                    matches = re.finditer(pattern, string, re.IGNORECASE)
                    for match in matches:
                        severity = 'medium'
                        if category in ['suspicious_apis', 'ransomware_keywords']:
                            severity = 'high'
                        elif category in ['powershell_commands', 'crypto_patterns']:
                            severity = 'high'
                            
                        suspicious.append({
                            'type': 'string',
                            'category': category,
                            'detail': f'Found suspicious {category}: "{match.group()}" in string {i+1}',
                            'match': match.group(),
                            'string_index': i + 1,
                            'position': match.span(),
                            'severity': severity
                        })
        
        return suspicious
    
    def analyze_pe_file(self, data: bytes) -> Dict[str, Any]:
        """Analyze PE (Windows executable) files"""
        if not pefile:
            return {'error': 'pefile library not available'}
            
        try:
            pe = pefile.PE(data=data)
            analysis = {
                'file_type': 'PE',
                'machine_type': pe.FILE_HEADER.Machine,
                'timestamp': pe.FILE_HEADER.TimeDateStamp,
                'sections': [],
                'imports': [],
                'suspicious_indicators': []
            }
            
            # Analyze sections
            for section in pe.sections:
                section_info = {
                    'name': section.Name.decode('utf-8', errors='ignore').strip('\x00'),
                    'virtual_address': hex(section.VirtualAddress),
                    'virtual_size': section.Misc_VirtualSize,
                    'raw_size': section.SizeOfRawData,
                    'entropy': self.calculate_entropy(section.get_data())
                }
                analysis['sections'].append(section_info)
                
                # Flag high entropy sections
                if section_info['entropy'] > 7.0:
                    analysis['suspicious_indicators'].append({
                        'type': 'high_entropy_section',
                        'detail': f"Section {section_info['name']} has high entropy ({section_info['entropy']:.2f}) - possible packing/encryption"
                    })
            
            # Analyze imports
            if hasattr(pe, 'DIRECTORY_ENTRY_IMPORT'):
                for entry in pe.DIRECTORY_ENTRY_IMPORT:
                    dll_name = entry.dll.decode('utf-8', errors='ignore')
                    dll_imports = []
                    
                    for imp in entry.imports:
                        if imp.name:
                            func_name = imp.name.decode('utf-8', errors='ignore')
                            dll_imports.append(func_name)
                            
                            # Check for suspicious API calls
                            suspicious_apis = [
                                'VirtualAlloc', 'VirtualProtect', 'WriteProcessMemory',
                                'CreateRemoteThread', 'SetWindowsHookEx', 'GetProcAddress',
                                'LoadLibrary', 'CreateProcess', 'ShellExecute'
                            ]
                            
                            if func_name in suspicious_apis:
                                analysis['suspicious_indicators'].append({
                                    'type': 'suspicious_api',
                                    'detail': f"Imports suspicious API: {dll_name}::{func_name}"
                                })
                    
                    analysis['imports'].append({
                        'dll': dll_name,
                        'functions': dll_imports[:10]  # Limit to first 10 functions
                    })
            
            return analysis
            
        except Exception as e:
            return {'error': f'PE analysis failed: {str(e)}'}
    
    def detect_office_macros(self, data: bytes) -> List[Dict[str, Any]]:
        """Detect VBA macros in Office documents"""
        indicators = []
        
        # Simple signature-based detection for VBA
        vba_signatures = [
            b'Microsoft Office Word',
            b'Microsoft Excel',
            b'Attribute VB_Name',
            b'Sub ',
            b'Function ',
            b'Dim ',
            b'Shell(',
            b'CreateObject(',
            b'WScript.Shell'
        ]
        
        macro_count = 0
        for signature in vba_signatures:
            if signature in data:
                macro_count += 1
                
        if macro_count >= 3:
            indicators.append({
                'type': 'office_macro',
                'detail': f'Detected potential VBA macros ({macro_count} indicators found)',
                'severity': 'medium'
            })
            
        return indicators
    
    def run_yara_scan(self, data: bytes) -> List[Dict[str, Any]]:
        """Run YARA rules against the file"""
        if not self.yara_rules:
            return []
            
        try:
            matches = self.yara_rules.match(data=data)
            results = []
            
            for match in matches:
                family = match.meta.get('family', 'Unknown')
                severity = match.meta.get('severity', 'medium')
                description = match.meta.get('description', f'YARA rule {match.rule} matched')
                
                results.append({
                    'type': 'yara',
                    'rule': match.rule,
                    'family': family,
                    'severity': severity,
                    'detail': description,
                    'strings': [str(s) for s in match.strings[:5]]  # Limit to first 5 strings
                })
                
            return results
            
        except Exception as e:
            print(f"YARA scan error: {e}", file=sys.stderr)
            return []
    
    def determine_file_type(self, data: bytes) -> str:
        """Determine file type"""
        if magic:
            try:
                return magic.from_buffer(data, mime=True)
            except:
                pass
                
        # Fallback to simple header-based detection
        if data.startswith(b'MZ'):
            return 'application/x-executable'
        elif data.startswith(b'PK'):
            return 'application/zip'
        elif data.startswith(b'\xd0\xcf\x11\xe0'):
            return 'application/vnd.ms-office'
        elif data.startswith(b'%PDF'):
            return 'application/pdf'
        else:
            return 'application/octet-stream'
    
    def classify_malware_family(self, indicators: List[Dict[str, Any]]) -> Tuple[str, float]:
        """Classify malware family based on indicators"""
        family_scores = {}
        
        # Family classification rules
        ransomware_indicators = ['ransomware_keywords', 'crypto_patterns']
        trojan_indicators = ['suspicious_apis', 'powershell_commands', 'cmd_injection']
        javascript_indicators = ['base64_patterns']
        
        for indicator in indicators:
            category = indicator.get('category', '')
            severity = indicator.get('severity', 'medium')
            
            # Weight scores based on severity
            weight = {'low': 1, 'medium': 2, 'high': 3}.get(severity, 2)
            
            # Classify based on indicator categories
            if category in ransomware_indicators:
                family = 'Ransomware.Generic'
            elif category in trojan_indicators:
                family = 'Trojan.Generic'
            elif 'powershell' in category:
                family = 'Trojan.Powershell'
            elif 'javascript' in str(indicator).lower() or 'eval' in str(indicator).lower():
                family = 'Trojan.JavaScript'
            elif category == 'yara':
                family = indicator.get('family', 'Unknown')
            else:
                family = 'Malware.Generic'
            
            if family in family_scores:
                family_scores[family] += weight
            else:
                family_scores[family] = weight
        
        if not family_scores:
            return 'Unknown', 0.0
            
        # Find the family with highest score
        best_family = max(family_scores, key=family_scores.get)
        max_score = family_scores[best_family]
        
        # Calculate confidence (normalize to 0-1)
        total_score = sum(family_scores.values())
        confidence = min(max_score / total_score, 1.0)
        
        return best_family, confidence
    
    def generate_explanation(self, verdict: str, indicators: List[Dict[str, Any]], family: str, confidence: float) -> str:
        """Generate human-readable explanation for the detection"""
        if verdict == 'Clean':
            return "No suspicious patterns or malicious indicators detected in the file."
        
        high_severity_count = len([i for i in indicators if i.get('severity') == 'high'])
        medium_severity_count = len([i for i in indicators if i.get('severity') == 'medium'])
        
        explanation = f"File classified as {verdict.lower()} with {family} family classification "
        explanation += f"(confidence: {confidence:.0%}). "
        
        if high_severity_count > 0:
            explanation += f"Found {high_severity_count} high-severity threat indicator(s) "
        if medium_severity_count > 0:
            explanation += f"and {medium_severity_count} medium-severity indicator(s). "
        
        # Add specific threat details
        threat_types = set(i.get('category', 'general') for i in indicators)
        if 'powershell_commands' in threat_types:
            explanation += "Detected PowerShell command patterns often used in malicious scripts. "
        if 'suspicious_apis' in threat_types:
            explanation += "Found suspicious API calls commonly used by malware. "
        if 'ransomware_keywords' in threat_types:
            explanation += "Contains keywords associated with ransomware activities. "
        if 'base64_patterns' in threat_types:
            explanation += "Identified Base64 encoded content which may be used to obfuscate malicious code. "
        
        return explanation.strip()
    
    def get_recommendation(self, verdict: str, threat_score: int) -> str:
        """Provide security recommendations based on analysis"""
        if verdict == 'Clean':
            return "File appears safe for normal use."
        elif verdict == 'Suspicious':
            return "Exercise caution. Consider running in a sandboxed environment and monitor for unusual behavior."
        else:  # Malicious
            if threat_score >= 50:
                return "HIGH RISK: Do not execute. Quarantine immediately and scan system for potential compromise."
            else:
                return "MODERATE RISK: Do not execute without thorough investigation. Consider malware analysis in isolated environment."
    
    def scan_file(self, file_path: str) -> Dict[str, Any]:
        """Main scanning function"""
        try:
            with open(file_path, 'rb') as f:
                data = f.read()
                
            # Basic file info
            file_size = len(data)
            file_hash = hashlib.sha256(data).hexdigest()
            file_type = self.determine_file_type(data)
            entropy = self.calculate_entropy(data)
            
            # Extract strings
            strings = self.extract_strings(data)
            
            # Run all analyses
            indicators = []
            
            # YARA scan
            yara_results = self.run_yara_scan(data)
            indicators.extend(yara_results)
            
            # String analysis
            string_results = self.detect_suspicious_strings(strings)
            indicators.extend(string_results)
            
            # PE analysis for Windows executables
            pe_analysis = None
            if data.startswith(b'MZ'):
                pe_analysis = self.analyze_pe_file(data)
                if 'suspicious_indicators' in pe_analysis:
                    indicators.extend(pe_analysis['suspicious_indicators'])
            
            # Office macro detection
            if b'Microsoft Office' in data or file_type.startswith('application/vnd.ms-office'):
                macro_results = self.detect_office_macros(data)
                indicators.extend(macro_results)
            
            # High entropy detection
            if entropy > 7.5:
                indicators.append({
                    'type': 'high_entropy',
                    'detail': f'File has high entropy ({entropy:.2f}) - possible packing/encryption',
                    'severity': 'medium'
                })
            
            # Classify malware family
            family, confidence = self.classify_malware_family(indicators)
            
            # Determine overall verdict
            verdict = 'Clean'
            threat_score = 0
            max_threat_score = 76  # Simulate VirusTotal-style scoring
            
            # Calculate threat score based on indicators
            for indicator in indicators:
                severity = indicator.get('severity', 'medium')
                if severity == 'high':
                    threat_score += 15
                elif severity == 'medium':
                    threat_score += 8
                else:
                    threat_score += 3
            
            # Cap the threat score
            threat_score = min(threat_score, max_threat_score)
            
            # Determine verdict based on threat score and severity
            if any(i.get('severity') == 'high' for i in indicators) or threat_score >= 30:
                verdict = 'Malicious'
            elif len(indicators) > 0 or threat_score >= 10:
                verdict = 'Suspicious'
            else:
                verdict = 'Clean'
            
            # Create reasons list from indicators for explainability
            reasons = []
            for indicator in indicators:
                reasons.append({
                    'type': indicator.get('type', 'unknown'),
                    'category': indicator.get('category', 'general'),
                    'detail': indicator.get('detail', 'No details available'),
                    'severity': indicator.get('severity', 'medium'),
                    'confidence': 'high' if indicator.get('severity') == 'high' else 'medium'
                })
            
            # Enhanced output format with VirusTotal-style structure
            enhanced_result = {
                'verdict': verdict,
                'virustotal': {
                    'malicious': threat_score,
                    'total': max_threat_score,
                    'clean': max_threat_score - threat_score,
                    'threat_score': threat_score,
                    'percentage': round((threat_score / max_threat_score) * 100, 1) if threat_score > 0 else 0
                },
                'scanner': {
                    'family': family,
                    'family_confidence': round(confidence, 2),
                    'engine': 'Advanced Static Analysis Scanner v1.0',
                    'scan_date': str(int(time.time())),
                    'file_info': {
                        'size': file_size,
                        'sha256': file_hash,
                        'file_type': file_type,
                        'entropy': round(entropy, 2),
                        'strings_extracted': len(strings)
                    }
                },
                'reasons': reasons[:10],  # Limit to top 10 reasons for readability
                'detailed_analysis': {
                    'indicators': indicators,
                    'pe_analysis': pe_analysis,
                    'strings_count': len(strings),
                    'entropy_analysis': {
                        'value': round(entropy, 2),
                        'assessment': 'High' if entropy > 7.5 else 'Medium' if entropy > 6.0 else 'Normal',
                        'explanation': 'High entropy may indicate packed or encrypted content' if entropy > 7.5 else 'Normal entropy levels detected'
                    },
                    'summary': {
                        'total_indicators': len(indicators),
                        'high_severity': len([i for i in indicators if i.get('severity') == 'high']),
                        'medium_severity': len([i for i in indicators if i.get('severity') == 'medium']),
                        'low_severity': len([i for i in indicators if i.get('severity') == 'low']),
                        'risk_assessment': verdict.lower(),
                        'confidence_level': 'High' if confidence > 0.8 else 'Medium' if confidence > 0.5 else 'Low'
                    }
                },
                'explainability': {
                    'why_flagged': self.generate_explanation(verdict, indicators, family, confidence),
                    'technical_details': f"Detected {len(indicators)} suspicious indicators with {len([i for i in indicators if i.get('severity') == 'high'])} high-severity patterns",
                    'recommendation': self.get_recommendation(verdict, threat_score)
                }
            }
            
            return enhanced_result
            
        except Exception as e:
            return {
                'error': f'Scan failed: {str(e)}',
                'verdict': 'error'
            }

def main():
    parser = argparse.ArgumentParser(description='Advanced Malware Scanner with Enhanced Output')
    parser.add_argument('file_path', help='Path to file to scan')
    parser.add_argument('--rules-dir', help='Path to YARA rules directory')
    parser.add_argument('--output-format', choices=['json', 'text', 'summary'], default='json', help='Output format')
    parser.add_argument('--verbose', '-v', action='store_true', help='Verbose output with detailed analysis')
    
    args = parser.parse_args()
    
    if not os.path.exists(args.file_path):
        print(f"Error: File {args.file_path} not found", file=sys.stderr)
        sys.exit(1)
    
    scanner = MalwareScanner(args.rules_dir)
    result = scanner.scan_file(args.file_path)
    
    if args.output_format == 'json':
        print(json.dumps(result, indent=2))
    elif args.output_format == 'summary':
        # Compact summary format
        print(json.dumps({
            'verdict': result.get('verdict'),
            'virustotal': result.get('virustotal'),
            'scanner': result.get('scanner'),
            'reasons': result.get('reasons', [])[:5],  # Top 5 reasons
            'explainability': result.get('explainability')
        }, indent=2))
    else:
        # Enhanced text output for debugging
        print(f"File: {args.file_path}")
        print(f"Verdict: {result.get('verdict', 'unknown')}")
        print(f"Threat Score: {result.get('virustotal', {}).get('malicious', 0)}/{result.get('virustotal', {}).get('total', 76)}")
        print(f"Family: {result.get('scanner', {}).get('family', 'unknown')} (confidence: {result.get('scanner', {}).get('family_confidence', 0):.2f})")
        print(f"Explanation: {result.get('explainability', {}).get('why_flagged', 'No explanation available')}")
        print(f"Recommendation: {result.get('explainability', {}).get('recommendation', 'No recommendation')}")
        
        if args.verbose:
            print(f"\nDetailed Analysis:")
            print(f"Indicators: {len(result.get('reasons', []))}")
            for i, reason in enumerate(result.get('reasons', [])[:10], 1):
                print(f"  {i}. [{reason.get('severity', 'unknown').upper()}] {reason.get('detail', 'no details')}")
            
            file_info = result.get('scanner', {}).get('file_info', {})
            print(f"\nFile Information:")
            print(f"  Size: {file_info.get('size', 0)} bytes")
            print(f"  Type: {file_info.get('file_type', 'unknown')}")
            print(f"  Entropy: {file_info.get('entropy', 0)}")
            print(f"  SHA256: {file_info.get('sha256', 'unknown')[:16]}...")

if __name__ == '__main__':
    main()