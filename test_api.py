#!/usr/bin/env python3
"""
Test script to upload a file to the malware checker API
"""
import requests
import os

def test_upload(file_path, api_url="http://localhost:5001/api/upload"):
    """Test file upload to the malware checker"""
    if not os.path.exists(file_path):
        print(f"File {file_path} not found")
        return
    
    with open(file_path, 'rb') as f:
        files = {'file': (os.path.basename(file_path), f, 'application/octet-stream')}
        
        print(f"Uploading {file_path} to {api_url}")
        print("This will take a while due to VirusTotal analysis...")
        
        try:
            response = requests.post(api_url, files=files, timeout=300)
            print(f"Status Code: {response.status_code}")
            
            if response.status_code == 200:
                result = response.json()
                print("\n=== ANALYSIS RESULT ===")
                print(f"Verdict: {result.get('verdict', 'unknown')}")
                print(f"Family: {result.get('scanner', {}).get('family', 'unknown')}")
                print(f"Confidence: {result.get('scanner', {}).get('family_confidence', 0)}")
                print(f"VirusTotal: {result.get('virustotal', {}).get('malicious', 0)}/{result.get('virustotal', {}).get('total', 0)} engines")
                print(f"Reasons found: {len(result.get('reasons', []))}")
                
                print("\n=== REASONS ===")
                for reason in result.get('reasons', []):
                    print(f"- [{reason.get('type', 'unknown')}] {reason.get('detail', 'no details')}")
                    
            else:
                print(f"Error: {response.text}")
                
        except requests.exceptions.Timeout:
            print("Request timed out - VirusTotal analysis takes time")
        except Exception as e:
            print(f"Error: {e}")

if __name__ == "__main__":
    # Test with our clean file using the main endpoint (includes VirusTotal)
    test_file = os.path.join("test-files", "clean_file.txt")
    print("=== Testing Full Pipeline (VirusTotal + Scanner) ===")
    test_upload(test_file, "http://localhost:5001/api/upload")