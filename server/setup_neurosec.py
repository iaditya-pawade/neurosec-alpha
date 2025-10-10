#!/usr/bin/env python3
"""
NeuroSec Quick Setup and API Test Script
Sets up dependencies and validates API configuration
"""

import os
import sys
import subprocess
import time

def install_dependencies():
    """Install required Python packages"""
    print("[PACKAGE] Installing required dependencies...")
    
    packages = [
        "aiohttp",
        "python-dotenv", 
        "blake3",
        "requests",
        "coloredlogs"
    ]
    
    for package in packages:
        try:
            print(f"   Installing {package}...")
            subprocess.check_call([sys.executable, "-m", "pip", "install", package], 
                                capture_output=True)
            print(f"   [OK] {package} installed")
        except subprocess.CalledProcessError as e:
            print(f"   [WARNING] Failed to install {package}: {e}")

def check_env_file():
    """Check if .env file exists and has API keys"""
    env_path = ".env"
    
    if not os.path.exists(env_path):
        print(f"[ERROR] .env file not found at {env_path}")
        return False
    
    print(f"[OK] .env file found")
    
    # Check for required keys
    required_keys = [
        "VIRUSTOTAL_API_KEY",
        "HYBRID_ANALYSIS_API_KEY", 
        "OTX_API_KEY"
    ]
    
    try:
        with open(env_path, 'r') as f:
            content = f.read()
        
        missing_keys = []
        for key in required_keys:
            if key not in content or f"{key}=" not in content:
                missing_keys.append(key)
        
        if missing_keys:
            print(f"[WARNING] Missing API keys: {', '.join(missing_keys)}")
            return False
        else:
            print("[OK] All required API keys found in .env file")
            return True
            
    except Exception as e:
        print(f"[ERROR] Error reading .env file: {e}")
        return False

def quick_test():
    """Quick test of the system"""
    print("\n[TEST] Running quick system test...")
    
    try:
        # Test importing core modules
        sys.path.append(os.path.dirname(os.path.abspath(__file__)))
        
        from core.hashing import MultiHasher
        print("[OK] Core hashing module imported")
        
        # Test hash computation
        hasher = MultiHasher()
        test_data = b"Hello NeuroSec!"
        hashes = hasher.compute_hashes(test_data)
        
        if "sha256" in hashes and "blake3" in hashes:
            print("[OK] Hash computation working")
            print(f"   SHA256: {hashes['sha256'][:16]}...")
            if hashes.get('blake3'):
                print(f"   BLAKE3: {hashes['blake3'][:16]}...")
        else:
            print("[ERROR] Hash computation failed")
            return False
        
        return True
        
    except ImportError as e:
        print(f"[ERROR] Import error: {e}")
        print("[TIP] Try running: pip install -r requirements-enhanced.txt")
        return False
    except Exception as e:
        print(f"[ERROR] System test failed: {e}")
        return False

def main():
    print("[LAUNCH] NeuroSec Multi-Engine Scanner Setup")
    print("=" * 45)
    
    # Step 1: Install dependencies
    install_dependencies()
    
    # Step 2: Check environment configuration
    print(f"\n[CONFIG] Checking configuration...")
    env_ok = check_env_file()
    
    # Step 3: Quick system test
    system_ok = quick_test()
    
    # Step 4: Summary
    print(f"\n[STATS] Setup Summary:")
    print(f"   Environment: {'[OK] OK' if env_ok else '[ERROR] Issues'}")
    print(f"   System Test: {'[OK] OK' if system_ok else '[ERROR] Failed'}")
    
    if env_ok and system_ok:
        print(f"\n[TARGET] Setup complete! Your NeuroSec scanner is ready.")
        print(f"\n[LAUNCH] Next steps:")
        print(f"   1. Start the server: node server.js")
        print(f"   2. Run API validation: python validate_apis.py")
        print(f"   3. Test the frontend: npm start (in client folder)")
    else:
        print(f"\n[WARNING] Setup incomplete. Please resolve the issues above.")
        
        if not env_ok:
            print(f"\n[TIP] API Key Setup:")
            print(f"   1. Ensure .env file exists in server directory")
            print(f"   2. Add your API keys to the .env file")
            print(f"   3. Restart this setup script")

if __name__ == "__main__":
    main()