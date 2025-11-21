#!/usr/bin/env python3

import sys
import os

# Add current directory to path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

def test_basic_functionality():
    """Test basic functionality without authentication"""
    try:
        print("Testing policy agent import...")
        from policy_agent import run_automated_policy_check
        print("[OK] Policy agent imported successfully")
        
        print("\nTesting basic policy check...")
        result = run_automated_policy_check("https://example.com", "test campaign")
        print(f"[OK] Policy check completed: {result['status']}")
        
        print("\nTesting Flask app import...")
        from main import app
        print("[OK] Flask app imported successfully")
        
        print("\n[SUCCESS] All basic tests passed!")
        return True
        
    except Exception as e:
        print(f"[ERROR] Error: {e}")
        import traceback
        traceback.print_exc()
        return False

if __name__ == "__main__":
    test_basic_functionality()