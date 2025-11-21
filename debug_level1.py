#!/usr/bin/env python3

import sys
import os

# Add current directory to path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

def debug_level1():
    """Debug Level 1 analysis directly"""
    try:
        from main import perform_level1_country_analysis, extract_country_from_query
        
        test_message = "Analyze UK compliance for this VELO campaign image"
        
        # Test country extraction
        country = extract_country_from_query(test_message)
        print(f"Country extracted: {country}")
        
        if country:
            # Test Level 1 analysis
            print("Running Level 1 analysis...")
            level1_text, level1_cites = perform_level1_country_analysis(
                country, test_message, "VELO campaign", None, None
            )
            
            print(f"Level 1 text length: {len(level1_text)}")
            print(f"Level 1 citations: {len(level1_cites)}")
            print(f"Level 1 content preview:")
            print("="*50)
            print(level1_text[:500] + "..." if len(level1_text) > 500 else level1_text)
            print("="*50)
            
            return True
        else:
            print("No country detected")
            return False
        
    except Exception as e:
        print(f"Debug failed: {e}")
        import traceback
        traceback.print_exc()
        return False

if __name__ == "__main__":
    debug_level1()