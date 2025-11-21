from google import genai
from google.genai import types
import requests
import json
import re
import os
from bs4 import BeautifulSoup
from dotenv import load_dotenv

load_dotenv()

class GoogleAdsPolicyAgent:
    def __init__(self):
        # Set credentials from .env file
        os.environ['GOOGLE_APPLICATION_CREDENTIALS'] = 'policybot_servicekey.json'
        self.client = genai.Client(vertexai=True, project="bat-bigquery", location="global")
        self.policy_checks = {}
        
    def scrape_google_ads_policies(self):
        """Get comprehensive Google Ads policies"""
        # Use predefined policy knowledge for faster processing
        policies_text = """
        GOOGLE ADS POLICIES SUMMARY:
        
        PROHIBITED CONTENT:
        - Tobacco products and related paraphernalia
        - Health claims without proper substantiation
        - Misleading health information
        - Unsubstantiated medical claims
        
        RESTRICTED CONTENT:
        - Age-restricted products requiring proper targeting
        - Products requiring disclaimers
        - Geographic restrictions
        
        DESTINATION REQUIREMENTS:
        - Working destination URLs
        - No misleading redirects
        - Accessible content (no login walls)
        - Original, substantial content
        - No malicious software
        - Proper contact information
        - No premium rate phone numbers
        - Consistent user experience
        
        EDITORIAL REQUIREMENTS:
        - Clear, accurate ad text
        - Proper grammar and spelling
        - No excessive capitalization
        - Relevant landing page content
        """
        return policies_text
    
    def generate_policy_checks(self, policies_text, campaign_content=""):
        """Generate ALL Google Ads policy checks"""
        return {
            # PROHIBITED CONTENT POLICIES
            "tobacco_products": {"description": "Tobacco products and paraphernalia", "policy": "Prohibited Content"},
            "dangerous_products": {"description": "Dangerous products or services", "policy": "Prohibited Content"},
            "dishonest_behavior": {"description": "Dishonest behavior and misrepresentation", "policy": "Prohibited Content"},
            "inappropriate_content": {"description": "Inappropriate content", "policy": "Prohibited Content"},
            
            # RESTRICTED CONTENT POLICIES  
            "adult_content": {"description": "Adult content restrictions", "policy": "Restricted Content"},
            "alcohol": {"description": "Alcohol advertising restrictions", "policy": "Restricted Content"},
            "copyrights": {"description": "Copyright violations", "policy": "Restricted Content"},
            "gambling": {"description": "Gambling and games restrictions", "policy": "Restricted Content"},
            "healthcare": {"description": "Healthcare and medicines", "policy": "Restricted Content"},
            "political_content": {"description": "Political content restrictions", "policy": "Restricted Content"},
            "financial_services": {"description": "Financial services compliance", "policy": "Restricted Content"},
            
            # EDITORIAL REQUIREMENTS
            "spelling_grammar": {"description": "Spelling and grammar standards", "policy": "Editorial Requirements"},
            "capitalization": {"description": "Proper capitalization usage", "policy": "Editorial Requirements"},
            "symbols_numbers": {"description": "Symbols and numbers usage", "policy": "Editorial Requirements"},
            "repetition": {"description": "Excessive repetition", "policy": "Editorial Requirements"},
            
            # DESTINATION REQUIREMENTS (All 12 checks)
            "destination_working": {"description": "Destination URL functionality", "policy": "Destination Requirements"},
            "destination_mismatch": {"description": "URL redirect consistency", "policy": "Destination Requirements"},
            "destination_crawlable": {"description": "AdsBot accessibility", "policy": "Destination Requirements"},
            "destination_accessible": {"description": "No login walls or restrictions", "policy": "Destination Requirements"},
            "destination_experience": {"description": "User experience quality", "policy": "Destination Requirements"},
            "original_content": {"description": "Sufficient original content", "policy": "Destination Requirements"},
            "app_store_policy": {"description": "App store compliance", "policy": "Destination Requirements"},
            "acceptable_url": {"description": "URL acceptability standards", "policy": "Destination Requirements"},
            "recognized_app": {"description": "App recognition status", "policy": "Destination Requirements"},
            "phone_verification": {"description": "Phone number verification", "policy": "Destination Requirements"},
            "phone_acceptability": {"description": "Phone number type compliance", "policy": "Destination Requirements"},
            "user_agent_consistency": {"description": "Consistent behavior across user agents", "policy": "Destination Requirements"}
        }
    
    def parse_generated_checks(self, response_text):
        """Parse generated checks (simplified)"""
        # Return the predefined checks since we're using a structured approach
        return self.generate_policy_checks("", "")
    
    def execute_dynamic_checks(self, url, campaign_content=""):
        """Execute comprehensive Google Ads policy analysis"""
        all_checks = self.generate_policy_checks("", campaign_content)
        results = []
        
        for check_name, check_info in all_checks.items():
            try:
                result = self.execute_single_check(url, {check_name: check_info}, campaign_content)
                results.append({
                    'check': check_name,
                    'result': result,
                    'policy': check_info.get('policy', 'Unknown')
                })
            except Exception as e:
                results.append({
                    'check': check_name,
                    'result': {'violation': False, 'risk_score': 0, 'details': f'Analysis error: {str(e)[:50]}'},
                    'policy': check_info.get('policy', 'Error')
                })
        
        return results
    
    def execute_single_check(self, url, check_data, campaign_content):
        """Execute specific policy check with AI analysis"""
        check_name = list(check_data.keys())[0] if isinstance(check_data, dict) else 'unknown'
        check_info = list(check_data.values())[0] if isinstance(check_data, dict) else check_data
        
        prompt = f"""
        Analyze this content for Google Ads policy compliance:
        
        POLICY CHECK: {check_info.get('description', '')}
        POLICY CATEGORY: {check_info.get('policy', '')}
        CAMPAIGN: {campaign_content[:300]}
        URL: {url}
        
        Return JSON only:
        {{
            "violation": true/false,
            "risk_score": 0-30,
            "details": "brief specific finding"
        }}
        """
        
        # Get URL content if needed
        if 'destination' in check_name or 'url' in check_name or 'content' in check_name:
            try:
                response = requests.get(url, timeout=3, headers={'User-Agent': 'Mozilla/5.0'})
                if response.status_code == 200:
                    soup = BeautifulSoup(response.content, 'html.parser')
                    url_content = soup.get_text()[:500]
                    prompt += f"\nURL CONTENT: {url_content}"
            except:
                prompt += "\nURL CONTENT: Could not access"
        
        try:
            contents = [types.Content(role="user", parts=[types.Part.from_text(text=prompt)])]
            config = types.GenerateContentConfig(temperature=0.1, max_output_tokens=256)
            
            response_text = ""
            for chunk in self.client.models.generate_content_stream(
                model="gemini-2.5-flash-lite", contents=contents, config=config
            ):
                if chunk.candidates and chunk.candidates[0].content:
                    for part in chunk.candidates[0].content.parts:
                        if part.text:
                            response_text += part.text
            
            # Parse JSON response
            json_match = re.search(r'\{[^}]*\}', response_text)
            if json_match:
                result = json.loads(json_match.group())
                return {
                    'violation': result.get('violation', False),
                    'risk_score': min(result.get('risk_score', 0), 30),
                    'details': result.get('details', 'No specific issues')[:100]
                }
        except:
            pass
        
        # Quick fallback check
        violation_terms = ['tobacco', 'nicotine', 'vaping', 'cigarette', 'health claim']
        content_lower = (campaign_content + url).lower()
        has_violation = any(term in content_lower for term in violation_terms)
        
        return {
            'violation': has_violation,
            'risk_score': 15 if has_violation else 2,
            'details': f'Quick scan: {"potential violation detected" if has_violation else "appears compliant"}'
        }

# Usage example
def run_automated_policy_check(url, campaign_content=""):
    """Main function to run comprehensive automated policy checks"""
    try:
        agent = GoogleAdsPolicyAgent()
        results = agent.execute_dynamic_checks(url, campaign_content)
        
        total_risk = sum(r['result']['risk_score'] for r in results)
        violations = [r for r in results if r['result']['violation']]
        
        # Determine status based on risk score
        if total_risk >= 80:
            status = 'HIGH RISK - Likely rejection'
        elif total_risk >= 40:
            status = 'MEDIUM RISK - Review needed'
        elif total_risk >= 15:
            status = 'LOW RISK - Minor issues'
        else:
            status = 'COMPLIANT - Good to go'
        
        return {
            'total_checks': len(results),
            'violations_found': len(violations),
            'total_risk_score': total_risk,
            'status': status,
            'detailed_results': results
        }
    except Exception as e:
        return {
            'total_checks': 0,
            'violations_found': 0,
            'total_risk_score': 0,
            'status': 'ERROR - Could not analyze',
            'detailed_results': [{'check': 'system_error', 'result': {'violation': False, 'risk_score': 0, 'details': str(e)}, 'policy': 'System'}]
        }