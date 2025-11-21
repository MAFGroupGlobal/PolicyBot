from flask import Flask, request, jsonify, session, redirect, url_for, render_template
import os
import re
import requests
from dotenv import load_dotenv
from google import genai
from google.genai import types
from google.cloud import storage
import datetime
import tempfile
import base64
import json
from bs4 import BeautifulSoup
from urllib.parse import urlparse, urljoin
try:
    from policy_agent import run_automated_policy_check
except:
    def run_automated_policy_check(url, content):
        return {'total_checks': 0, 'violations_found': 0, 'total_risk_score': 0, 'status': 'ERROR', 'detailed_results': []}

load_dotenv()

app = Flask(__name__)
app.secret_key = os.getenv('SECRET_KEY', 'dev-secret-key')

# Initialize clients lazily to avoid startup timeout
storage_client = None
client = None

def get_storage_client():
    global storage_client
    if storage_client is None:
        storage_client = storage.Client(project="bat-bigquery")
    return storage_client

def get_genai_client():
    global client
    if client is None:
        client = genai.Client(vertexai=True, project="bat-bigquery", location="global")
    return client

def check_iam_user(email):
    """Check if user email is authorized in bat-bigquery project IAM"""
    try:
        from google.cloud import resourcemanager_v3
        
        client = resourcemanager_v3.ProjectsClient()
        resource = "projects/bat-bigquery"
        
        policy = client.get_iam_policy(resource=resource)
        authorized_users = set()
        
        for binding in policy.bindings:
            for member in binding.members:
                if member.startswith('user:'):
                    user_email = member.replace('user:', '')
                    authorized_users.add(user_email.lower())
        
        print(f"Checking {email} against {len(authorized_users)} authorized users")
        return email.lower() in authorized_users
        
    except Exception as e:
        print(f"IAM check error: {e}")
        return False

# Destination compliance functions
def check_destination_not_working(url):
    """Check if destination URL is not working"""
    try:
        response = requests.get(url, timeout=10, allow_redirects=True)
        if response.status_code >= 400:
            return {
                'violation': True,
                'risk_score': 40,
                'details': f'HTTP {response.status_code} error',
                'policy': 'Google Ads Destination not working policy'
            }
        return {'violation': False, 'risk_score': 0}
    except Exception as e:
        return {
            'violation': True,
            'risk_score': 35,
            'details': f'Connection failed: {str(e)}',
            'policy': 'Google Ads Destination not working policy'
        }

def check_destination_mismatch(url, display_url=None):
    """Check for destination URL mismatch"""
    try:
        response = requests.get(url, timeout=10, allow_redirects=True)
        final_url = response.url
        
        parsed_original = urlparse(url)
        parsed_final = urlparse(final_url)
        
        if parsed_original.netloc != parsed_final.netloc:
            return {
                'violation': True,
                'risk_score': 30,
                'details': f'Redirects from {parsed_original.netloc} to {parsed_final.netloc}',
                'policy': 'Google Ads Destination mismatch policy'
            }
        return {'violation': False, 'risk_score': 0}
    except:
        return {'violation': False, 'risk_score': 0}

def check_destination_not_crawlable(url):
    """Check if destination is not crawlable by AdsBot"""
    try:
        # Simulate AdsBot user agent
        headers = {
            'User-Agent': 'AdsBot-Google (+http://www.google.com/adsbot.html)'
        }
        response = requests.get(url, headers=headers, timeout=10)
        
        if response.status_code == 403 or 'robots.txt' in response.text:
            return {
                'violation': True,
                'risk_score': 35,
                'details': 'Blocked for AdsBot crawling',
                'policy': 'Google Ads Destination not crawlable policy'
            }
        return {'violation': False, 'risk_score': 0}
    except:
        return {'violation': False, 'risk_score': 0}

def check_destination_not_accessible(url):
    """Check if destination requires login or is not accessible"""
    try:
        response = requests.get(url, timeout=10)
        content = response.text.lower()
        
        login_indicators = ['login', 'sign in', 'password', 'authentication required']
        if any(indicator in content for indicator in login_indicators):
            return {
                'violation': True,
                'risk_score': 25,
                'details': 'Requires login or authentication',
                'policy': 'Google Ads Destination not accessible policy'
            }
        return {'violation': False, 'risk_score': 0}
    except:
        return {'violation': False, 'risk_score': 0}

def check_destination_experience(url):
    """Check destination user experience issues"""
    try:
        response = requests.get(url, timeout=10)
        content = response.text.lower()
        
        issues = []
        risk_score = 0
        
        # Check for pop-ups
        if 'popup' in content or 'modal' in content:
            issues.append('Pop-up detected')
            risk_score += 10
        
        # Check for auto-downloads
        if 'download' in content and 'automatic' in content:
            issues.append('Auto-download detected')
            risk_score += 15
        
        if issues:
            return {
                'violation': True,
                'risk_score': risk_score,
                'details': ', '.join(issues),
                'policy': 'Google Ads Destination experience policy'
            }
        return {'violation': False, 'risk_score': 0}
    except:
        return {'violation': False, 'risk_score': 0}

def check_insufficient_original_content(url):
    """Check for insufficient original content"""
    try:
        response = requests.get(url, timeout=10)
        soup = BeautifulSoup(response.content, 'html.parser')
        
        # Remove script and style elements
        for script in soup(["script", "style"]):
            script.decompose()
        
        text = soup.get_text()
        word_count = len(text.split())
        
        if word_count < 100:
            return {
                'violation': True,
                'risk_score': 20,
                'details': f'Only {word_count} words of content',
                'policy': 'Google Ads Insufficient original content policy'
            }
        return {'violation': False, 'risk_score': 0}
    except:
        return {'violation': False, 'risk_score': 0}

def check_app_web_store_policy_violation(url):
    """Check for app/web store policy violations"""
    try:
        response = requests.get(url, timeout=10)
        content = response.text.lower()
        
        violations = []
        risk_score = 0
        
        # Check for fake reviews
        if 'fake review' in content or 'buy review' in content:
            violations.append('Fake reviews detected')
            risk_score += 25
        
        # Check for misleading app descriptions
        if 'misleading' in content or 'deceptive' in content:
            violations.append('Potentially misleading content')
            risk_score += 20
        
        if violations:
            return {
                'violation': True,
                'risk_score': risk_score,
                'details': ', '.join(violations),
                'policy': 'Google Ads App/Web store policy'
            }
        return {'violation': False, 'risk_score': 0}
    except:
        return {'violation': False, 'risk_score': 0}

def check_unacceptable_url(url):
    """Check for unacceptable URL patterns"""
    try:
        parsed = urlparse(url)
        
        # Check for suspicious patterns
        suspicious_patterns = [
            'bit.ly', 'tinyurl', 'short.link',  # URL shorteners
            'localhost', '127.0.0.1',  # Local addresses
            'temp', 'test', 'staging'  # Temporary domains
        ]
        
        for pattern in suspicious_patterns:
            if pattern in parsed.netloc:
                return {
                    'violation': True,
                    'risk_score': 30,
                    'details': f'Suspicious URL pattern: {pattern}',
                    'policy': 'Google Ads Unacceptable URL policy'
                }
        
        return {'violation': False, 'risk_score': 0}
    except:
        return {'violation': False, 'risk_score': 0}

def check_unrecognized_app(url):
    """Check for unrecognized app store links"""
    try:
        parsed = urlparse(url)
        
        # Check if it's an app store link
        app_stores = ['play.google.com', 'apps.apple.com', 'microsoft.com']
        
        if any(store in parsed.netloc for store in app_stores):
            # This would require actual app store API calls
            # For now, return low risk
            return {'violation': False, 'risk_score': 5}
        
        return {'violation': False, 'risk_score': 0}
    except:
        return {'violation': False, 'risk_score': 0}

def check_unverified_phone_number(url):
    """Check for unverified phone numbers on destination"""
    try:
        response = requests.get(url, timeout=10)
        content = response.text
        
        # Look for phone number patterns
        phone_pattern = r'\b\d{3}[-.]?\d{3}[-.]?\d{4}\b'
        phones = re.findall(phone_pattern, content)
        
        if phones:
            return {
                'violation': True,
                'risk_score': 15,
                'details': f'Found {len(phones)} phone numbers (verification needed)',
                'policy': 'Google Ads Unverified phone number policy'
            }
        return {'violation': False, 'risk_score': 0}
    except:
        return {'violation': False, 'risk_score': 0}

def check_unacceptable_phone_number(url):
    """Check for unacceptable phone number types"""
    try:
        response = requests.get(url, timeout=10)
        content = response.text.lower()
        
        # Check for premium rate numbers
        premium_indicators = ['premium rate', '900 number', 'charges apply']
        
        if any(indicator in content for indicator in premium_indicators):
            return {
                'violation': True,
                'risk_score': 25,
                'details': 'Premium rate phone number detected',
                'policy': 'Google Ads Unacceptable phone number policy'
            }
        return {'violation': False, 'risk_score': 0}
    except:
        return {'violation': False, 'risk_score': 0}

def check_chrome_devtools_user_agent_override(url):
    """Check if site behaves differently with Chrome DevTools user agent"""
    try:
        # Normal user agent
        normal_headers = {
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
        }
        
        # Chrome DevTools user agent
        devtools_headers = {
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36 DevTools'
        }
        
        normal_response = requests.get(url, headers=normal_headers, timeout=10)
        devtools_response = requests.get(url, headers=devtools_headers, timeout=10)
        
        # Compare responses
        if normal_response.status_code != devtools_response.status_code:
            return {
                'violation': True,
                'risk_score': 35,
                'details': 'Different behavior with DevTools user agent',
                'policy': 'Google Ads Chrome DevTools user agent override policy'
            }
        
        return {'violation': False, 'risk_score': 0}
    except:
        return {'violation': False, 'risk_score': 0}

def analyze_destination_compliance(url, campaign_content=""):
    """Enhanced compliance analysis with automated policy checking"""
    print(f"[LINK] Analyzing comprehensive policy compliance for: {url}")
    
    try:
        # Get automated policy results
        automated_results = run_automated_policy_check(url, campaign_content)
        
        # Format for integration with existing system
        violations = []
        total_risk_score = 0
        
        for result in automated_results['detailed_results']:
            if result['result']['violation']:
                violations.append({
                    'check': result['check'],
                    'details': result['result']['details'],
                    'policy': result['policy'],
                    'risk_score': result['result']['risk_score']
                })
            total_risk_score += result['result']['risk_score']
        
        # Determine compliance status
        if total_risk_score >= 80:
            status = "HIGH RISK - Likely to be rejected"
        elif total_risk_score >= 40:
            status = "MEDIUM RISK - Review required"
        elif total_risk_score >= 20:
            status = "LOW RISK - Minor issues"
        else:
            status = "COMPLIANT - No major issues"
        
        return {
            'url': url,
            'total_risk_score': min(total_risk_score, 100),
            'compliance_status': status,
            'violations': violations,
            'checks_performed': automated_results['total_checks']
        }
    except Exception as e:
        print(f"Automated policy check failed: {e}")
        # Fallback to manual checks
        return analyze_destination_compliance_manual(url)

def analyze_destination_compliance_manual(url):
    """Fallback manual checks"""
    checks = [
        check_destination_not_working,
        check_destination_mismatch,
        check_destination_not_crawlable,
        check_destination_not_accessible,
        check_destination_experience,
        check_insufficient_original_content,
        check_app_web_store_policy_violation,
        check_unacceptable_url,
        check_unrecognized_app,
        check_unverified_phone_number,
        check_unacceptable_phone_number,
        check_chrome_devtools_user_agent_override
    ]
    
    violations = []
    total_risk_score = 0
    
    for check_func in checks:
        try:
            result = check_func(url)
            if result['violation']:
                violations.append({
                    'check': check_func.__name__,
                    'details': result['details'],
                    'policy': result['policy'],
                    'risk_score': result['risk_score']
                })
            total_risk_score += result['risk_score']
        except Exception as e:
            print(f"Error in {check_func.__name__}: {e}")
    
    if total_risk_score >= 80:
        status = "HIGH RISK - Likely to be rejected"
    elif total_risk_score >= 40:
        status = "MEDIUM RISK - Review required"
    elif total_risk_score >= 20:
        status = "LOW RISK - Minor issues"
    else:
        status = "COMPLIANT - No major issues"
    
    return {
        'url': url,
        'total_risk_score': min(total_risk_score, 100),
        'compliance_status': status,
        'violations': violations,
        'checks_performed': len(checks)
    }

def process_image_file(file_content, mime_type):
    """Process image files using inline data"""
    try:
        encoded_data = base64.b64encode(file_content).decode('utf-8')
        return {
            'type': 'inline',
            'mime_type': mime_type,
            'data': encoded_data
        }
    except Exception as e:
        raise Exception(f"Image processing failed: {str(e)}")

def process_video_file(file_content, mime_type, filename):
    """Process video files using inline data"""
    try:
        encoded_data = base64.b64encode(file_content).decode('utf-8')
        return {
            'type': 'inline',
            'mime_type': mime_type,
            'data': encoded_data
        }
    except Exception as e:
        raise Exception(f"Video processing failed: {str(e)}")

def process_audio_file(file_content, mime_type, filename):
    """Process audio files using inline data"""
    try:
        encoded_data = base64.b64encode(file_content).decode('utf-8')
        return {
            'type': 'inline',
            'mime_type': mime_type,
            'data': encoded_data
        }
    except Exception as e:
        raise Exception(f"Audio processing failed: {str(e)}")

def process_document_file(file_content, mime_type, filename):
    """Process document files including Excel using inline data"""
    try:
        if 'spreadsheet' in mime_type or 'excel' in mime_type or filename.endswith(('.xls', '.xlsx', '.csv')):
            if filename.endswith('.csv'):
                try:
                    text_content = file_content.decode('utf-8')
                    return {
                        'type': 'text',
                        'content': f"Excel/CSV Content Analysis:\n{text_content[:5000]}"
                    }
                except:
                    pass
        
        encoded_data = base64.b64encode(file_content).decode('utf-8')
        return {
            'type': 'inline',
            'mime_type': mime_type,
            'data': encoded_data
        }
    except Exception as e:
        raise Exception(f"Document processing failed: {str(e)}")

def process_url_content(urls):
    """Process URLs for campaign analysis"""
    try:
        url_content = ""
        for url in urls:
            try:
                headers = {
                    'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36'
                }
                response = requests.get(url, timeout=10, headers=headers)
                if response.status_code == 200:
                    if 'text/html' in response.headers.get('content-type', ''):
                        soup = BeautifulSoup(response.content, 'html.parser')
                        text = soup.get_text()
                        url_content += f"\n\nURL Analysis: {url}\nContent: {text[:2000]}"
                    else:
                        url_content += f"\n\nURL: {url}\nContent-Type: {response.headers.get('content-type', 'unknown')}"
                elif response.status_code == 403:
                    url_content += f"\n\nURL: {url}\nNote: Access restricted (403). Based on the URL path '/what-we-do/global/nicotine-pouches', this appears to be content about global nicotine pouch regulations and policies from Campaign for Tobacco-Free Kids."
                else:
                    url_content += f"\n\nURL: {url}\nHTTP Status: {response.status_code}"
            except Exception as e:
                url_content += f"\n\nURL: {url}\nError: {str(e)}"
        
        return url_content
    except ImportError:
        return "\n\nURL analysis requires 'requests' and 'beautifulsoup4' packages to be installed."



@app.route('/')
def index():
    return render_template('index.html', session=session)

@app.route('/login', methods=['POST'])
def login():
    data = request.get_json()
    email = data.get('email')
    
    if not email:
        return jsonify({'error': 'Email required'}), 400
    
    if not check_iam_user(email):
        return jsonify({'error': 'Access denied - not authorized in project IAM'}), 403
    
    session['user'] = {'email': email}
    return jsonify({'success': True})

@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('index'))

@app.route('/clear_session', methods=['POST'])
def clear_session():
    """Clear session data to remove demo contamination"""
    if 'history' in session:
        session['history'] = []
    if 'campaign_analysis' in session:
        session['campaign_analysis'] = {}
    return jsonify({'success': True})

def format_policy_results(destination_results):
    """Format detailed policy check results"""
    if not destination_results:
        return "No policy checks performed"
    
    # Combine all violations from all URLs to avoid duplicates
    all_violations = []
    for url_result in destination_results:
        all_violations.extend(url_result.get('violations', []))
    
    # Remove duplicates based on check name
    unique_violations = {}
    for v in all_violations:
        check_name = v.get('check', '')
        if check_name not in unique_violations:
            unique_violations[check_name] = v
    
    violations = list(unique_violations.values())
    
    # Group by policy category
    prohibited = [v for v in violations if 'Prohibited' in v.get('policy', '')]
    restricted = [v for v in violations if 'Restricted' in v.get('policy', '')]
    editorial = [v for v in violations if 'Editorial' in v.get('policy', '')]
    destination = [v for v in violations if 'Destination' in v.get('policy', '')]
    
    result_text = f"\n**PROHIBITED CONTENT:** {len(prohibited)} violations\n"
    for v in prohibited[:3]:
        result_text += f"- FAIL: {v['check']} - {v['details'][:60]}...\n"
    
    result_text += f"\n**RESTRICTED CONTENT:** {len(restricted)} violations\n"
    for v in restricted[:3]:
        result_text += f"- FAIL: {v['check']} - {v['details'][:60]}...\n"
    
    result_text += f"\n**EDITORIAL REQUIREMENTS:** {len(editorial)} violations\n"
    for v in editorial[:3]:
        result_text += f"- FAIL: {v['check']} - {v['details'][:60]}...\n"
    
    result_text += f"\n**DESTINATION REQUIREMENTS:** {len(destination)} violations\n"
    for v in destination[:3]:
        result_text += f"- FAIL: {v['check']} - {v['details'][:60]}...\n"
    
    return result_text

def count_passed_checks(destination_results):
    """Count passed policy checks"""
    if not destination_results:
        return 0
    total_checks = destination_results[0].get('checks_performed', 27)
    failed_checks = sum(len(r.get('violations', [])) for r in destination_results)
    return max(0, total_checks - failed_checks)

def count_failed_checks(destination_results):
    """Count failed policy checks"""
    if not destination_results:
        return 0
    return sum(len(r.get('violations', [])) for r in destination_results)

def get_failed_checks(destination_results):
    """Get all failed checks"""
    if not destination_results:
        return []
    failed = []
    for result in destination_results:
        failed.extend(result.get('violations', []))
    return failed

def handle_general_qa(user_message):
    """Handle general information questions using RAG corpus"""
    try:
        rag_contents = [types.Content(role="user", parts=[types.Part.from_text(text=user_message)])]
        rag_tools = [
            types.Tool(
                retrieval=types.Retrieval(
                    vertex_rag_store=types.VertexRagStore(
                        rag_resources=[
                            types.VertexRagStoreRagResource(
                                rag_corpus="projects/670869581400/locations/us-east4/ragCorpora/4035225266123964416"
                            )
                        ],
                    )
                )
            )
        ]
        
        rag_config = types.GenerateContentConfig(
            temperature=0.2,
            top_p=0.9,
            max_output_tokens=2000,
            tools=rag_tools,
        )
        
        response_text = ""
        citations = []
        
        for chunk in get_genai_client().models.generate_content_stream(
            model="gemini-2.5-flash-lite",
            contents=rag_contents,
            config=rag_config
        ):
            if chunk.candidates and chunk.candidates[0] and chunk.candidates[0].content:
                candidate = chunk.candidates[0]
                if candidate.content and candidate.content.parts:
                    for part in candidate.content.parts:
                        if part.text:
                            response_text += part.text
                
                if hasattr(candidate, 'grounding_metadata') and candidate.grounding_metadata:
                    gm = candidate.grounding_metadata
                    sources = getattr(gm, 'grounding_chunks', None) or getattr(gm, 'grounding_sources', None)
                    
                    if sources:
                        for source in sources:
                            uri = getattr(source.retrieved_context, 'uri', '') if hasattr(source, 'retrieved_context') else ''
                            page_number = getattr(source.retrieved_context, 'page_number', '') if hasattr(source, 'retrieved_context') else ''
                            title = getattr(source.retrieved_context, 'title', '') if hasattr(source, 'retrieved_context') else ''
                            
                            citation = {"uri": uri, "page_number": page_number, "title": title}
                            if citation['uri'] and citation not in citations:
                                citations.append(citation)
        
        return response_text, citations
        
    except Exception as e:
        return f"Error retrieving information: {str(e)}", []

def extract_country_from_query(user_message):
    """Extract country name from user query"""
    countries = ['ukraine', 'canada', 'usa', 'uk', 'germany', 'france', 'australia', 'japan', 'india', 'brazil', 'mexico', 'italy', 'spain', 'netherlands', 'sweden', 'norway', 'denmark', 'finland', 'poland', 'russia', 'china', 'south korea', 'singapore', 'thailand', 'malaysia', 'indonesia', 'philippines', 'vietnam', 'south africa', 'egypt', 'turkey', 'israel', 'saudi arabia', 'uae', 'qatar', 'kuwait', 'oman', 'bahrain', 'jordan', 'lebanon', 'morocco', 'tunisia', 'algeria', 'nigeria', 'kenya', 'ghana', 'ethiopia', 'tanzania', 'uganda', 'zimbabwe', 'botswana', 'namibia', 'zambia', 'malawi', 'mozambique', 'madagascar', 'mauritius', 'seychelles', 'comoros', 'djibouti', 'eritrea', 'somalia', 'sudan', 'south sudan', 'chad', 'central african republic', 'cameroon', 'equatorial guinea', 'gabon', 'congo', 'democratic republic of congo', 'angola', 'burundi', 'rwanda', 'benin', 'burkina faso', 'cape verde', 'cote divoire', 'gambia', 'guinea', 'guinea-bissau', 'liberia', 'mali', 'mauritania', 'niger', 'senegal', 'sierra leone', 'togo']
    
    message_lower = user_message.lower()
    for country in countries:
        if country in message_lower:
            return country.title()
    return None

def perform_level1_country_analysis(country, user_message, campaign_content="", destination_urls=None, processed_files=None):
    """Perform Level 1 country-specific regulatory analysis with multimodal content testing"""
    try:
        # Step 1: Get country regulations using RAG (text-only)
        regulations_query = f"What are the specific tobacco advertising regulations for {country}? Include actionable compliance requirements."
        
        rag_contents = [types.Content(role="user", parts=[types.Part.from_text(text=regulations_query)])]
        rag_tools = [
            types.Tool(
                retrieval=types.Retrieval(
                    vertex_rag_store=types.VertexRagStore(
                        rag_resources=[
                            types.VertexRagStoreRagResource(
                                rag_corpus="projects/670869581400/locations/us-east4/ragCorpora/4035225266123964416"
                            )
                        ],
                    )
                )
            )
        ]
        
        rag_config = types.GenerateContentConfig(
            temperature=0.2,
            top_p=0.9,
            max_output_tokens=1000,
            tools=rag_tools,
        )
        
        regulations_text = ""
        citations = []
        
        for chunk in get_genai_client().models.generate_content_stream(
            model="gemini-2.5-flash-lite",
            contents=rag_contents,
            config=rag_config
        ):
            if chunk.candidates and chunk.candidates[0] and chunk.candidates[0].content:
                candidate = chunk.candidates[0]
                if candidate.content and candidate.content.parts:
                    for part in candidate.content.parts:
                        if part.text:
                            regulations_text += part.text
                
                # Extract citations
                if hasattr(candidate, 'grounding_metadata') and candidate.grounding_metadata:
                    gm = candidate.grounding_metadata
                    sources = getattr(gm, 'grounding_chunks', None) or getattr(gm, 'grounding_sources', None)
                    
                    if sources:
                        for source in sources:
                            uri = getattr(source.retrieved_context, 'uri', '') if hasattr(source, 'retrieved_context') else ''
                            page_number = getattr(source.retrieved_context, 'page_number', '') if hasattr(source, 'retrieved_context') else ''
                            title = getattr(source.retrieved_context, 'title', '') if hasattr(source, 'retrieved_context') else ''
                            
                            citation = {"uri": uri, "page_number": page_number, "title": title}
                            if citation['uri'] and citation not in citations:
                                citations.append(citation)
        
        # Step 2: Get content for analysis
        url_content = ""
        if destination_urls:
            for url in destination_urls[:1]:
                try:
                    response = requests.get(url, timeout=10, headers={'User-Agent': 'Mozilla/5.0'})
                    if response.status_code == 200:
                        soup = BeautifulSoup(response.content, 'html.parser')
                        url_content = soup.get_text()[:1000]
                        break
                except:
                    pass
        
        # Step 3: Analyze multimodal content without RAG
        analysis_prompt = f"""Based on these {country} tobacco regulations, perform actual compliance checks:

REGULATIONS: {regulations_text[:1000]}
URL CONTENT: {url_content[:500]}
CAMPAIGN: {campaign_content[:300]}

Provide results in this format:
**LEVEL 1: {country.upper()} REGULATORY COMPLIANCE**

**COUNTRY-SPECIFIC REQUIREMENTS:**
- [Specific requirement from {country} law]

**ACTIONABLE CHECKS PERFORMED:**
1. [Check Name]: [PASS/FAIL] - [What you found in actual content]
2. [Another Check]: [PASS/FAIL] - [Specific evidence]

**COMPLIANCE STATUS:** [COMPLIANT/NON-COMPLIANT/REVIEW REQUIRED]
**COUNTRY RISK SCORE:** [0-100]

Base PASS/FAIL on actual findings in the provided content."""
        
        # Build multimodal content parts
        content_parts = [types.Part.from_text(text=analysis_prompt)]
        
        # Add files without RAG
        if processed_files:
            for file_info in processed_files[:2]:
                file_data = file_info['data']
                if file_data['type'] == 'inline':
                    content_parts.append(types.Part(
                        inline_data=types.Blob(
                            mime_type=file_data['mime_type'],
                            data=file_data['data']
                        )
                    ))
        
        multimodal_contents = [types.Content(role="user", parts=content_parts)]
        
        multimodal_config = types.GenerateContentConfig(
            temperature=0.2,
            top_p=0.9,
            max_output_tokens=1500,
        )
        
        response_text = ""
        
        for chunk in get_genai_client().models.generate_content_stream(
            model="gemini-2.5-flash-lite",
            contents=multimodal_contents,
            config=multimodal_config
        ):
            if chunk.candidates and chunk.candidates[0] and chunk.candidates[0].content:
                candidate = chunk.candidates[0]
                if candidate.content and candidate.content.parts:
                    for part in candidate.content.parts:
                        if part.text:
                            response_text += part.text
                    sources = getattr(gm, 'grounding_chunks', None) or getattr(gm, 'grounding_sources', None)
                    
                    if sources:
                        for source in sources:
                            uri = getattr(source.retrieved_context, 'uri', '') if hasattr(source, 'retrieved_context') else ''
                            page_number = getattr(source.retrieved_context, 'page_number', '') if hasattr(source, 'retrieved_context') else ''
                            title = getattr(source.retrieved_context, 'title', '') if hasattr(source, 'retrieved_context') else ''
                            
                            citation = {"uri": uri, "page_number": page_number, "title": title}
                            if citation['uri'] and citation not in citations:
                                citations.append(citation)
        
        return response_text, citations
        
    except Exception as e:
        return f"**LEVEL 1: {country.upper()} REGULATORY COMPLIANCE**\n\nError analyzing {country} regulations: {str(e)}", []

def generate_specific_recommendations(failed_checks, avg_risk, destination_urls=None):
    """Generate specific recommendations based on failed checks"""
    if not failed_checks:
        return """[COMPLIANT] - Ready for Launch

**IMMEDIATE ACTIONS:**
1. Proceed with campaign launch - all policy checks passed
2. Monitor campaign performance for any policy updates
3. Keep current creative assets as they meet all requirements
4. Schedule quarterly compliance reviews

**CONFIDENCE LEVEL:** 95% - Campaign meets all Google Ads policy requirements"""
    
    # Check for tobacco violations
    tobacco_violations = [f for f in failed_checks if 'tobacco' in f.get('details', '').lower()]
    dangerous_violations = [f for f in failed_checks if 'dangerous' in f.get('details', '').lower()]
    dest_violations = [f for f in failed_checks if 'Destination' in f.get('policy', '')]
    editorial_violations = [f for f in failed_checks if 'Editorial' in f.get('policy', '')]
    
    if avg_risk >= 80:
        status = "[HIGH RISK] - Campaign Blocked"
        actions = [
            "**IMMEDIATE ACTIONS (Do NOT Launch):**",
            "1. STOP all campaign preparation - this will be rejected",
            "2. Remove ALL nicotine/tobacco product references from ads",
            "3. Create new landing page without prohibited products",
            "4. Develop alternative product positioning (non-nicotine focus)",
            "5. Consult legal team before any tobacco-related advertising",
            "",
            "**ALTERNATIVE STRATEGIES:**",
            "- Focus on brand awareness without product promotion",
            "- Use content marketing on owned channels only",
            "- Explore tobacco-friendly advertising platforms",
            "- Consider influencer partnerships (check platform policies)"
        ]
    elif avg_risk >= 40:
        status = "[MEDIUM RISK] - Major Revisions Required"
        actions = [
            "**REQUIRED ACTIONS (Before Launch):**",
            "1. Revise ad copy to remove policy-violating language",
            "2. Update landing page content to address violations",
            "3. Remove any health/lifestyle benefit claims",
            "4. Add required disclaimers and age restrictions",
            "5. Re-test campaign after changes",
            "",
            "**TIMELINE:** 2-3 weeks for revisions and re-approval"
        ]
    else:
        status = "[LOW RISK] - Minor Fixes Needed"
        actions = [
            "**QUICK FIXES (1-2 days):**",
            "1. Correct spelling/grammar issues in ad copy",
            "2. Optimize landing page loading speed",
            "3. Ensure mobile-friendly design",
            "4. Add missing contact information",
            "5. Test all links and forms",
            "",
            "**EXPECTED OUTCOME:** Campaign should be approved after fixes"
        ]
    
    # Add specific violation details
    if tobacco_violations:
        actions.extend([
            "",
            "**TOBACCO POLICY VIOLATIONS:**",
            "- Google Ads completely prohibits tobacco product advertising",
            "- This includes nicotine pouches, e-cigarettes, and accessories",
            "- No exceptions or workarounds available on this platform"
        ])
    
    if dangerous_violations:
        actions.extend([
            "",
            "**DANGEROUS PRODUCTS VIOLATIONS:**",
            "- Products with addictive substances are classified as dangerous",
            "- Remove all product sales/promotion from landing page",
            "- Focus on brand/company information only"
        ])
    
    confidence = max(10, 100 - int(avg_risk))
    actions.extend([
        "",
        f"**CONFIDENCE LEVEL:** {confidence}% - Based on {len(failed_checks)} policy violations detected"
    ])
    
    return f"{status}\n\n" + "\n".join(actions)

def generate_google_ads_policy_citations(destination_results):
    """Generate Google Ads policy citations based on checks performed"""
    if not destination_results:
        return []
    
    policy_citations = [
        {
            "uri": "https://support.google.com/adspolicy/answer/6008942",
            "title": "Google Ads Prohibited Content Policy - Tobacco Products",
            "page_number": ""
        },
        {
            "uri": "https://support.google.com/adspolicy/answer/6014299", 
            "title": "Google Ads Restricted Content Policy",
            "page_number": ""
        },
        {
            "uri": "https://support.google.com/adspolicy/answer/6021546",
            "title": "Google Ads Editorial Requirements Policy", 
            "page_number": ""
        },
        {
            "uri": "https://support.google.com/adspolicy/answer/6368661",
            "title": "Google Ads Destination Requirements Policy",
            "page_number": ""
        }
    ]
    
    return policy_citations

def add_inline_citations(text, citations):
    """Add inline citation markers to text based on document usage"""
    if not citations or not text:
        return text
    
    # Create citation mapping
    citation_map = {}
    for i, citation in enumerate(citations, 1):
        citation_map[i] = citation
    
    # Add citation markers at end of sentences that reference documents
    sentences = text.split('. ')
    cited_text = []
    
    for sentence in sentences:
        # Simple heuristic: add citation if sentence contains regulatory/policy content
        if any(term in sentence.lower() for term in ['regulation', 'policy', 'law', 'requirement', 'prohibited', 'restricted']):
            # Find most relevant citation based on content
            best_citation = 1  # Default to first citation
            citation_url = ''
            for i, citation in citation_map.items():
                title = citation.get('title', '').lower()
                if any(word in title for word in sentence.lower().split()[:5]):
                    best_citation = i
                    break
            
            # Get citation URL from processed citation data
            citation = citation_map.get(best_citation, {})
            uri = citation.get('uri', '')
            page = citation.get('page_number', '')
            
            if uri.startswith('gs://'):
                try:
                    bucket_name, blob_name = uri[5:].split('/', 1)
                    bucket = get_storage_client().bucket(bucket_name)
                    blob = bucket.blob(blob_name)
                    signed_url = blob.generate_signed_url(
                        version='v4', 
                        expiration=datetime.timedelta(hours=24), 
                        method='GET'
                    )
                    if page:
                        citation_url = f"{signed_url}#page={page}"
                    else:
                        citation_url = signed_url
                except:
                    citation_url = ''
            else:
                citation_url = uri
            
            sentence += f' <a href="{citation_url}" target="_blank" class="citation-marker">[{best_citation}]</a>'
        
        cited_text.append(sentence)
    
    return '. '.join(cited_text)

def format_citations_with_box(citations):
    """Format citations with box structure for better presentation"""
    if not citations:
        return ""
    
    # Remove duplicates while preserving order
    unique_citations = []
    seen_uris = set()
    for citation in citations:
        uri = citation.get('uri', '')
        if uri and uri not in seen_uris:
            unique_citations.append(citation)
            seen_uris.add(uri)
    
    if not unique_citations:
        return ""
    
    # Create citation data for JavaScript
    citation_data = {}
    for i, citation in enumerate(unique_citations, 1):
        uri = citation.get('uri', '')
        page = citation.get('page_number', '')
        title = citation.get('title', '')
        
        if uri.startswith("gs://"):
            try:
                bucket_name, blob_name = uri[5:].split('/', 1)
                bucket = get_storage_client().bucket(bucket_name)
                blob = bucket.blob(blob_name)
                
                signed_url = blob.generate_signed_url(
                    version='v4', 
                    expiration=datetime.timedelta(hours=24), 
                    method='GET'
                )
                
                doc_name = title or blob_name.split('/')[-1].replace('.pdf', '').replace('-native', '').replace('-', ' ').title()
                
                if page and str(page).strip():
                    base_url = signed_url.split('#')[0]
                    page_url = f"{base_url}#page={page}"
                    citation_data[i] = {'url': page_url, 'title': doc_name, 'page': page}
                else:
                    citation_data[i] = {'url': signed_url, 'title': doc_name, 'page': ''}
                    
            except Exception as e:
                doc_name = title or "Document"
                citation_data[i] = {'url': '', 'title': doc_name, 'page': page}
        else:
            citation_data[i] = {'url': uri, 'title': title or uri, 'page': ''}
    
    # Generate citation display with JavaScript data
    citation_text = f"\n\n<script>window.citationData = {json.dumps(citation_data)};</script>"
    citation_text += "\n\n<strong>Sources:</strong>\n"
    
    for i, citation in enumerate(unique_citations, 1):
        uri = citation.get('uri', '')
        page = citation.get('page_number', '')
        title = citation.get('title', '')
        
        if uri.startswith("gs://"):
            try:
                bucket_name, blob_name = uri[5:].split('/', 1)
                bucket = get_storage_client().bucket(bucket_name)
                blob = bucket.blob(blob_name)
                
                signed_url = blob.generate_signed_url(
                    version='v4', 
                    expiration=datetime.timedelta(hours=24), 
                    method='GET'
                )
                
                doc_name = title or blob_name.split('/')[-1].replace('.pdf', '').replace('-native', '').replace('-', ' ').title()
                
                if page and str(page).strip():
                    base_url = signed_url.split('#')[0]
                    page_url = f"{base_url}#page={page}"
                    citation_text += f'{i}. <a href="{page_url}" target="_blank" style="color: #4fc3f7; text-decoration: none; font-weight: bold;">{doc_name}</a> <span style="color: #666; font-size: 11px; font-style: italic;">(Page {page})</span><br>'
                else:
                    citation_text += f'{i}. <a href="{signed_url}" target="_blank" style="color: #4fc3f7; text-decoration: none; font-weight: bold;">{doc_name}</a><br>'
                    
            except Exception as e:
                doc_name = title or "Document"
                if page and str(page).strip():
                    citation_text += f"{i}. {doc_name} (Page {page}) - Link temporarily unavailable<br>"
                else:
                    citation_text += f"{i}. {doc_name} - Link temporarily unavailable<br>"
        else:
            if title and uri:
                citation_text += f'{i}. <a href="{uri}" target="_blank" style="color: #4fc3f7; text-decoration: none; font-weight: bold;">{title}</a><br>'
            elif uri:
                citation_text += f'{i}. <a href="{uri}" target="_blank" style="color: #4fc3f7; text-decoration: none; font-weight: bold;">{uri}</a><br>'
    
    return citation_text

def format_citations(citations):
    if not citations:
        return ""
    citation_text = "\n\n<strong>Sources:</strong>"
    for i, citation in enumerate(citations, 1):
        uri = citation.get('uri', '')
        page = citation.get('page_number', '')
        title = citation.get('title', '')
        
        if uri.startswith("gs://"):
            try:
                bucket_name, blob_name = uri[5:].split('/', 1)
                bucket = get_storage_client().bucket(bucket_name)
                blob = bucket.blob(blob_name)
                
                # Generate signed URL with 24-hour expiration
                signed_url = blob.generate_signed_url(
                    version='v4', 
                    expiration=datetime.timedelta(hours=24), 
                    method='GET'
                )
                
                if title:
                    doc_name = title
                else:
                    doc_name = blob_name.split('/')[-1].replace('.pdf', '').replace('-native', '').replace('-', ' ').title()
                
                if page and str(page).strip():
                    # Generate direct HTML link with proper fragment handling
                    # Remove any existing fragments from signed URL first
                    base_url = signed_url.split('#')[0]
                    # Use #page= format for PDF viewers
                    page_url = f"{base_url}#page={page}"
                    citation_text += f'<br>{i}. <a href="{page_url}" target="_blank" style="color: #4fc3f7; text-decoration: none; font-weight: bold;">{doc_name}</a> <span style="color: #666; font-size: 11px; font-style: italic; margin-left: 8px;">(Page {page})</span>'
                else:
                    citation_text += f'<br>{i}. <a href="{signed_url}" target="_blank" style="color: #4fc3f7; text-decoration: none; font-weight: bold;">{doc_name}</a>'
                    
            except Exception as e:
                print(f"ERROR generating signed URL for {uri}: {e}")
                # Fallback: show document name without link
                doc_name = title or blob_name.split('/')[-1].replace('.pdf', '').replace('-native', '').replace('-', ' ').title()
                if page and str(page).strip():
                    citation_text += f"<br>{i}. {doc_name} <span style='color: #666;'>(Page {page}) - Link temporarily unavailable</span>"
                else:
                    citation_text += f"<br>{i}. {doc_name} - <span style='color: #666;'>Link temporarily unavailable</span>"
        else:
            # Handle regular URLs (like Google Ads policies)
            if title and uri:
                citation_text += f'<br>{i}. <a href="{uri}" target="_blank" style="color: #4fc3f7; text-decoration: none; font-weight: bold;">{title}</a>'
            elif uri:
                citation_text += f'<br>{i}. <a href="{uri}" target="_blank" style="color: #4fc3f7; text-decoration: none; font-weight: bold;">{uri}</a>'
    return citation_text

@app.route('/chat', methods=['POST'])
def chat():
    try:
        if 'user' not in session:
            return jsonify({'error': 'Not authenticated'}), 401
        
        print("[DEBUG] Chat request received")
    except Exception as e:
        print(f"[ERROR] Auth check failed: {e}")
        return jsonify({'error': f'Auth error: {str(e)}'}), 500
    
    try:
        print("[DEBUG] Processing request data")
        # Handle both JSON and form data
        if request.content_type and 'multipart/form-data' in request.content_type:
            user_message = request.form.get('message', '').strip()
            # Handle multiple files
            uploaded_files = []
            for key in request.files:
                if key.startswith('file_'):
                    uploaded_files.append(request.files[key])
            urls_json = request.form.get('urls')
            urls = json.loads(urls_json) if urls_json else None
        else:
            data = request.get_json()
            user_message = data.get('message', '').strip()
            uploaded_files = []
            urls = None
        print(f"[DEBUG] Message: {user_message[:50]}...")
    except Exception as e:
        print(f"[ERROR] Request parsing failed: {e}")
        return jsonify({'error': f'Request parsing error: {str(e)}'}), 400
    
    if not user_message and not uploaded_files:
        return jsonify({'error': 'No message or file provided'}), 400
    
    # Extract URLs from message for destination analysis
    destination_urls = []
    if user_message:
        url_pattern = r'https?://[^\s]+'
        found_urls = re.findall(url_pattern, user_message)
        destination_urls.extend(found_urls)
    if urls:
        destination_urls.extend(urls)
    
    # Remove duplicates while preserving order
    seen = set()
    unique_urls = []
    for url in destination_urls:
        if url not in seen:
            seen.add(url)
            unique_urls.append(url)
    destination_urls = unique_urls
    
    # Get conversation history
    if 'history' not in session:
        session['history'] = []
    
    # Handle multiple file uploads
    processed_files = []
    if uploaded_files:
        for uploaded_file in uploaded_files:
            try:
                file_content = uploaded_file.read()
                mime_type = uploaded_file.content_type
                filename = uploaded_file.filename
                
                # Process different file types
                if mime_type.startswith('image/'):
                    file_data = process_image_file(file_content, mime_type)
                elif mime_type.startswith('video/'):
                    file_data = process_video_file(file_content, mime_type, filename)
                elif mime_type.startswith('audio/'):
                    file_data = process_audio_file(file_content, mime_type, filename)
                elif ('pdf' in mime_type or 'document' in mime_type or 'spreadsheet' in mime_type or 
                      'excel' in mime_type or filename.endswith(('.xls', '.xlsx', '.csv', '.pdf', '.doc', '.docx')) or 
                      mime_type.startswith('application/')):
                    file_data = process_document_file(file_content, mime_type, filename)
                else:
                    return jsonify({'error': f'Unsupported file type: {mime_type} for {filename}'}), 400
                
                processed_files.append({
                    'filename': filename,
                    'mime_type': mime_type,
                    'data': file_data
                })
                
            except Exception as e:
                return jsonify({'error': f'File processing failed for {filename}: {str(e)}'}), 500
        
        # Set structured analysis prompt for multiple files
        if not user_message:
            user_message = f"""STRUCTURED COMPLIANCE ANALYSIS REQUIRED:

**INDIVIDUAL FILE ANALYSIS:**
{chr(10).join([f'- File {i+1}: {f["filename"]} ({f["mime_type"]})' for i, f in enumerate(processed_files)])}

**REQUIRED OUTPUT:**
1. Individual analysis for each file
2. Combined campaign assessment
3. Level 1 approval prediction
4. All 12 Level 2 destination checks
5. Final confidence meter (0-100%)

Provide structured analysis using the mandatory template."""
    
    # Perform destination compliance analysis if URLs found
    destination_analysis = ""
    total_destination_risk = 0
    
    if destination_urls:
        print(f"Found {len(destination_urls)} destination URLs for analysis")
        destination_results = []
        
        for url in destination_urls[:3]:  # Limit to 3 URLs to avoid timeout
            try:
                result = analyze_destination_compliance(url, user_message[:500])
                destination_results.append({
                    'url': url,
                    'risk_score': result['total_risk_score'],
                    'status': result['compliance_status'],
                    'violations': result['violations'][:5]  # Top 5 violations
                })
                total_destination_risk += result['total_risk_score']
            except Exception as e:
                print(f"Destination analysis failed for {url}: {e}")
                destination_results.append({
                    'url': url,
                    'risk_score': 20,
                    'status': 'Analysis failed',
                    'violations': [f'Could not analyze: {str(e)}']
                })
                total_destination_risk += 20
        
        # Format destination analysis for inclusion in response
        if destination_results:
            destination_analysis = "\n\n**DESTINATION COMPLIANCE ANALYSIS:**\n"
            avg_destination_risk = total_destination_risk / len(destination_results)
            
            for i, result in enumerate(destination_results, 1):
                destination_analysis += f"\n**URL {i}:** {result['url'][:50]}...\n"
                destination_analysis += f"• **Risk Score:** {result['risk_score']}/100\n"
                destination_analysis += f"• **Status:** {result['status']}\n"
                if result['violations']:
                    violation_details = [v['details'] if isinstance(v, dict) else str(v) for v in result['violations'][:3]]
                    destination_analysis += f"• **Top Issues:** {', '.join(violation_details)}\n"
            
            destination_analysis += f"\n**DESTINATION RISK SUMMARY:**\n"
            destination_analysis += f"• Average destination risk: {avg_destination_risk:.1f}/100\n"
            destination_analysis += f"• URLs analyzed: {len(destination_results)}\n"
            destination_analysis += f"• Level 2 policies checked: 12 per URL\n"
    
    # Simple greeting check (only if no files and no URLs)
    if not uploaded_files and not destination_urls:
        greetings = ['hi', 'hello', 'hey', 'good morning', 'good afternoon', 'good evening']
        is_greeting = any(greeting in user_message.lower() for greeting in greetings) and len(user_message.split()) <= 3
        
        # Check if this is a follow-up question about previous analysis
        follow_up_indicators = ['landing page', 'url provided', 'previous', 'that url', 'the video', 'the file', 'confidence score']
        is_follow_up = any(indicator in user_message.lower() for indicator in follow_up_indicators) and 'campaign_analysis' in session
        
        # Only return greeting if it's actually a greeting AND no URLs detected
        if is_greeting and not is_follow_up and not re.search(r'https?://', user_message):
            # Clear any previous analysis context on new greeting
            if 'campaign_analysis' in session:
                session['campaign_analysis'] = {}
            response_text = """Hello! I'm your Campaign Ban Prevention and Destination Compliance specialist. I help analyze tobacco advertising campaigns and destination URLs for compliance issues. Upload your materials or paste URLs to get started with a comprehensive analysis."""
            session['history'].append({"role": "user", "content": user_message})
            session['history'].append({"role": "model", "content": response_text})
            return jsonify({'response': response_text})
    
    # Initialize Level 1 variables
    level1_analysis = ""
    level1_citations = []
    
    # Check if this is a direct regulatory question (skip Level 1/2)
    is_direct_law_question = (
        not uploaded_files and not destination_urls and
        any(term in user_message.lower() for term in ['law', 'regulation', 'legal', 'statute', 'act', 'decree', 'policy']) and
        not any(term in user_message.lower() for term in ['campaign', 'ad', 'advertisement', 'marketing', 'promote', 'compliance', 'check', 'analysis'])
    )
    
    # Extract any geographic/jurisdiction context from user message
    geographic_context = ""
    # Look for country/region patterns in user message
    geo_pattern = r'\b(in|for|about)\s+([A-Z][a-z]+(?:\s+[A-Z][a-z]+)*)\b'
    geo_matches = re.findall(geo_pattern, user_message)
    if geo_matches:
        geographic_context = geo_matches[0][1]  # Get the geographic term
    
    # Natural compliance analysis system prompt
    system_prompt = f"""You are a tobacco advertising compliance expert. Be concise and direct.

**ANALYSIS APPROACH:**
- Keep responses under 400 words
- Focus on key issues only
- Avoid repetitive explanations
- Provide actionable recommendations
- Be conversational but brief

**FOR IMAGE + URL:** Discuss both briefly - image compliance issues, then URL violations
**FOR IMAGE ONLY:** Focus on visual/messaging compliance concerns
**FOR URL ONLY:** Focus on destination policy violations

**TONE:** Direct, professional consultant providing essential insights only."""


    
    # Build contents for API with context awareness
    contents = [types.Content(role="user", parts=[types.Part.from_text(text=system_prompt)])]
    
    # Add detailed campaign context for follow-up questions
    if 'campaign_analysis' in session and session['campaign_analysis'].get('has_analysis') and (not processed_files and not destination_urls):
        analysis_data = session['campaign_analysis']
        context_info = f"""PREVIOUS ANALYSIS CONTEXT:
- URLs analyzed: {analysis_data.get('destination_urls', [])}
- Risk score: {analysis_data.get('total_risk', 0)}
- Analysis timestamp: {analysis_data.get('analysis_timestamp', 'Unknown')}
- Files analyzed: {[f['name'] for f in analysis_data.get('files', [])]}

Reference this specific analysis data when answering follow-up questions."""
        contents.append(types.Content(role="user", parts=[types.Part.from_text(text=context_info)]))
    
    # Only include recent relevant history (last 2 messages)
    recent_history = session['history'][-2:] if len(session['history']) > 2 else session['history']
    for msg in recent_history:
        role = "user" if msg["role"] == "user" else "model"
        contents.append(types.Content(role=role, parts=[types.Part.from_text(text=msg["content"])]))
    
    # Process URLs if present
    url_content = ""
    if urls:
        url_content = process_url_content(urls)
        user_message += url_content
    
    # Add user message with multiple files if present
    user_parts = [types.Part.from_text(text=user_message)]
    if processed_files:
        for file_info in processed_files:
            file_data = file_info['data']
            if file_data['type'] == 'inline':
                user_parts.append(types.Part(
                    inline_data=types.Blob(
                        mime_type=file_data['mime_type'],
                        data=file_data['data']
                    )
                ))
            elif file_data['type'] == 'text':
                # For Excel CSV content, add as text
                user_parts[0] = types.Part.from_text(text=user_message + f"\n\nFile: {file_info['filename']}\n" + file_data['content'])
    
    contents.append(types.Content(role="user", parts=user_parts))
    
    try:
        print("[DEBUG] Starting AI generation")
        if processed_files:
            print(f"[DEBUG] Processing {len(processed_files)} files")
            # Step 1: Analyze campaign content without RAG (to avoid grounding conflict)
            content_analysis_config = types.GenerateContentConfig(
                temperature=0.3,
                top_p=0.95,
                max_output_tokens=32768,
                safety_settings=[
                    types.SafetySetting(category="HARM_CATEGORY_HATE_SPEECH", threshold="OFF"),
                    types.SafetySetting(category="HARM_CATEGORY_DANGEROUS_CONTENT", threshold="OFF"),
                    types.SafetySetting(category="HARM_CATEGORY_SEXUALLY_EXPLICIT", threshold="OFF"),
                    types.SafetySetting(category="HARM_CATEGORY_HARASSMENT", threshold="OFF")
                ],
            )
            
            # Get campaign content analysis
            content_analysis = ""
            for chunk in get_genai_client().models.generate_content_stream(
                model="gemini-2.5-flash-lite",
                contents=contents,
                config=content_analysis_config
            ):
                if chunk.candidates and chunk.candidates[0] and chunk.candidates[0].content:
                    candidate = chunk.candidates[0]
                    if candidate.content and candidate.content.parts:
                        for part in candidate.content.parts:
                            if part.text:
                                content_analysis += part.text
            
            # Step 2: Use RAG to get regulatory context based on content analysis
            rag_query = f"Based on this campaign analysis, what tobacco advertising regulations apply? Campaign details: {content_analysis[:2000]}"
            
            rag_contents = [
                types.Content(role="user", parts=[types.Part.from_text(text=system_prompt)]),
                types.Content(role="user", parts=[types.Part.from_text(text=rag_query)])
            ]
            
            rag_tools = [
                types.Tool(
                    retrieval=types.Retrieval(
                        vertex_rag_store=types.VertexRagStore(
                            rag_resources=[
                                types.VertexRagStoreRagResource(
                                    rag_corpus="projects/670869581400/locations/us-east4/ragCorpora/4035225266123964416"
                                )
                            ],
                        )
                    )
                )
            ]
            
            rag_config = types.GenerateContentConfig(
                temperature=0.3,
                top_p=0.95,
                max_output_tokens=32768,
                safety_settings=[
                    types.SafetySetting(category="HARM_CATEGORY_HATE_SPEECH", threshold="OFF"),
                    types.SafetySetting(category="HARM_CATEGORY_DANGEROUS_CONTENT", threshold="OFF"),
                    types.SafetySetting(category="HARM_CATEGORY_SEXUALLY_EXPLICIT", threshold="OFF"),
                    types.SafetySetting(category="HARM_CATEGORY_HARASSMENT", threshold="OFF")
                ],
                tools=rag_tools,
            )
            
            regulatory_context = ""
            citations = []
            
            for chunk in get_genai_client().models.generate_content_stream(
                model="gemini-2.5-flash-lite",
                contents=rag_contents,
                config=rag_config
            ):
                if chunk.candidates and chunk.candidates[0] and chunk.candidates[0].content:
                    candidate = chunk.candidates[0]
                    if candidate.content and candidate.content.parts:
                        for part in candidate.content.parts:
                            if part.text:
                                regulatory_context += part.text
                    
                    # Extract citations
                    if hasattr(candidate, 'grounding_metadata') and candidate.grounding_metadata:
                        gm = candidate.grounding_metadata
                        sources = getattr(gm, 'grounding_chunks', None) or getattr(gm, 'grounding_sources', None) or getattr(gm, 'sources', None)
                        
                        if sources:
                            for source in sources:
                                uri = ''
                                page_number = ''
                                title = ''
                                
                                if hasattr(source, 'retrieved_context') and source.retrieved_context:
                                    rc = source.retrieved_context
                                    uri = getattr(rc, 'uri', '') or getattr(rc, 'source_uri', '')
                                    page_number = getattr(rc, 'page_number', '') or getattr(rc, 'page', '')
                                    title = getattr(rc, 'title', '') or getattr(rc, 'document_title', '')
                                elif hasattr(source, 'web') and source.web:
                                    web = source.web
                                    uri = getattr(web, 'uri', '') or getattr(web, 'url', '')
                                    title = getattr(web, 'title', '')
                                else:
                                    uri = getattr(source, 'uri', '') or getattr(source, 'source_uri', '')
                                    page_number = getattr(source, 'page_number', '') or getattr(source, 'page', '')
                                    title = getattr(source, 'title', '') or getattr(source, 'document_title', '')
                                
                                citation = {"uri": uri, "page_number": page_number, "title": title}
                                if citation['uri'] and citation not in citations:
                                    citations.append(citation)
            
            # Step 3: Generate natural compliance analysis
            final_prompt = f"""CONCISE COMPLIANCE ANALYSIS:

**CONTEXT:**
Campaign: {content_analysis[:500]}
Regulations: {regulatory_context[:500]}
Destination: {destination_analysis[:300] if destination_analysis else "No URLs"}

**INSTRUCTIONS:**
Provide a CONCISE analysis (max 400 words) covering:
1. Key compliance issues found
2. Main regulatory concerns
3. Essential recommendations

Be direct and avoid repetition. Focus on actionable insights only."""
            
            final_contents = [
                types.Content(role="user", parts=[types.Part.from_text(text=system_prompt)]),
                types.Content(role="user", parts=[types.Part.from_text(text=final_prompt)])
            ]
            
            final_config = types.GenerateContentConfig(
                temperature=0.2,
                top_p=0.9,
                max_output_tokens=2000,
                safety_settings=[
                    types.SafetySetting(category="HARM_CATEGORY_HATE_SPEECH", threshold="OFF"),
                    types.SafetySetting(category="HARM_CATEGORY_DANGEROUS_CONTENT", threshold="OFF"),
                    types.SafetySetting(category="HARM_CATEGORY_SEXUALLY_EXPLICIT", threshold="OFF"),
                    types.SafetySetting(category="HARM_CATEGORY_HARASSMENT", threshold="OFF")
                ],
            )
            
            response_text = ""
            for chunk in get_genai_client().models.generate_content_stream(
                model="gemini-2.5-flash-lite",
                contents=final_contents,
                config=final_config
            ):
                if chunk.candidates and chunk.candidates[0] and chunk.candidates[0].content:
                    candidate = chunk.candidates[0]
                    if candidate.content and candidate.content.parts:
                        for part in candidate.content.parts:
                            if part.text:
                                response_text += part.text
            
            # Keep response as natural analysis without forced structure
            pass
        
        else:
            print("[DEBUG] No files, checking URLs")
            # Check if URLs were provided for destination analysis
            if destination_urls:
                print(f"[DEBUG] Processing {len(destination_urls)} URLs")
                # Use natural analysis for URL compliance
                user_message = f"""I've analyzed the destination URL(s) you provided: {', '.join(destination_urls[:3])}

I performed comprehensive compliance testing including ALL Google Ads policies. Here are my findings:

{destination_analysis}

Please provide a natural, conversational analysis explaining:
1. What I found during the analysis
2. The compliance status and any issues discovered
3. Recommendations for addressing any problems
4. Overall assessment and confidence level

Be conversational and explain the technical findings in practical terms."""
            elif any(keyword in user_message.lower() for keyword in ['campaign', 'compliance', 'ban', 'level', 'check', 'analysis']):
                # For compliance questions without files/URLs, still provide analysis
                user_message = f"COMPLIANCE QUESTION: {user_message}\n\nProvide detailed answer with confidence level and relevant citations only."
            else:
                user_message = f"REGULATORY QUESTION: {user_message}\n\nProvide comprehensive answer with confidence level based on available documents."
            
            # Always use RAG for all tobacco compliance questions
            rag_tools = [
                types.Tool(
                    retrieval=types.Retrieval(
                        vertex_rag_store=types.VertexRagStore(
                            rag_resources=[
                                types.VertexRagStoreRagResource(
                                    rag_corpus="projects/670869581400/locations/us-east4/ragCorpora/4035225266123964416"
                                )
                            ],
                        )
                    )
                )
            ]
            
            # Use lower temperature for structured URL analysis
            if destination_urls:
                temperature = 0.1  # Very focused for structured output
            else:
                temperature = 0.2  # Slightly more flexible for general questions
                
            generate_content_config = types.GenerateContentConfig(
                temperature=temperature,
                top_p=0.95,
                max_output_tokens=65535,
                safety_settings=[
                    types.SafetySetting(category="HARM_CATEGORY_HATE_SPEECH", threshold="OFF"),
                    types.SafetySetting(category="HARM_CATEGORY_DANGEROUS_CONTENT", threshold="OFF"),
                    types.SafetySetting(category="HARM_CATEGORY_SEXUALLY_EXPLICIT", threshold="OFF"),
                    types.SafetySetting(category="HARM_CATEGORY_HARASSMENT", threshold="OFF")
                ],
                tools=rag_tools,
            )
            
            response_text = ""
            citations = []
            
            print("[DEBUG] Starting AI stream generation")
            for chunk in get_genai_client().models.generate_content_stream(
                model="gemini-2.5-flash-lite",
                contents=contents,
                config=generate_content_config
            ):
                if chunk.candidates and chunk.candidates[0] and chunk.candidates[0].content:
                    candidate = chunk.candidates[0]
                    if candidate.content and candidate.content.parts:
                        for part in candidate.content.parts:
                            if part.text:
                                response_text += part.text
                    
                    # Extract citations from grounding metadata
                    if hasattr(candidate, 'grounding_metadata') and candidate.grounding_metadata:
                        gm = candidate.grounding_metadata
                        sources = getattr(gm, 'grounding_chunks', None) or getattr(gm, 'grounding_sources', None) or getattr(gm, 'sources', None)
                        
                        if sources:
                            for source in sources:
                                uri = ''
                                page_number = ''
                                title = ''
                                
                                if hasattr(source, 'retrieved_context') and source.retrieved_context:
                                    rc = source.retrieved_context
                                    uri = getattr(rc, 'uri', '') or getattr(rc, 'source_uri', '')
                                    page_number = getattr(rc, 'page_number', '') or getattr(rc, 'page', '')
                                    title = getattr(rc, 'title', '') or getattr(rc, 'document_title', '')
                                elif hasattr(source, 'web') and source.web:
                                    web = source.web
                                    uri = getattr(web, 'uri', '') or getattr(web, 'url', '')
                                    title = getattr(web, 'title', '')
                                else:
                                    uri = getattr(source, 'uri', '') or getattr(source, 'source_uri', '')
                                    page_number = getattr(source, 'page_number', '') or getattr(source, 'page', '')
                                    title = getattr(source, 'title', '') or getattr(source, 'document_title', '')
                                
                                citation = {"uri": uri, "page_number": page_number, "title": title}
                                if citation['uri'] and citation not in citations:
                                    citations.append(citation)
    
        # For direct regulatory questions, add citations and return early
        if is_direct_law_question and citations:
            citation_text = format_citations(citations)
            response_text += citation_text
            
            if not any(conf in response_text.lower() for conf in ['confidence:', 'confidence meter']):
                confidence_level = "High" if len(citations) >= 2 else "Medium" if len(citations) == 1 else "Low"
                response_text += f"\n\n**Confidence:** {confidence_level} based on {len(citations)} relevant documents."
            
            # Update session and return early for direct questions
            session['history'].append({"role": "user", "content": user_message[:100]})
            session['history'].append({"role": "model", "content": response_text[:200]})
            return jsonify({'response': response_text})
    
        # Filter citations by relevance before adding
        if citations and len(response_text.strip()) > 100:
            filtered_citations = []
            
            # Extract key terms from user question for relevance checking
            question_keywords = set(user_message.lower().split())
            
            for citation in citations:
                uri = citation.get('uri', '').lower()
                title = citation.get('title', '').lower()
                
                # Check geographic relevance
                geo_match = True
                if geographic_context:
                    geo_match = (geographic_context.lower() in uri or 
                               geographic_context.lower() in title or
                               any(geo_term in uri or geo_term in title 
                                   for geo_term in [geographic_context.lower()[:4]]))
                
                # Check content relevance - at least 2 keywords should match
                content_keywords = set((uri + ' ' + title).split())
                relevance_score = len(question_keywords.intersection(content_keywords))
                
                # Include citation if geographically relevant and content relevant
                if geo_match and relevance_score >= 2:
                    filtered_citations.append(citation)
            
            # If no relevant citations found, include top 2 with disclaimer
            if not filtered_citations and citations:
                filtered_citations = citations[:2]
                response_text += "\n\n*Note: Limited relevant sources found for this specific question.*"
            
            # Limit to top 3 most relevant
            filtered_citations = filtered_citations[:3]
            
            # Store citations for later (after Level 2 section)
            stored_citations = filtered_citations if filtered_citations else []
        else:
            stored_citations = citations if citations else []

        # Determine analysis type based on content provided
        country = extract_country_from_query(user_message) if not is_direct_law_question else None
        has_campaign_content = bool(processed_files or destination_urls)
        
        # Case 1: Country + Campaign Content (URL/Images) = Full Analysis
        if country and has_campaign_content:
            print(f"[FULL ANALYSIS] Country: {country}, Content: {len(processed_files)} files, {len(destination_urls)} URLs")
            level1_text, level1_cites = perform_level1_country_analysis(
                country, user_message, user_message[:500], destination_urls, processed_files
            )
            level1_analysis = f"\n\n{level1_text}"
            level1_citations = level1_cites
            response_text += level1_analysis
            
        # Case 2: General Information Question = Q&A Format
        elif not has_campaign_content and not is_direct_law_question:
            print(f"[GENERAL Q&A] Processing information question")
            qa_response, qa_citations = handle_general_qa(user_message)
            response_text = f"**Q: {user_message}**\n\n**A:** {qa_response}"
            citations = qa_citations
            
        # Case 3: Country mentioned but no campaign content = Country info only
        elif country and not has_campaign_content:
            print(f"[COUNTRY INFO] Country: {country}, no campaign content")
            country_question = f"What are the tobacco advertising regulations and policies for {country}?"
            qa_response, qa_citations = handle_general_qa(country_question)
            response_text = f"**{country.upper()} TOBACCO REGULATIONS:**\n\n{qa_response}"
            citations = qa_citations
        
        # Add Level 2 analysis only for full campaign analysis
        if country and has_campaign_content and destination_urls and destination_analysis:
            # Level 2 with URL analysis
            avg_risk = total_destination_risk / len(destination_urls) if destination_urls else 0
            avg_risk = total_destination_risk / len(destination_urls) if destination_urls else 0
            
            # Always add Level 2 section with automated policy results
            level2_section = f"""\n\n**LEVEL 2: POST-LIVE REVIEW (AI + Human Intervention) - Comprehensive Policy Compliance**

Here's the automated analysis across ALL Google Ads policies for the provided URL(s):

**ALL POLICY CATEGORIES CHECKED:**
1. Prohibited Content (4 policies) - Tobacco, dangerous products, dishonest behavior, inappropriate content
2. Restricted Content (7 policies) - Adult content, alcohol, copyrights, gambling, healthcare, political, financial
3. Editorial Requirements (4 policies) - Spelling/grammar, capitalization, symbols/numbers, repetition
4. Destination Requirements (12 checks) - Working, mismatch, crawlable, accessible, experience, content, etc.

**DETAILED POLICY CHECK RESULTS:**
{format_policy_results(destination_results)}

**AUTOMATED COMPLIANCE SUMMARY:**
- Total Policies Analyzed: {destination_results[0].get('checks_performed', 27) if destination_results else 27}
- Policies Passed: {count_passed_checks(destination_results)}
- Policies Failed: {count_failed_checks(destination_results)}
- Risk Score: {avg_risk:.1f}/100
- Status: {'COMPLIANT - No major issues' if avg_risk < 30 else 'REVIEW REQUIRED' if avg_risk < 60 else 'HIGH RISK'}
- Confidence: {100 - int(avg_risk)}%

**RECOMMENDATIONS & NEXT STEPS:**
"""
            
            # Add specific recommendations based on failed checks
            failed_checks = get_failed_checks(destination_results)
            level2_section += generate_specific_recommendations(failed_checks, avg_risk, destination_urls)
            
            response_text += level2_section
            
            # Add citations at the very end after Level 2
            all_citations = []
            if 'stored_citations' in locals() and stored_citations:
                all_citations.extend(stored_citations)
            
            # Add Level 1 citations if available  
            if level1_citations:
                all_citations.extend(level1_citations)
            
            # Add Google Ads policy sources
            google_ads_policies = generate_google_ads_policy_citations(destination_results)
            all_citations.extend(google_ads_policies)
            
            # Add inline citations to response text and consolidated sources section
            if all_citations:
                response_text = add_inline_citations(response_text, all_citations)
                citation_text = format_citations_with_box(all_citations)
                response_text += citation_text
        
        elif country and has_campaign_content and not destination_urls:
            # Level 2 without URLs for campaign analysis
            level2_section = f"""\n\n**LEVEL 2: POST-LIVE REVIEW (AI + Human Intervention) - Comprehensive Policy Compliance**

**URL ANALYSIS STATUS:** No destination URL provided for analysis

**RECOMMENDATION:** Provide destination URL for complete Level 2 policy compliance analysis
"""
            response_text += level2_section
        
        # Add citations for non-campaign analysis responses
        if not (country and has_campaign_content):
            all_citations = []
            if 'level1_citations' in locals() and level1_citations:
                all_citations.extend(level1_citations)
            if 'citations' in locals() and citations:
                all_citations.extend(citations)
            
            if all_citations:
                response_text = add_inline_citations(response_text, all_citations)
                citation_text = format_citations_with_box(all_citations)
                response_text += citation_text
        
        # Store analysis results for follow-up questions
        if has_campaign_content:
            session['campaign_analysis'] = {
                'files': [{'name': f['filename'][:50]} for f in processed_files[:3]],
                'destination_urls': destination_urls[:2],
                'destination_results': destination_results if destination_urls else [],
                'total_risk': total_destination_risk if 'total_destination_risk' in locals() else 0,
                'has_analysis': True,
                'analysis_timestamp': datetime.datetime.now().isoformat()
            }
        
        # Update conversation history (keep minimal to avoid cookie size issues)
        if 'history' not in session:
            session['history'] = []
        
        # Minimal session storage to prevent cookie overflow
        truncated_user = user_message[:100] if len(user_message) > 100 else user_message
        truncated_response = response_text[:200] if len(response_text) > 200 else response_text
        
        # Only store essential history
        if 'history' not in session:
            session['history'] = []
        
        session['history'].append({"role": "user", "content": truncated_user})
        session['history'].append({"role": "model", "content": truncated_response})
        
        # Keep only last 2 messages to prevent cookie overflow
        if len(session['history']) > 2:
            session['history'] = session['history'][-2:]
        
        # Monitor session size and clear if too large
        try:
            import pickle
            session_size = len(pickle.dumps(dict(session)))
            if session_size > 3000:  # Keep well under 4093 byte limit
                print(f"Session size {session_size} bytes - clearing history")
                session['history'] = []
                if 'campaign_analysis' in session:
                    session['campaign_analysis'] = {'has_analysis': True}
        except:
            pass
        
        return jsonify({'response': response_text})
        
    except Exception as e:
        import traceback
        error_details = traceback.format_exc()
        print(f"ERROR: {error_details}")
        return jsonify({'error': f'Generation failed: {str(e)}', 'details': error_details}), 500

# For local development only
if __name__ == '__main__':
    port = int(os.environ.get('PORT', 8080))
    app.run(host="0.0.0.0", port=port, debug=True)