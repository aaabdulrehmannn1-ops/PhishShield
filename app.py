"""
╔════════════════════════════════════════════════════════════════════════════╗
║                                                                            ║
║                           PHISHSHIELD v1.0                                 ║
║            Phishing Link & Domain Analyzer - Production Ready              ║
║                                                                            ║
║  INSTALLATION INSTRUCTIONS:                                               ║
║  ┌────────────────────────────────────────────────────────────────────┐  ║
║  │ pip install streamlit requests python-whois difflib base64         │  ║
║  │ streamlit run app.py                                               │  ║
║  └────────────────────────────────────────────────────────────────────┘  ║
║                                                                            ║
║  Senior Cybersecurity Engineer & Python Developer Implementation          ║
║  Full production-ready code with robust error handling                    ║
║                                                                            ║
╚════════════════════════════════════════════════════════════════════════════╝
"""

import streamlit as st
import requests
import json
import base64
import re
from urllib.parse import urlparse
from datetime import datetime
from typing import Dict, Tuple, List, Optional
import whois
from difflib import SequenceMatcher

# =========================================================================
# CONFIGURATION & CONSTANTS
# =========================================================================

VIRUSTOTAL_API_ENDPOINT = "https://www.virustotal.com/api/v3/urls"
VIRUSTOTAL_REPORT_ENDPOINT = "https://www.virustotal.com/api/v3/urls/{url_id}"

# High-risk keywords commonly found in phishing URLs
PHISHING_KEYWORDS = [
    'login', 'verify', 'banking', 'secure', 'update', 
    'signin', 'wallet', 'paypal', 'account', 'confirm',
    'authenticate', 'validate', 'credentials', 'password'
]

# Major brands to check for typosquatting
LEGITIMATE_BRANDS = {
    'google': ['google.com', 'goog1e', 'gogle', 'g00gle'],
    'facebook': ['facebook.com', 'facebooke', 'fb.com', 'faceb00k'],
    'netflix': ['netflix.com', 'netfl1x', 'netflix.net'],
    'microsoft': ['microsoft.com', 'microsft', 'microsfot'],
    'amazon': ['amazon.com', 'amaz0n', 'amazone'],
    'apple': ['apple.com', 'appl3', 'appel'],
    'paypal': ['paypal.com', 'paypa1', 'paypai'],
    'twitter': ['twitter.com', 'twit1er', 'twatter'],
    'linkedin': ['linkedin.com', 'linked1n', 'linkdin']
}

URL_LENGTH_THRESHOLD = 75
DOMAIN_AGE_CRITICAL_THRESHOLD = 30  # days

# =========================================================================
# CORE ANALYSIS FUNCTIONS - LOCAL HEURISTICS ENGINE
# =========================================================================

def extract_domain(url: str) -> Optional[str]:
    """
    Extract the domain from a URL using urllib.parse.
    
    Args:
        url (str): The URL to analyze
        
    Returns:
        Optional[str]: The extracted domain, or None if invalid
    """
    try:
        # Ensure URL has a scheme for proper parsing
        if not url.startswith(('http://', 'https://')):
            url = 'https://' + url
        
        parsed = urlparse(url)
        domain = parsed.netloc
        
        # Remove 'www.' prefix if present
        if domain.startswith('www.'):
            domain = domain[4:]
        
        return domain if domain else None
    except Exception as e:
        st.error(f"Error parsing URL: {str(e)}")
        return None


def check_protocol_security(url: str) -> Tuple[bool, str]:
    """
    Check if the URL uses a secure protocol (HTTPS vs HTTP).
    
    Args:
        url (str): The URL to analyze
        
    Returns:
        Tuple[bool, str]: (is_secure, protocol_description)
    """
    try:
        if not url.startswith(('http://', 'https://')):
            url = 'https://' + url
        
        parsed = urlparse(url)
        scheme = parsed.scheme.lower()
        
        if scheme == 'https':
            return True, "✓ HTTPS (Secure)"
        elif scheme == 'http':
            return False, "✗ HTTP (Insecure) - HIGH RISK"
        else:
            return False, f"⚠ Unknown protocol: {scheme}"
    except Exception as e:
        return False, f"Error checking protocol: {str(e)}"


def scan_phishing_keywords(url: str) -> Tuple[List[str], float]:
    """
    Scan URL for high-risk phishing keywords (case-insensitive).
    
    Args:
        url (str): The URL to scan
        
    Returns:
        Tuple[List[str], float]: (found_keywords, risk_score 0-1)
    """
    url_lower = url.lower()
    found_keywords = []
    
    for keyword in PHISHING_KEYWORDS:
        if keyword in url_lower:
            found_keywords.append(keyword)
    
    # Risk score: percentage of keywords found vs total keywords
    risk_score = len(found_keywords) / len(PHISHING_KEYWORDS)
    
    return found_keywords, risk_score


def evaluate_url_length(url: str) -> Tuple[bool, str]:
    """
    Evaluate if URL length indicates phishing risk (>75 chars is suspicious).
    
    Args:
        url (str): The URL to analyze
        
    Returns:
        Tuple[bool, str]: (is_risky, description)
    """
    length = len(url)
    
    if length > URL_LENGTH_THRESHOLD:
        return True, f"✗ Suspiciously long ({length} chars, threshold: {URL_LENGTH_THRESHOLD})"
    else:
        return False, f"✓ Reasonable length ({length} chars)"


def detect_typosquatting(domain: str) -> Tuple[List[str], float]:
    """
    Check for typosquatting against major brands using string similarity matching.
    Uses SequenceMatcher for fuzzy matching.
    
    Args:
        domain (str): The domain to check
        
    Returns:
        Tuple[List[str], float]: (suspected_brands, similarity_score)
    """
    domain_lower = domain.lower()
    suspected_brands = []
    highest_similarity = 0.0
    
    for brand, variations in LEGITIMATE_BRANDS.items():
        # Check against brand name and all variations
        for target in [brand] + variations:
            similarity = SequenceMatcher(None, domain_lower, target).ratio()
            
            # Flag if similarity is high enough (>0.75) to indicate typosquatting
            if similarity > 0.75:
                suspected_brands.append({
                    'brand': brand,
                    'target': target,
                    'similarity': similarity
                })
                highest_similarity = max(highest_similarity, similarity)
    
    return suspected_brands, highest_similarity


def local_heuristic_analysis(url: str) -> Dict:
    """
    Perform comprehensive local heuristic analysis on a URL.
    This is the main function for client-side threat detection.
    
    Args:
        url (str): The URL to analyze
        
    Returns:
        Dict: Comprehensive analysis results
    """
    results = {
        'domain': None,
        'protocol_secure': False,
        'protocol_description': '',
        'phishing_keywords': [],
        'keyword_risk_score': 0.0,
        'url_length_risky': False,
        'url_length_description': '',
        'typosquatting_suspected': [],
        'typosquatting_score': 0.0,
        'local_threat_level': 'LOW'
    }
    
    # Extract domain
    domain = extract_domain(url)
    if not domain:
        return results
    
    results['domain'] = domain
    
    # Check protocol
    is_secure, protocol_desc = check_protocol_security(url)
    results['protocol_secure'] = is_secure
    results['protocol_description'] = protocol_desc
    
    # Scan keywords
    keywords, keyword_score = scan_phishing_keywords(url)
    results['phishing_keywords'] = keywords
    results['keyword_risk_score'] = keyword_score
    
    # Check URL length
    length_risky, length_desc = evaluate_url_length(url)
    results['url_length_risky'] = length_risky
    results['url_length_description'] = length_desc
    
    # Detect typosquatting
    typosquatting, typo_score = detect_typosquatting(domain)
    results['typosquatting_suspected'] = typosquatting
    results['typosquatting_score'] = typo_score
    
    # Calculate local threat level
    threat_indicators = sum([
        not is_secure,  # Insecure protocol is a major red flag
        len(keywords) > 0,  # Keywords found
        length_risky,  # Suspiciously long
        len(typosquatting) > 0  # Typosquatting detected
    ])
    
    if threat_indicators >= 3:
        results['local_threat_level'] = 'CRITICAL'
    elif threat_indicators == 2:
        results['local_threat_level'] = 'HIGH'
    elif threat_indicators == 1:
        results['local_threat_level'] = 'MEDIUM'
    else:
        results['local_threat_level'] = 'LOW'
    
    return results


# =========================================================================
# VIRUSTOTAL API INTEGRATION - THREAT INTELLIGENCE ENGINE
# =========================================================================

def encode_url_for_virustotal(url: str) -> str:
    """
    Encode URL for VirusTotal API v3 using base64 without padding.
    VT v3 API requires URL-safe base64 encoding without padding.
    
    Args:
        url (str): The URL to encode
        
    Returns:
        str: Base64-encoded URL without padding
    """
    # Encode URL to bytes
    url_bytes = url.encode('utf-8')
    
    # Base64 encode
    encoded = base64.urlsafe_b64encode(url_bytes).decode('utf-8')
    
    # Remove padding (as per VT v3 specification)
    encoded = encoded.rstrip('=')
    
    return encoded


def submit_url_to_virustotal(url: str, api_key: str) -> Optional[Dict]:
    """
    Submit a URL for analysis to VirusTotal API v3.
    This creates a new analysis report if the URL hasn't been scanned recently.
    
    Args:
        url (str): The URL to submit
        api_key (str): VirusTotal API key
        
    Returns:
        Optional[Dict]: Analysis result with analysis_id, or None if failed
    """
    if not api_key or api_key.strip() == '':
        return None
    
    headers = {
        'x-apikey': api_key,
        'Accept': 'application/json'
    }
    
    data = {
        'url': url
    }
    
    try:
        response = requests.post(
            VIRUSTOTAL_API_ENDPOINT,
            headers=headers,
            data=data,
            timeout=10
        )
        
        if response.status_code == 200:
            result = response.json()
            return {
                'analysis_id': result.get('data', {}).get('id'),
                'status': 'submitted'
            }
        elif response.status_code == 401:
            st.error("Invalid VirusTotal API key. Please check your credentials.")
            return None
        elif response.status_code == 400:
            st.warning("URL format error. VirusTotal rejected the URL.")
            return None
        else:
            st.warning(f"VirusTotal submission failed: HTTP {response.status_code}")
            return None
            
    except requests.exceptions.Timeout:
        st.error("VirusTotal API request timed out. Please try again.")
        return None
    except requests.exceptions.RequestException as e:
        st.error(f"Network error contacting VirusTotal: {str(e)}")
        return None


def get_virustotal_report(url: str, api_key: str) -> Dict:
    """
    Fetch the URL analysis report from VirusTotal API v3.
    Includes malicious and phishing detection counts from all scanning engines.
    
    Args:
        url (str): The URL to get report for
        api_key (str): VirusTotal API key
        
    Returns:
        Dict: Report with detections, or error information
    """
    results = {
        'available': False,
        'malicious_count': 0,
        'phishing_count': 0,
        'suspicious_count': 0,
        'harmless_count': 0,
        'undetected_count': 0,
        'total_engines': 0,
        'threat_level': 'UNKNOWN',
        'error': None
    }
    
    if not api_key or api_key.strip() == '':
        results['error'] = "No API key provided"
        return results
    
    try:
        # Encode URL for API endpoint
        encoded_url = encode_url_for_virustotal(url)
        endpoint = f"{VIRUSTOTAL_REPORT_ENDPOINT.format(url_id=encoded_url)}"
        
        headers = {
            'x-apikey': api_key,
            'Accept': 'application/json'
        }
        
        response = requests.get(
            endpoint,
            headers=headers,
            timeout=10
        )
        
        if response.status_code == 200:
            data = response.json()
            
            # Extract detection stats from the report
            if 'data' in data and 'attributes' in data['data']:
                attributes = data['data']['attributes']
                
                if 'last_analysis_stats' in attributes:
                    stats = attributes['last_analysis_stats']
                    results['malicious_count'] = stats.get('malicious', 0)
                    results['phishing_count'] = stats.get('phishing', 0)
                    results['suspicious_count'] = stats.get('suspicious', 0)
                    results['harmless_count'] = stats.get('harmless', 0)
                    results['undetected_count'] = stats.get('undetected', 0)
                    results['total_engines'] = sum(stats.values())
                    results['available'] = True
                    
                    # Determine threat level
                    if results['malicious_count'] > 0 or results['phishing_count'] > 0:
                        results['threat_level'] = 'MALICIOUS'
                    elif results['suspicious_count'] > 0:
                        results['threat_level'] = 'SUSPICIOUS'
                    else:
                        results['threat_level'] = 'CLEAN'
                        
        elif response.status_code == 404:
            results['error'] = "URL not found in VirusTotal database (not scanned yet)"
        elif response.status_code == 401:
            results['error'] = "Invalid VirusTotal API key"
        else:
            results['error'] = f"VirusTotal API error: HTTP {response.status_code}"
            
    except requests.exceptions.Timeout:
        results['error'] = "VirusTotal API request timed out"
    except requests.exceptions.RequestException as e:
        results['error'] = f"Network error: {str(e)}"
    except json.JSONDecodeError:
        results['error'] = "Failed to parse VirusTotal response"
    except Exception as e:
        results['error'] = f"Unexpected error: {str(e)}"
    
    return results


# =========================================================================
# WHOIS DOMAIN AGE & THREAT ACTOR INTELLIGENCE
# =========================================================================

def get_domain_age(domain: str) -> Dict:
    """
    Fetch WHOIS data and calculate domain age in days.
    Handles both list and single datetime objects for creation_date.
    Flags domains < 30 days old as extremely critical.
    
    Args:
        domain (str): The domain to analyze
        
    Returns:
        Dict: Domain age information and threat assessment
    """
    results = {
        'age_days': None,
        'creation_date': None,
        'registrar': None,
        'country': None,
        'is_critical': False,
        'threat_indication': '',
        'error': None
    }
    
    try:
        # Query WHOIS data
        domain_info = whois.whois(domain)
        
        # Extract creation date - handle both list and single values
        creation_date = domain_info.creation_date
        
        if isinstance(creation_date, list):
            if len(creation_date) > 0:
                creation_date = creation_date[0]
            else:
                creation_date = None
        
        if creation_date is None:
            results['error'] = "Creation date not available (private WHOIS record)"
            return results
        
        # Ensure datetime object
        if not isinstance(creation_date, datetime):
            creation_date = datetime.fromisoformat(str(creation_date).replace('Z', '+00:00'))
        
        # Calculate domain age
        now = datetime.now(creation_date.tzinfo) if creation_date.tzinfo else datetime.now()
        if creation_date.tzinfo is None:
            now = datetime.now()
        
        age_delta = now - creation_date
        age_days = age_delta.days
        
        results['age_days'] = age_days
        results['creation_date'] = creation_date.strftime('%Y-%m-%d')
        
        # Extract registrar and country if available
        if hasattr(domain_info, 'registrar') and domain_info.registrar:
            results['registrar'] = domain_info.registrar
        
        if hasattr(domain_info, 'country') and domain_info.country:
            results['country'] = domain_info.country
        
        # Flag critical: domains < 30 days old
        if age_days < DOMAIN_AGE_CRITICAL_THRESHOLD:
            results['is_critical'] = True
            results['threat_indication'] = f"🚨 CRITICAL: Domain registered only {age_days} days ago"
        elif age_days < 90:
            results['threat_indication'] = f"⚠ Warning: Domain is relatively new ({age_days} days)"
        else:
            results['threat_indication'] = f"✓ Domain age: {age_days} days (established)"
        
        return results
        
    except whois.parser.PywhoisError as e:
        results['error'] = f"WHOIS lookup failed: {str(e)}"
    except ConnectionError:
        results['error'] = "WHOIS connection failed (network issue)"
    except Exception as e:
        results['error'] = f"WHOIS error: {str(e)}"
    
    return results


# =========================================================================
# UNIFIED THREAT ASSESSMENT
# =========================================================================

def calculate_unified_threat_score(
    local_analysis: Dict,
    virustotal_report: Dict,
    domain_age: Dict
) -> Tuple[str, float, str]:
    """
    Calculate a unified threat score combining all analysis sources (0-100).
    Returns threat level (SAFE, SUSPICIOUS, DANGEROUS) and color coding.
    
    Args:
        local_analysis (Dict): Local heuristic analysis results
        virustotal_report (Dict): VirusTotal threat intelligence
        domain_age (Dict): WHOIS domain age analysis
        
    Returns:
        Tuple[str, float, str]: (threat_level, score 0-100, color)
    """
    score = 0.0
    
    # Local heuristics contribution (35% weight)
    if local_analysis['local_threat_level'] == 'CRITICAL':
        score += 35
    elif local_analysis['local_threat_level'] == 'HIGH':
        score += 25
    elif local_analysis['local_threat_level'] == 'MEDIUM':
        score += 15
    
    # VirusTotal contribution (50% weight)
    if virustotal_report['available']:
        if virustotal_report['threat_level'] == 'MALICIOUS':
            score += 50
        elif virustotal_report['threat_level'] == 'SUSPICIOUS':
            score += 30
        elif virustotal_report['threat_level'] == 'CLEAN':
            score += 0
    
    # Domain age contribution (15% weight)
    if domain_age['is_critical']:
        score += 15
    elif domain_age['threat_indication'] and 'Warning' in domain_age['threat_indication']:
        score += 8
    
    # Determine threat level and color
    if score >= 70:
        threat_level = "DANGEROUS"
        color = "🔴"
    elif score >= 40:
        threat_level = "SUSPICIOUS"
        color = "🟡"
    else:
        threat_level = "SAFE"
        color = "🟢"
    
    return threat_level, score, color


# =========================================================================
# STREAMLIT APPLICATION INTERFACE
# =========================================================================

def main():
    """
    Main Streamlit application interface.
    Provides the executive dashboard for PhishShield analysis.
    """
    
    # Page configuration
    st.set_page_config(
        page_title="PhishShield",
        page_icon="🛡️",
        layout="wide",
        initial_sidebar_state="expanded"
    )
    
    # Custom CSS for modern styling
    st.markdown("""
        <style>
        .main-header {
            font-size: 42px;
            font-weight: bold;
            color: #1f77b4;
            margin-bottom: 10px;
        }
        .subtitle {
            font-size: 16px;
            color: #666;
            margin-bottom: 20px;
        }
        .threat-score {
            font-size: 48px;
            font-weight: bold;
            margin: 20px 0;
        }
        .metric-card {
            background-color: #f0f2f6;
            padding: 16px;
            border-radius: 8px;
            margin: 8px 0;
        }
        </style>
    """, unsafe_allow_html=True)
    
    # =====================================================================
    # SIDEBAR CONFIGURATION
    # =====================================================================
    with st.sidebar:
        st.markdown("### ⚙️ Configuration")
        st.divider()
        
        # API Key input
        api_key = st.text_input(
            "VirusTotal API Key",
            type="password",
            help="Get your free community API key at: https://www.virustotal.com/gui/home/upload",
            placeholder="Paste your API key here..."
        )
        
        st.info(
            "💡 **How to get a VirusTotal API Key:**\n\n"
            "1. Visit https://www.virustotal.com/gui/home/upload\n"
            "2. Click 'Sign in' or 'Create account' (free)\n"
            "3. Go to your profile → API key\n"
            "4. Copy your community key\n\n"
            "The community key provides free URL scanning with rate limits."
        )
        
        st.divider()
        st.markdown("### 📊 About PhishShield")
        st.markdown(
            "PhishShield combines multiple threat intelligence sources:\n\n"
            "- 🔍 **Local Heuristics**: URL structure analysis\n"
            "- 🌐 **VirusTotal**: 90+ antivirus engines\n"
            "- 📋 **WHOIS**: Domain registration data"
        )
    
    # =====================================================================
    # MAIN BANNER & TITLE
    # =====================================================================
    st.markdown(
        '<div class="main-header">🛡️ PhishShield</div>',
        unsafe_allow_html=True
    )
    st.markdown(
        '<div class="subtitle">Advanced Phishing Link & Domain Analyzer | Production-Ready Security Intelligence</div>',
        unsafe_allow_html=True
    )
    st.divider()
    
    # =====================================================================
    # INPUT SECTION
    # =====================================================================
    col1, col2 = st.columns([4, 1])
    
    with col1:
        url_input = st.text_input(
            "Enter URL to analyze:",
            placeholder="https://example.com or example.com",
            label_visibility="collapsed"
        )
    
    with col2:
        analyze_button = st.button(
            "🔍 Analyze URL",
            key="analyze_btn",
            use_container_width=True
        )
    
    # =====================================================================
    # ANALYSIS EXECUTION
    # =====================================================================
    if analyze_button:
        if not url_input.strip():
            st.error("Please enter a URL to analyze.")
        else:
            with st.spinner("🔄 Analyzing URL... This may take a few seconds."):
                # Normalize URL
                url = url_input.strip()
                if not url.startswith(('http://', 'https://')):
                    url = 'https://' + url
                
                # Run all analyses in parallel
                local_results = local_heuristic_analysis(url)
                virustotal_results = get_virustotal_report(url, api_key)
                domain = extract_domain(url)
                domain_age_results = get_domain_age(domain) if domain else {'error': 'Invalid domain'}
                
                # Calculate unified threat score
                threat_level, threat_score, threat_color = calculate_unified_threat_score(
                    local_results,
                    virustotal_results,
                    domain_age_results
                )
            
            # =========================================================
            # THREAT SCORE DISPLAY
            # =========================================================
            st.markdown("---")
            threat_col1, threat_col2 = st.columns([1.5, 2])
            
            with threat_col1:
                st.markdown(
                    f'<div class="threat-score">{threat_color} {threat_score:.0f}/100</div>',
                    unsafe_allow_html=True
                )
                st.markdown(f"### {threat_level}")
            
            with threat_col2:
                if threat_level == "DANGEROUS":
                    st.error(f"⛔ CRITICAL THREAT DETECTED\n\nThis URL shows strong indicators of phishing or malicious activity. DO NOT CLICK or enter credentials.")
                elif threat_level == "SUSPICIOUS":
                    st.warning(f"⚠️ SUSPICIOUS URL\n\nThis URL exhibits characteristics of potential phishing. Exercise caution.")
                else:
                    st.success(f"✅ APPEARS SAFE\n\nThis URL does not currently exhibit phishing characteristics.")
            
            # =========================================================
            # DETAILED ANALYSIS TABS
            # =========================================================
            st.markdown("---")
            tab1, tab2, tab3 = st.tabs([
                "🔍 Local Metrics",
                "🌐 Threat Intelligence (VirusTotal)",
                "📋 Domain Registration (WHOIS)"
            ])
            
            # TAB 1: LOCAL METRICS
            with tab1:
                st.subheader("Local Heuristic Analysis")
                
                # Domain information
                col1, col2 = st.columns(2)
                with col1:
                    st.metric("Extracted Domain", local_results['domain'] or "N/A")
                with col2:
                    st.metric("Local Threat Level", local_results['local_threat_level'])
                
                st.divider()
                
                # Protocol security
                st.markdown("#### 1️⃣ Protocol Security")
                if local_results['protocol_secure']:
                    st.success(local_results['protocol_description'])
                else:
                    st.error(local_results['protocol_description'])
                
                # URL length
                st.markdown("#### 2️⃣ URL Length Analysis")
                if local_results['url_length_risky']:
                    st.warning(local_results['url_length_description'])
                else:
                    st.success(local_results['url_length_description'])
                
                # Phishing keywords
                st.markdown("#### 3️⃣ Phishing Keywords")
                if local_results['phishing_keywords']:
                    st.error(
                        f"⚠️ **Found {len(local_results['phishing_keywords'])} suspicious keyword(s):**\n\n"
                        f"{', '.join(f'`{kw}`' for kw in local_results['phishing_keywords'])}"
                    )
                else:
                    st.success("✓ No phishing keywords detected")
                
                # Typosquatting detection
                st.markdown("#### 4️⃣ Brand Impersonation (Typosquatting)")
                if local_results['typosquatting_suspected']:
                    st.error(
                        f"🚨 **Potential typosquatting detected:**\n\n"
                    )
                    for item in local_results['typosquatting_suspected']:
                        st.markdown(
                            f"- Brand: **{item['brand'].upper()}** | "
                            f"Similarity: **{item['similarity']:.1%}**"
                        )
                else:
                    st.success("✓ No brand impersonation detected")
            
            # TAB 2: VIRUSTOTAL THREAT INTELLIGENCE
            with tab2:
                st.subheader("VirusTotal Multi-Engine Analysis")
                
                if not api_key or api_key.strip() == '':
                    st.warning("⚙️ VirusTotal API key not configured. Provide one in the sidebar for threat intelligence.")
                elif virustotal_results['error']:
                    if "not found" in virustotal_results['error'].lower():
                        st.info(
                            "ℹ️ **URL not yet in VirusTotal database**\n\n"
                            "This URL hasn't been scanned by VirusTotal yet. "
                            "Submitting for analysis..."
                        )
                        submission_result = submit_url_to_virustotal(url, api_key)
                        if submission_result:
                            st.success(
                                f"✓ URL submitted for analysis (ID: {submission_result['analysis_id'][:8]}...)\n\n"
                                "VirusTotal will scan it against 90+ antivirus engines. "
                                "Check back in a few minutes for results."
                            )
                        else:
                            st.error("Failed to submit URL to VirusTotal")
                    else:
                        st.error(f"⚠️ VirusTotal Error: {virustotal_results['error']}")
                else:
                    # Display detection stats
                    col1, col2, col3, col4, col5 = st.columns(5)
                    
                    with col1:
                        st.metric(
                            "Malicious",
                            virustotal_results['malicious_count'],
                            delta_color="inverse"
                        )
                    with col2:
                        st.metric(
                            "Phishing",
                            virustotal_results['phishing_count'],
                            delta_color="inverse"
                        )
                    with col3:
                        st.metric(
                            "Suspicious",
                            virustotal_results['suspicious_count'],
                            delta_color="inverse"
                        )
                    with col4:
                        st.metric("Harmless", virustotal_results['harmless_count'])
                    with col5:
                        st.metric(
                            "Total Engines",
                            virustotal_results['total_engines']
                        )
                    
                    st.divider()
                    
                    # Threat summary
                    if virustotal_results['threat_level'] == 'MALICIOUS':
                        st.error(
                            f"🚨 **MALICIOUS** - {virustotal_results['malicious_count']} or more engines detected this as malicious"
                        )
                    elif virustotal_results['threat_level'] == 'SUSPICIOUS':
                        st.warning(
                            f"⚠️ **SUSPICIOUS** - {virustotal_results['suspicious_count']} engines flagged this URL as suspicious"
                        )
                    else:
                        st.success(
                            f"✅ **CLEAN** - {virustotal_results['harmless_count']}/{virustotal_results['total_engines']} engines confirmed safe"
                        )
            
            # TAB 3: WHOIS DOMAIN REGISTRATION
            with tab3:
                st.subheader("Domain Registration & Age Analysis")
                
                if domain_age_results['error']:
                    st.warning(f"⚠️ {domain_age_results['error']}")
                    st.info(
                        "WHOIS data may be private for this domain, "
                        "or the domain may not be registered."
                    )
                else:
                    # Domain age display
                    col1, col2, col3 = st.columns(3)
                    
                    with col1:
                        if domain_age_results['is_critical']:
                            st.error(
                                f"Domain Age: **{domain_age_results['age_days']} days**\n\n"
                                "⚠️ EXTREMELY NEW"
                            )
                        else:
                            st.metric("Domain Age", f"{domain_age_results['age_days']} days")
                    
                    with col2:
                        st.metric(
                            "Created",
                            domain_age_results['creation_date'] or "Unknown"
                        )
                    
                    with col3:
                        if domain_age_results['registrar']:
                            st.metric("Registrar", domain_age_results['registrar'][:20])
                    
                    st.divider()
                    
                    # Threat indication
                    if domain_age_results['is_critical']:
                        st.error(domain_age_results['threat_indication'])
                    elif "Warning" in domain_age_results['threat_indication']:
                        st.warning(domain_age_results['threat_indication'])
                    else:
                        st.success(domain_age_results['threat_indication'])
                    
                    # Country information
                    if domain_age_results['country']:
                        st.info(f"🌍 Country: {domain_age_results['country']}")
            
            # =========================================================
            # ANALYSIS FOOTER
            # =========================================================
            st.markdown("---")
            st.markdown(
                f"**Analysis Timestamp:** {datetime.now().strftime('%Y-%m-%d %H:%M:%S UTC')}\n\n"
                f"**URL Analyzed:** `{url}`\n\n"
                "⚠️ **Disclaimer:** This analysis is for educational purposes. "
                "Always verify suspicious URLs through official channels before interacting with them."
            )


# =========================================================================
# APPLICATION ENTRY POINT
# =========================================================================

if __name__ == "__main__":
    main()
