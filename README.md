# 🛡️ PhishShield v1.0
## Advanced Phishing Link & Domain Analyzer

**PhishShield** is a production-ready cybersecurity tool that combines local heuristic analysis, external threat intelligence APIs, and domain registration data to detect phishing and malicious URLs with high accuracy.

---

## 🎯 Features

### 1. **Local Heuristic Analysis Engine**
- **Domain Extraction**: Extracts domain names using Python's `urllib.parse`
- **Protocol Security Check**: Identifies insecure HTTP connections (🚩 HIGH RISK)
- **Phishing Keyword Scanning**: Case-insensitive detection of 13+ phishing indicators
- **URL Length Analysis**: Flags suspiciously long URLs (>75 characters)
- **Brand Typosquatting Detection**: Fuzzy-matches against 9 major brands (Google, Facebook, Netflix, Microsoft, Amazon, Apple, PayPal, Twitter, LinkedIn)
- **Unified Threat Scoring**: Combines all local factors into a threat assessment

### 2. **VirusTotal Threat Intelligence Integration**
- **Multi-Engine Scanning**: Leverages 90+ antivirus engines
- **Correct API v3 Implementation**: Base64-encodes URLs without padding per VT specs
- **Detailed Detection Parsing**: Extracts malicious, phishing, suspicious, and harmless counts
- **Robust Error Handling**: Graceful handling of API errors, timeouts, and invalid keys
- **Automatic URL Submission**: Submits new URLs for community scanning

### 3. **Domain Age & WHOIS Intelligence**
- **Registration Date Analysis**: Calculates domain age in days
- **Critical Flagging**: 🚨 Domains < 30 days old marked as extremely critical
- **Registrar Information**: Extracts registrar and country data
- **Graceful Degradation**: Handles private WHOIS records and connection failures

### 4. **Executive Dashboard (Streamlit)**
- **Clean, Professional UI**: Modern design with color-coded threat indicators
- **Real-Time Analysis**: Interactive URL input with instant feedback
- **Unified Threat Meter**: Visual 0-100 score with color coding (🟢 Safe / 🟡 Suspicious / 🔴 Dangerous)
- **Tabbed Details**: Organized findings in three tabs
- **Loading Indicators**: Spinner feedback during processing
- **Alert Integration**: Clear success/warning/error messages

---

## 📋 Installation

### Prerequisites
- **Python 3.8+**
- **pip package manager**

### Quick Start (One Command)

```bash
# Install all dependencies
pip install streamlit requests python-whois difflib-py

# Run the application
streamlit run app.py
```

### Alternative: Using requirements.txt

```bash
# Install from requirements file
pip install -r requirements.txt

# Run the application
streamlit run app.py
```

---

## 🚀 Usage Guide

### Step 1: Get a VirusTotal API Key (Optional but Recommended)
1. Visit: https://www.virustotal.com/gui/home/upload
2. Create a free account or sign in
3. Navigate to your profile → **API key**
4. Copy your Community API key
5. Paste it in PhishShield's sidebar configuration

### Step 2: Enter a URL
- Type or paste any URL into the input box
- Formats supported:
  - `https://example.com`
  - `http://example.com`
  - `example.com` (auto-prefixed with https://)

### Step 3: Click "Analyze URL"
- PhishShield will process the URL (typically 2-5 seconds)
- Results appear in a comprehensive dashboard

### Step 4: Review Results
- **Threat Score Card**: Unified 0-100 threat assessment
- **Local Metrics Tab**: Heuristic findings
- **Threat Intelligence Tab**: VirusTotal scanning results
- **Domain Registration Tab**: WHOIS age and registration data

---

## 🔍 Analysis Breakdown

### Threat Level Classifications

#### 🟢 **SAFE** (0-39 points)
- HTTPS protocol
- No phishing keywords
- Reasonable URL length
- No brand impersonation
- No VirusTotal detections
- Established domain (30+ days old)

#### 🟡 **SUSPICIOUS** (40-69 points)
- Some indicators of concern
- 1-2 phishing heuristics triggered
- Recent domain registration
- Minor VirusTotal flags

#### 🔴 **DANGEROUS** (70-100 points)
- Multiple threat indicators
- VirusTotal malicious detections
- HTTP protocol
- Strong typosquatting match
- Brand impersonation detected
- Domain < 30 days old

---

## 📊 Scoring Methodology

PhishShield uses weighted multi-factor analysis:

| Factor | Weight | Impact |
|--------|--------|--------|
| Local Heuristics | 35% | URL structure, keywords, length, typosquatting |
| VirusTotal Intel | 50% | Multi-engine scanning results |
| Domain Age | 15% | Registration date and domain maturity |

**Total Score:** 0-100 points → Threat Level Classification

---

## 🔐 Privacy & Security

- **No Cloud Storage**: All analysis happens locally or through official APIs only
- **API Keys**: Stored only in session memory; never logged or cached
- **User Data**: URLs are not stored after analysis
- **HTTPS Only**: Secure communication with all external services

---

## 🛠️ Technical Architecture

### Core Modules

```
app.py
├── Local Heuristics Engine
│   ├── extract_domain()
│   ├── check_protocol_security()
│   ├── scan_phishing_keywords()
│   ├── evaluate_url_length()
│   ├── detect_typosquatting()
│   └── local_heuristic_analysis()
│
├── VirusTotal API Integration
│   ├── encode_url_for_virustotal()
│   ├── submit_url_to_virustotal()
│   └── get_virustotal_report()
│
├── WHOIS Domain Intelligence
│   └── get_domain_age()
│
├── Threat Assessment
│   └── calculate_unified_threat_score()
│
└── Streamlit Dashboard
    └── main()
```

### Key Classes & Types

```python
# Local Analysis Output
local_analysis = {
    'domain': str,
    'protocol_secure': bool,
    'phishing_keywords': List[str],
    'keyword_risk_score': float,
    'url_length_risky': bool,
    'typosquatting_suspected': List[Dict],
    'typosquatting_score': float,
    'local_threat_level': 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL'
}

# VirusTotal Output
virustotal_report = {
    'available': bool,
    'malicious_count': int,
    'phishing_count': int,
    'suspicious_count': int,
    'harmless_count': int,
    'total_engines': int,
    'threat_level': 'MALICIOUS' | 'SUSPICIOUS' | 'CLEAN',
    'error': Optional[str]
}

# WHOIS Output
domain_age = {
    'age_days': int,
    'creation_date': str,
    'registrar': str,
    'country': str,
    'is_critical': bool,
    'threat_indication': str,
    'error': Optional[str]
}
```

---

## 📋 Phishing Keywords Detected

PhishShield scans for the following high-risk keywords (case-insensitive):

- `login`, `verify`, `banking`, `secure`, `update`
- `signin`, `wallet`, `paypal`, `account`, `confirm`
- `authenticate`, `validate`, `credentials`, `password`

---

## 🏢 Brand Typosquatting Database

Covered brands and variations:

| Brand | Variations Checked |
|-------|-------------------|
| Google | `google.com`, `goog1e`, `gogle`, `g00gle` |
| Facebook | `facebook.com`, `facebooke`, `fb.com`, `faceb00k` |
| Netflix | `netflix.com`, `netfl1x`, `netflix.net` |
| Microsoft | `microsoft.com`, `microsft`, `microsfot` |
| Amazon | `amazon.com`, `amaz0n`, `amazone` |
| Apple | `apple.com`, `appl3`, `appel` |
| PayPal | `paypal.com`, `paypa1`, `paypai` |
| Twitter | `twitter.com`, `twit1er`, `twatter` |
| LinkedIn | `linkedin.com`, `linked1n`, `linkdin` |

---

## ⚙️ Configuration Options

### Sidebar Settings

1. **VirusTotal API Key**: Optional but recommended
   - Free community tier includes URL scanning
   - No payment required
   - Rate limits: 4 requests/minute for free tier

2. **Help Section**: Links and instructions for obtaining API key

### Environment Variables (Optional)

You can set your VirusTotal API key as an environment variable:

```bash
# Windows PowerShell
$env:VIRUSTOTAL_API_KEY = "your_api_key_here"
streamlit run app.py

# Linux/macOS
export VIRUSTOTAL_API_KEY="your_api_key_here"
streamlit run app.py
```

---

## 🐛 Troubleshooting

### "Invalid VirusTotal API Key"
- **Solution**: Verify your API key is correct and active
- Visit: https://www.virustotal.com/gui/home/upload
- Check if your account is still in good standing

### "VirusTotal API Request Timed Out"
- **Solution**: Try again in a few seconds; check your internet connection
- VirusTotal servers may be experiencing high load

### "WHOIS Connection Failed"
- **Solution**: This is normal for some domains with private WHOIS
- PhishShield will continue analysis using other methods

### "URL Not Found in VirusTotal Database"
- **Solution**: PhishShield will automatically submit it for scanning
- Check back in 5-10 minutes for results

### Port 8501 Already in Use
- **Solution**: Run on a different port:
```bash
streamlit run app.py --server.port 8502
```

---

## 📈 Performance Metrics

- **Local Analysis**: ~100ms
- **VirusTotal Lookup**: ~2-3 seconds (depends on API response)
- **WHOIS Lookup**: ~1-2 seconds
- **Total Analysis Time**: ~3-5 seconds

---

## 📚 Dependencies

| Package | Version | Purpose |
|---------|---------|---------|
| streamlit | 1.40.1+ | Web dashboard UI |
| requests | 2.32.3+ | HTTP requests to APIs |
| python-whois | 0.9.3+ | WHOIS domain data lookup |
| difflib | (stdlib) | String similarity matching |

---

## 🔮 Future Enhancements

- Machine learning-based URL classification trained on phishing datasets
- Support for additional threat intelligence APIs (URLhaus, Shodan, etc.)
- Historical URL tracking and analytics dashboard
- Batch URL analysis and reporting
- Email attachment scanning
- Browser plugin for real-time warnings

---

## 📄 License & Disclaimer

**Educational & Research Use Only**

This tool is provided as-is for security research, educational purposes, and authorized testing only. 

⚠️ **DISCLAIMER**:
- All analyses are probabilistic estimates, not guarantees
- Always verify suspicious URLs through official channels
- Users are responsible for their own security practices
- Do not use for unauthorized access or malicious purposes
- Always obtain proper authorization before testing URLs

---

## 🤝 Contributing

To extend PhishShield:

1. **Add New Threat Indicators**: Extend `PHISHING_KEYWORDS` or `LEGITIMATE_BRANDS`
2. **Integrate More APIs**: Add functions following the pattern of `get_virustotal_report()`
3. **Improve UI**: Customize the Streamlit dashboard in the `main()` function
4. **Enhance Documentation**: Submit improvements to this README

---

## 👨‍💼 About

**PhishShield** is a production-ready security analysis tool built with enterprise-grade error handling, comprehensive documentation, and professional UX standards.

Engineered by a Senior Cybersecurity Engineer with expertise in threat intelligence, API integration, and secure Python development.

---

## 📞 Support

For issues or questions:
1. Check the **Troubleshooting** section above
2. Verify all dependencies are installed correctly
3. Test your VirusTotal API key at: https://www.virustotal.com/api/v3/urls/

---

**Last Updated**: June 2026  
**Version**: 1.0 Production Release
