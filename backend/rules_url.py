
import re
import ipaddress
from urllib.parse import urlparse, unquote
from typing import Any


# ==========================================================
# SENTINEL AI - WEBSITE CYBERSECURITY RULE ENGINE
# Website URL-based threat detection using regex and if-else
# ==========================================================


SUSPICIOUS_TLDS = {
    "xyz", "top", "click", "work", "country", "party",
    "gq", "tk", "ml", "cf", "ga", "buzz", "monster",
    "rest", "loan", "zip", "mov"
}

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl",
    "cutt.ly", "rb.gy", "is.gd", "rebrand.ly",
    "ow.ly", "shorturl.at"
}

TRUSTED_BRAND_DOMAINS = {
    "google": ["google.com"],
    "microsoft": ["microsoft.com", "microsoftonline.com"],
    "apple": ["apple.com"],
    "amazon": ["amazon.com", "amazon.in"],
    "paypal": ["paypal.com"],
    "facebook": ["facebook.com", "fb.com"],
    "instagram": ["instagram.com"],
    "netflix": ["netflix.com"],
    "hdfc": ["hdfcbank.com"],
    "icici": ["icicibank.com"],
    "sbi": ["sbi.co.in", "onlinesbi.sbi"],
    "axis": ["axisbank.com"],
    "kotak": ["kotak.com"],
    "phonepe": ["phonepe.com"],
    "paytm": ["paytm.com"],
    "linkedin": ["linkedin.com"],
}

SUSPICIOUS_KEYWORDS = [
    "login", "verify", "verification", "secure",
    "update", "account", "password", "signin",
    "confirm", "wallet", "banking", "otp",
    "reward", "prize", "claim", "refund",
    "free", "urgent", "suspended", "unlock",
    "payment", "validate", "authenticate"
]


# ==========================================================
# FRONTEND INFORMATION OPTIONS
# These values must match Website.vue exactly.
# ==========================================================

ALLOWED_INFORMATION = {
    "Username / Email Address",
    "Password / Login Credentials",
    "OTP / Verification Code",
    "Mobile Number",
    "Personal Information",
    "Bank Account Details",
    "Debit / Credit Card Details",
    "UPI ID / Payment Information",
    "Identity Documents (Aadhaar / PAN)",
    "File Download / Application Installation",
    "Browser Permissions (Camera / Microphone / Location)",
    "Other / Not Sure",
}


# ==========================================================
# RULE DEFINITIONS
# ==========================================================

RULES = [

    {
        "name": "Unencrypted HTTP Connection",
        "category": "Connection Security",
        "weight": 12,
        "patterns": [],
        "reason": "The website uses HTTP instead of HTTPS. Information exchanged with the website may not be encrypted."
    },

    {
        "name": "IP Address Used Instead of Domain",
        "category": "Suspicious URL Structure",
        "weight": 22,
        "patterns": [],
        "reason": "The website uses a direct IP address instead of a conventional domain name."
    },

    {
        "name": "Suspicious Domain Extension",
        "category": "Domain Reputation",
        "weight": 12,
        "patterns": [],
        "reason": "The website uses a domain extension that deserves additional scrutiny. This alone does not prove malicious activity."
    },

    {
        "name": "Excessively Long URL",
        "category": "Suspicious URL Structure",
        "weight": 10,
        "patterns": [],
        "reason": "The URL is unusually long and may contain excessive parameters or deceptive content."
    },

    {
        "name": "Suspicious Keywords in URL",
        "category": "Phishing Indicator",
        "weight": 12,
        "patterns": [],
        "reason": "The URL contains words commonly associated with account verification, credential collection, rewards or payment scams."
    },

    {
        "name": "URL Contains @ Symbol",
        "category": "URL Manipulation",
        "weight": 20,
        "patterns": [],
        "reason": "The URL contains an @ symbol, which can be used to confuse users about the actual destination hostname."
    },

    {
        "name": "Multiple Subdomains",
        "category": "Suspicious URL Structure",
        "weight": 10,
        "patterns": [],
        "reason": "The domain contains an unusually large number of subdomains, which may be used to disguise the actual website."
    },

    {
        "name": "Multiple Hyphens in Domain",
        "category": "Domain Reputation",
        "weight": 8,
        "patterns": [],
        "reason": "The domain contains multiple hyphens, a pattern sometimes used in deceptive or imitation websites."
    },

    {
        "name": "URL Shortener Detected",
        "category": "Redirect Risk",
        "weight": 15,
        "patterns": [],
        "reason": "The URL uses a shortening service that hides the final destination. Inspect the destination before opening it."
    },

    {
        "name": "Suspicious Port Number",
        "category": "Connection Security",
        "weight": 12,
        "patterns": [],
        "reason": "The website URL uses a non-standard port number that should be investigated."
    },

    {
        "name": "Brand Name in Unrelated Domain",
        "category": "Brand Impersonation",
        "weight": 25,
        "patterns": [],
        "reason": "A recognizable brand name appears in a domain that does not match the configured official domain."
    },

    {
        "name": "Domain Contains Excessive Digits",
        "category": "Domain Reputation",
        "weight": 10,
        "patterns": [],
        "reason": "The domain contains an unusually high number of digits, which can occur in deceptive or automatically generated domains."
    },

    {
        "name": "Suspicious File Download URL",
        "category": "Malicious Download",
        "weight": 22,
        "patterns": [
            r"\.(exe|scr|bat|cmd|ps1|vbs|js|jar|msi|apk|hta)(?:$|[?#])"
        ],
        "reason": "The URL points to a potentially executable or installable file. Unexpected downloads should not be opened."
    },

    {
        "name": "Credential Collection in URL",
        "category": "Credential Theft",
        "weight": 18,
        "patterns": [
            r"\b(login|signin|verify|password|credential|authenticate|"
            r"account[-_]?verify|secure[-_]?login)\b"
        ],
        "reason": "The URL contains account or credential-related terms commonly seen in phishing links."
    },

    {
        "name": "Payment and Banking Keywords",
        "category": "Payment Fraud",
        "weight": 18,
        "patterns": [
            r"\b(bank|banking|payment|upi|wallet|refund|"
            r"card[-_]?verify|payment[-_]?confirm)\b"
        ],
        "reason": "The URL contains banking or payment-related terms that may be used in fraudulent payment pages."
    },

    {
        "name": "Reward and Prize Keywords",
        "category": "Reward Fraud",
        "weight": 15,
        "patterns": [
            r"\b(free[-_]?gift|prize|winner|reward|"
            r"cashback|lottery|claim[-_]?now)\b"
        ],
        "reason": "The URL contains reward or prize-related terms that may be used to lure users into fraudulent websites."
    },

    {
        "name": "Suspicious Redirect Parameters",
        "category": "URL Manipulation",
        "weight": 15,
        "patterns": [
            r"(?:redirect|return|returnurl|next|continue|"
            r"redirect_url|url)=https?%3a"
        ],
        "reason": "The URL contains encoded external redirect parameters that could redirect users to an unexpected destination."
    },

    {
        "name": "URL Contains Encoded Characters",
        "category": "URL Manipulation",
        "weight": 8,
        "patterns": [
            r"%[0-9a-fA-F]{2}"
        ],
        "reason": "The URL contains encoded characters. This is common on legitimate websites too, but may conceal parts of a suspicious destination."
    },

    {
        "name": "Suspicious Double Slash in Path",
        "category": "URL Manipulation",
        "weight": 8,
        "patterns": [
            r"https?://[^/]+//"
        ],
        "reason": "The URL contains an unusual double-slash path structure that should be checked."
    },
]


# ==========================================================
# HELPER FUNCTIONS
# ==========================================================


def _normalize_url(url: str) -> str:
    url = (url or "").strip()

    if not url:
        raise ValueError("Website URL cannot be empty.")

    # Add HTTPS only when the user has not supplied a protocol.
    has_protocol = bool(
        re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*:", url)
    )

    if not has_protocol:
        url = "https://" + url

    parsed = urlparse(url)

    if not parsed.scheme:
        raise ValueError("Please enter a valid URL.")

    # HTTP and HTTPS must have a valid hostname.
    if parsed.scheme.lower() in {"http", "https"} and not parsed.hostname:
        raise ValueError("Please enter a valid website URL.")

    # Other schemes are accepted for security analysis.
    # Examples: ftp://, file://, javascript:, data:
    try:
        parsed.port
    except ValueError:
        raise ValueError("Website URL contains an invalid port number.")

    return url


def _is_ip_address(hostname: str) -> bool:
    try:
        ipaddress.ip_address(hostname)
        return True
    except ValueError:
        return False


def _get_registered_domain(hostname: str) -> str:
    """
    Basic domain extraction for common two-label public suffixes.
    For production, use a Public Suffix List library.
    """
    parts = hostname.lower().split(".")

    if len(parts) >= 3 and ".".join(parts[-2:]) in {
        "co.in", "com.in", "net.in", "org.in",
        "co.uk", "com.au", "co.nz"
    }:
        return ".".join(parts[-3:])

    return ".".join(parts[-2:]) if len(parts) >= 2 else hostname


def _brand_domain_matches(brand: str, hostname: str) -> bool:
    registered_domain = _get_registered_domain(hostname)

    return any(
        registered_domain == trusted
        for trusted in TRUSTED_BRAND_DOMAINS.get(brand, [])
    )


def _extract_url_features(url: str) -> dict[str, Any]:
    parsed = urlparse(url)
    hostname = (parsed.hostname or "").lower()

    labels = hostname.split(".") if hostname else []

    try:
        port = parsed.port
    except ValueError:
        port = None

    has_ip = _is_ip_address(hostname)

    tld = labels[-1] if labels else ""

    return {
        "protocol": parsed.scheme.lower(),
        "hostname": hostname,
        "domain": _get_registered_domain(hostname),
        "url_length": len(url),
        "has_ip_address": int(has_ip),
        "subdomain_count": max(0, len(labels) - 2),
        "suspicious_keyword_count": sum(
            1 for word in SUSPICIOUS_KEYWORDS
            if word in url.lower()
        ),
        "has_at_symbol": int("@" in url),
        "has_hyphen_in_hostname": int("-" in hostname),
        "uses_shortener": int(hostname in URL_SHORTENERS),
        "tld": tld,
        "port": port or (443 if parsed.scheme == "https" else 80),
    }


# ==========================================================
# MAIN WEBSITE CYBERSECURITY ENGINE
# ==========================================================

def analyze_website_security(
    url: str,
    requested_information: list[str] | None = None,
    additional_details: str = ""
) -> dict[str, Any]:

    url = _normalize_url(url)

    if requested_information is None:
        requested_information = []

    if not isinstance(requested_information, list):
        raise ValueError("Requested information must be a list.")

    if len(requested_information) < 1 or len(requested_information) > 3:
        raise ValueError("Please select between 1 and 3 information types.")

    if any(not isinstance(item, str) for item in requested_information):
        raise ValueError("Each requested information selection must be text.")

    if len(set(requested_information)) != len(requested_information):
        raise ValueError("Duplicate information selections are not allowed.")

    invalid_items = set(requested_information) - ALLOWED_INFORMATION

    if invalid_items:
        raise ValueError(
            "Invalid requested information selection: "
            + ", ".join(sorted(invalid_items))
        )

    parsed = urlparse(url)
    hostname = (parsed.hostname or "").lower()
    full_url = unquote(url)

    features = _extract_url_features(url)

    findings = []
    detected_rule_names = set()

    def add_finding(name, category, weight, reason, evidence=None):
        if name in detected_rule_names:
            return

        finding = {
            "indicator": name,
            "category": category,
            "points": weight,
            "reason": reason,
        }

        if evidence:
            finding["evidence"] = str(evidence)[:240]

        findings.append(finding)
        detected_rule_names.add(name)

    # ------------------------------------------------------
    # Regex-based URL rules
    # ------------------------------------------------------

    for rule in RULES:
        for pattern in rule["patterns"]:
            if re.search(pattern, full_url, flags=re.IGNORECASE):
                add_finding(
                    rule["name"],
                    rule["category"],
                    rule["weight"],
                    rule["reason"],
                    url
                )
                break

    # ------------------------------------------------------
    # HTTP / HTTPS
    # ------------------------------------------------------

    
    if parsed.scheme.lower() == "http":
        add_finding(
            "Unencrypted HTTP Connection",
            "Connection Security",
            20,
            "The website uses HTTP instead of HTTPS. The connection does not provide HTTPS transport encryption, so information exchanged may be exposed or modified.",
            parsed.scheme
        )


    
    # ------------------------------------------------------
    # UNSUPPORTED OR DANGEROUS URL PROTOCOLS
    # ------------------------------------------------------

    protocol = parsed.scheme.lower()

    dangerous_protocols = {
        "javascript", "data", "file", "vbscript"
    }

    if protocol in dangerous_protocols:
        add_finding(
            "Dangerous URL Protocol Detected",
            "Protocol Security",
            40,
            f"The URL uses the '{protocol}:' protocol instead of a normal website connection. This protocol can be used in unsafe contexts and should not be opened as a regular website.",
            protocol
        )

    elif protocol not in {"http", "https"}:
        add_finding(
            "Unsupported Website Protocol",
            "Protocol Security",
            30,
            f"The URL uses the '{protocol}:' protocol instead of HTTP or HTTPS. Its destination and behaviour should be verified before interacting with it.",
            protocol
        )


    # ------------------------------------------------------
    # IP address
    # ------------------------------------------------------

    if features["has_ip_address"]:
        add_finding(
            "IP Address Used Instead of Domain",
            "Suspicious URL Structure",
            22,
            "The website uses a direct IP address instead of a conventional domain name.",
            hostname
        )

    # ------------------------------------------------------
    # Suspicious TLD
    # ------------------------------------------------------

    if features["tld"] in SUSPICIOUS_TLDS:
        add_finding(
            "Suspicious Domain Extension",
            "Domain Reputation",
            12,
            "The website uses a domain extension that deserves additional scrutiny. This alone does not prove malicious activity.",
            features["tld"]
        )

    # ------------------------------------------------------
    # URL length
    # ------------------------------------------------------

    if len(url) > 100:
        add_finding(
            "Excessively Long URL",
            "Suspicious URL Structure",
            10,
            "The URL is unusually long and may contain excessive parameters or deceptive content.",
            f"URL length: {len(url)}"
        )

    # ------------------------------------------------------
    # Suspicious keywords
    # ------------------------------------------------------

    matched_keywords = [
        word for word in SUSPICIOUS_KEYWORDS
        if word in full_url.lower()
    ]

    if len(matched_keywords) >= 2:
        add_finding(
            "Suspicious Keywords in URL",
            "Phishing Indicator",
            12,
            "The URL contains words commonly associated with account verification, credential collection, rewards or payment scams.",
            ", ".join(matched_keywords[:10])
        )

    # ------------------------------------------------------
    # @ symbol
    # ------------------------------------------------------

    if "@" in url:
        add_finding(
            "URL Contains @ Symbol",
            "URL Manipulation",
            20,
            "The URL contains an @ symbol, which can be used to confuse users about the actual destination hostname.",
            url
        )

    # ------------------------------------------------------
    # Subdomains
    # ------------------------------------------------------

    if features["subdomain_count"] >= 3:
        add_finding(
            "Multiple Subdomains",
            "Suspicious URL Structure",
            10,
            "The domain contains an unusually large number of subdomains, which may be used to disguise the actual website.",
            hostname
        )

    # ------------------------------------------------------
    # Hyphens
    # ------------------------------------------------------

    if hostname.count("-") >= 2:
        add_finding(
            "Multiple Hyphens in Domain",
            "Domain Reputation",
            8,
            "The domain contains multiple hyphens, a pattern sometimes used in deceptive or imitation websites.",
            hostname
        )

    # ------------------------------------------------------
    # URL shorteners
    # ------------------------------------------------------

    if features["uses_shortener"]:
        add_finding(
            "URL Shortener Detected",
            "Redirect Risk",
            15,
            "The URL uses a shortening service that hides the final destination. Inspect the destination before opening it.",
            hostname
        )

    # ------------------------------------------------------
    # Suspicious ports
    # ------------------------------------------------------

    if parsed.port and parsed.port not in {80, 443}:
        add_finding(
            "Suspicious Port Number",
            "Connection Security",
            12,
            "The website URL uses a non-standard port number that should be investigated.",
            parsed.port
        )

    # ------------------------------------------------------
    # Brand impersonation
    # ------------------------------------------------------

    for brand in TRUSTED_BRAND_DOMAINS:

        brand_in_hostname = bool(
            re.search(
                rf"(^|[.-]){re.escape(brand)}([.-]|$)",
                hostname
            )
        )

        if brand_in_hostname and not _brand_domain_matches(brand, hostname):
            add_finding(
                "Brand Name in Unrelated Domain",
                "Brand Impersonation",
                25,
                "A recognizable brand name appears in a domain that does not match the configured official domain.",
                hostname
            )
            break

    # ------------------------------------------------------
    # Excessive digits in hostname
    # ------------------------------------------------------

    digit_count = sum(character.isdigit() for character in hostname)

    if digit_count >= 5:
        add_finding(
            "Domain Contains Excessive Digits",
            "Domain Reputation",
            10,
            "The domain contains an unusually high number of digits, which can occur in deceptive or automatically generated domains.",
            hostname
        )

    # ------------------------------------------------------
    # USER-REPORTED INFORMATION REQUESTS
    # All 12 frontend options are handled here.
    # ------------------------------------------------------

    # 1. Username / Email Address

    if "Username / Email Address" in requested_information:
        add_finding(
            "Username or Email Address Requested",
            "Credential Collection",
            8,
            "The website requests a username or email address. Verify that the website is legitimate before providing account information.",
            "User-reported selection"
        )

    # 2. Password / Login Credentials

    if "Password / Login Credentials" in requested_information:
        add_finding(
            "Password or Login Credentials Requested",
            "Credential Theft",
            18,
            "The website requests login credentials. Verify the website's identity before entering your password.",
            "User-reported selection"
        )

    # 3. OTP / Verification Code

    if "OTP / Verification Code" in requested_information:
        add_finding(
            "OTP or Verification Code Requested",
            "Credential Theft",
            25,
            "The website requests an OTP or verification code. Never share an OTP with an unverified website.",
            "User-reported selection"
        )

    # 4. Mobile Number

    if "Mobile Number" in requested_information:
        add_finding(
            "Mobile Number Requested",
            "Personal Information Collection",
            12,
            "The website requests a mobile number. Check whether providing this information is necessary and legitimate.",
            "User-reported selection"
        )

    # 5. Personal Information

    if "Personal Information" in requested_information:
        add_finding(
            "Personal Information Requested",
            "Identity Theft",
            12,
            "The website requests personal information. Check whether the request is necessary and legitimate.",
            "User-reported selection"
        )

    # 6. Bank Account Details

    if "Bank Account Details" in requested_information:
        add_finding(
            "Bank Account Details Requested",
            "Payment Fraud",
            25,
            "The website requests bank account information. Verify the destination independently before sharing financial details.",
            "User-reported selection"
        )

    # 7. Debit / Credit Card Details

    if "Debit / Credit Card Details" in requested_information:
        add_finding(
            "Debit or Credit Card Details Requested",
            "Financial Information Theft",
            22,
            "The website requests debit or credit card details. Verify the website before entering financial information.",
            "User-reported selection"
        )

    # 8. UPI ID / Payment Information

    if "UPI ID / Payment Information" in requested_information:
        add_finding(
            "UPI or Payment Information Requested",
            "Payment Fraud",
            25,
            "The website requests UPI or payment information. Be cautious of unexpected payment or collect requests.",
            "User-reported selection"
        )

    # 9. Identity Documents (Aadhaar / PAN)

    if "Identity Documents (Aadhaar / PAN)" in requested_information:
        add_finding(
            "Identity Documents Requested",
            "Identity Theft",
            20,
            "The website requests sensitive identity documents such as Aadhaar or PAN. Verify the organization before uploading them.",
            "User-reported selection"
        )

    # 10. File Download / Application Installation

    if "File Download / Application Installation" in requested_information:
        add_finding(
            "File Download or Application Installation Offered",
            "Malicious Download",
            15,
            "The website offers a file download or application installation. Verify the source and inspect files before opening or installing them.",
            "User-reported selection"
        )

    # 11. Browser Permissions

    if "Browser Permissions (Camera / Microphone / Location)" in requested_information:
        add_finding(
            "Browser Permissions Requested",
            "Privacy and Permission Risk",
            10,
            "The website reportedly requests access to camera, microphone or location. Grant permissions only when they are necessary and expected.",
            "User-reported selection"
        )

    # 12. Other / Not Sure

    # This option is accepted but does not automatically add threat points.
    # Additional details can still be inspected by the rules below.

    # ------------------------------------------------------
    # ADDITIONAL USER-PROVIDED PAGE DETAILS
    # ------------------------------------------------------

    details = (additional_details or "").strip()

    if details:
        spam_patterns = [
            r"\b(urgent|act now|immediately|limited time|expires today)\b",
            r"\b(you have won|claim your prize|free reward|lottery winner)\b",
            r"\b(account suspended|account blocked|verify immediately)\b",
            r"\b(pay now|processing fee|claim fee|refund fee)\b",
            r"\b(share|send|provide|enter|submit)\b.{0,40}\b(otp|password|bank details|card details)\b",
            r"\b(otp|password|bank details|card details)\b.{0,40}\b(share|send|provide|enter|submit)\b",
        ]

        if any(
            re.search(pattern, details, re.IGNORECASE)
            for pattern in spam_patterns
        ):
            add_finding(
                "Suspicious Promotional or Urgency Content",
                "Social Engineering",
                15,
                "The reported page content contains urgency, reward or sensitive-information request language commonly associated with social engineering.",
                details[:200]
            )

    # ------------------------------------------------------
    # HTTP + SENSITIVE INFORMATION COMBINATION
    # ------------------------------------------------------

    sensitive_information = {
        "Username / Email Address",
        "Password / Login Credentials",
        "OTP / Verification Code",
        "Mobile Number",
        "Personal Information",
        "Bank Account Details",
        "Debit / Credit Card Details",
        "UPI ID / Payment Information",
        "Identity Documents (Aadhaar / PAN)",
    }

    if (
        parsed.scheme.lower() == "http"
        and any(
            item in sensitive_information
            for item in requested_information
        )
    ):
        add_finding(
            "HTTP URL with Sensitive Information Request",
            "Data Security",
            25,
            "The website uses an unencrypted HTTP connection while the reported information request involves personal, account or financial information.",
            "HTTP + user-reported information request"
        )

    # ------------------------------------------------------
    # CALCULATE CYBERSECURITY SCORE
    # ------------------------------------------------------

    total_score = sum(
        finding["points"] for finding in findings
    )

    cybersecurity_score = min(total_score, 100)

    if cybersecurity_score >= 70:
        risk_level = "High Risk"

    elif cybersecurity_score >= 35:
        risk_level = "Medium Risk"

    elif cybersecurity_score > 0:
        risk_level = "Low Risk"

    else:
        risk_level = "No Rules Triggered"

    if findings:
        reasons = [
            finding["reason"]
            for finding in findings
        ]

        classification = "Suspicious"

    else:
        reasons = [
            "No configured website cybersecurity rules were triggered."
        ]

        classification = "No Threat Indicators Detected"

    # ------------------------------------------------------
    # RECOMMENDED ACTIONS
    # ------------------------------------------------------

    recommended_actions = []

    if cybersecurity_score >= 70:
        recommended_actions.extend([
            "Avoid interacting with this website.",
            "Do not enter passwords, OTPs, or banking details.",
            "Do not download or install files from this website.",
            "Verify the website through its official domain."
        ])

    elif cybersecurity_score >= 35:
        recommended_actions.extend([
            "Verify the domain before entering information.",
            "Avoid sharing sensitive information until verified.",
            "Check the website through an independent trusted source."
        ])

    elif cybersecurity_score > 0:
        recommended_actions.extend([
            "Review the detected indicators carefully.",
            "Verify the website identity before submitting information."
        ])

    else:
        recommended_actions.extend([
            "No configured rules detected a clear threat.",
            "Continue to verify the website before sharing sensitive information."
        ])

    # ------------------------------------------------------
    # FINAL RESPONSE
    # ------------------------------------------------------

    return {
        "success": True,
        "engine": "SENTINEL AI Website Cybersecurity Engine",

        "url": url,
        "domain": hostname,
        "protocol": features["protocol"].upper(),

        "score": cybersecurity_score,
        "cybersecurity_threat_score": cybersecurity_score,
        "risk_level": risk_level,
        "classification": classification,

        "total_rules_triggered": len(findings),

        "detected_categories": list(
            dict.fromkeys(
                finding["category"] for finding in findings
            )
        ),

        "findings": findings,
        "reasons": reasons,
        "recommended_actions": recommended_actions,

        "requested_information": requested_information,

        "url_features": features,

        "disclaimer": (
            "This is a heuristic rule-based assessment, not a calibrated probability. "
            "User-selected information requests are not independently verified. "
            "No live webpage inspection, DNS, WHOIS, SSL certificate validation, "
            "or external URL reputation checks are performed. HTTPS does not "
            "guarantee that a website is safe."
        )
    }


# ==========================================================
# OPTIONAL FUNCTION ALIAS
# ==========================================================

def analyze_website_url(
    url: str,
    requested_information: list[str] | None = None,
    additional_details: str = ""
) -> dict[str, Any]:

    return analyze_website_security(
        url,
        requested_information,
        additional_details
    )
