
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

    {
        "name": "HTTP URL with Sensitive Information Request",
        "category": "Data Security",
        "weight": 25,
        "patterns": [],
        "reason": "The website uses an unencrypted HTTP connection while the reported information request involves sensitive data."
    },

    {
        "name": "Password Requested",
        "category": "Credential Theft",
        "weight": 18,
        "patterns": [],
        "reason": "The user reports that the website requests a password. Verify the website's identity before entering credentials."
    },

    {
        "name": "OTP or Verification Code Requested",
        "category": "Credential Theft",
        "weight": 25,
        "patterns": [],
        "reason": "The user reports that the website requests an OTP or verification code. Never share an OTP with an unverified website."
    },

    {
        "name": "Banking or UPI Details Requested",
        "category": "Payment Fraud",
        "weight": 25,
        "patterns": [],
        "reason": "The user reports that the website requests banking or UPI information. Verify the destination independently."
    },

    {
        "name": "Card Information Requested",
        "category": "Financial Information Theft",
        "weight": 22,
        "patterns": [],
        "reason": "The user reports that the website requests credit or debit card details."
    },

    {
        "name": "Identity Documents Requested",
        "category": "Identity Theft",
        "weight": 20,
        "patterns": [],
        "reason": "The user reports that the website requests sensitive identity documents such as Aadhaar or PAN."
    },

    {
        "name": "Personal Information Requested",
        "category": "Identity Theft",
        "weight": 12,
        "patterns": [],
        "reason": "The user reports that the website requests personal information. Check whether the request is necessary and legitimate."
    },

    {
        "name": "Suspicious Promotional or Urgency Content",
        "category": "Social Engineering",
        "weight": 15,
        "patterns": [],
        "reason": "The reported page content contains urgency, reward or account-warning language commonly used in social engineering."
    },

]


# ==========================================================
# HELPER FUNCTIONS
# ==========================================================

def _normalize_url(url: str) -> str:
    url = (url or "").strip()

    if not url:
        raise ValueError("Website URL cannot be empty.")

    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url):
        url = "https://" + url

    parsed = urlparse(url)

    if parsed.scheme.lower() not in {"http", "https"}:
        raise ValueError("Only HTTP and HTTPS website URLs are supported.")

    if not parsed.hostname:
        raise ValueError("Please enter a valid website URL.")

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

    try:
        ipaddress.ip_address(hostname)
        has_ip = True
    except ValueError:
        has_ip = False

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

    requested_information = requested_information or []

    if not isinstance(requested_information, list):
        raise ValueError("Requested information must be a list.")

    if len(requested_information) < 1 or len(requested_information) > 3:
        raise ValueError("Please select between 1 and 3 information types.")

    allowed_information = {
        "Password",
        "OTP / Verification code",
        "Mobile number",
        "Personal information",
        "Bank account details",
        "Credit / Debit card",
        "UPI / Payment",
        "Aadhaar / PAN",
        "File download",
    }

    invalid_items = set(requested_information) - allowed_information

    if invalid_items:
        raise ValueError("Invalid requested information selection.")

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

        if rule["patterns"]:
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
            12,
            RULES[0]["reason"],
            parsed.scheme
        )

    # ------------------------------------------------------
    # IP address
    # ------------------------------------------------------

    if features["has_ip_address"]:
        add_finding(
            "IP Address Used Instead of Domain",
            "Suspicious URL Structure",
            22,
            RULES[1]["reason"],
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
            RULES[2]["reason"],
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
            RULES[3]["reason"],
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
            RULES[4]["reason"],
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
            RULES[5]["reason"],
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
            RULES[6]["reason"],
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
            RULES[7]["reason"],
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
            RULES[8]["reason"],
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
            RULES[9]["reason"],
            parsed.port
        )

    # ------------------------------------------------------
    # Brand impersonation
    # ------------------------------------------------------

    for brand in TRUSTED_BRAND_DOMAINS:

        brand_in_hostname = bool(
            re.search(rf"(^|[.-]){re.escape(brand)}([.-]|$)", hostname)
        )

        if brand_in_hostname and not _brand_domain_matches(brand, hostname):
            add_finding(
                "Brand Name in Unrelated Domain",
                "Brand Impersonation",
                25,
                RULES[10]["reason"],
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
            RULES[11]["reason"],
            hostname
        )

    # ------------------------------------------------------
    # User-reported information requests
    # ------------------------------------------------------

    if "Password" in requested_information:
        add_finding(
            "Password Requested",
            "Credential Theft",
            18,
            RULES[20]["reason"],
            "User-reported selection"
        )

    if "OTP / Verification code" in requested_information:
        add_finding(
            "OTP or Verification Code Requested",
            "Credential Theft",
            25,
            RULES[21]["reason"],
            "User-reported selection"
        )

    if any(item in requested_information for item in [
        "Bank account details", "UPI / Payment"
    ]):
        add_finding(
            "Banking or UPI Details Requested",
            "Payment Fraud",
            25,
            RULES[22]["reason"],
            "User-reported selection"
        )

    if "Credit / Debit card" in requested_information:
        add_finding(
            "Card Information Requested",
            "Financial Information Theft",
            22,
            RULES[23]["reason"],
            "User-reported selection"
        )

    if "Aadhaar / PAN" in requested_information:
        add_finding(
            "Identity Documents Requested",
            "Identity Theft",
            20,
            RULES[24]["reason"],
            "User-reported selection"
        )

    if any(item in requested_information for item in [
        "Personal information", "Mobile number"
    ]):
        add_finding(
            "Personal Information Requested",
            "Identity Theft",
            12,
            RULES[25]["reason"],
            "User-reported selection"
        )

    if "File download" in requested_information:
        add_finding(
            "File Download Requested",
            "Malicious Download",
            15,
            "The user reports that the website offers a file download. Verify the file and its source before downloading.",
            "User-reported selection"
        )

    # ------------------------------------------------------
    # Additional user-provided page details
    # ------------------------------------------------------

    details = (additional_details or "").strip()

    if details:
        spam_patterns = [
            r"\b(urgent|act now|immediately|limited time|expires today)\b",
            r"\b(you have won|claim your prize|free reward|lottery winner)\b",
            r"\b(account suspended|account blocked|verify immediately)\b",
            r"\b(pay now|processing fee|claim fee|refund fee)\b",
        ]

        if any(
            re.search(pattern, details, re.IGNORECASE)
            for pattern in spam_patterns
        ):
            add_finding(
                "Suspicious Promotional or Urgency Content",
                "Social Engineering",
                15,
                RULES[26]["reason"],
                details[:200]
            )

    # ------------------------------------------------------
    # HTTP + sensitive information combination
    # ------------------------------------------------------

    sensitive_information = {
        "Password",
        "OTP / Verification code",
        "Bank account details",
        "Credit / Debit card",
        "UPI / Payment",
        "Aadhaar / PAN",
    }

    if (
        parsed.scheme.lower() == "http"
        and any(item in sensitive_information for item in requested_information)
    ):
        add_finding(
            "HTTP URL with Sensitive Information Request",
            "Data Security",
            25,
            RULES[19]["reason"],
            "HTTP + user-reported sensitive information request"
        )

    # ------------------------------------------------------
    # Calculate cybersecurity score
    # ------------------------------------------------------

    total_score = sum(finding["points"] for finding in findings)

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

    recommended_actions = []

    if cybersecurity_score >= 70:
        recommended_actions.extend([
            "Avoid interacting with this website.",
            "Do not enter passwords, OTPs, or banking details.",
            "Do not download files from this website.",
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
    # Final response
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


# Optional alias for callers that prefer this function name.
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
