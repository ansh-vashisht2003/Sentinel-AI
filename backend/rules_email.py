import re
from email.utils import parseaddr
from difflib import SequenceMatcher
from typing import Any


# ==========================================================
# SENTINEL AI - EMAIL CYBERSECURITY RULE ENGINE
# Email-based threat detection using regex and if-else
# ==========================================================

# Known domains are used only for local pattern comparison.
# Expand this list when you add more organizations to SENTINEL AI.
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
    "adobe": ["adobe.com"],
    "dhl": ["dhl.com"],
    "fedex": ["fedex.com"],
}

FREE_EMAIL_DOMAINS = [
    "gmail.com", "googlemail.com", "yahoo.com", "yahoo.co.in",
    "outlook.com", "hotmail.com", "live.com", "icloud.com",
    "aol.com", "proton.me", "protonmail.com", "mail.com",
]

SUSPICIOUS_TLDS = [
    "xyz", "top", "click", "work", "country", "party", "gq",
    "tk", "ml", "cf", "ga", "buzz", "monster", "rest", "loan",
]

OFFICIAL_CLAIM_PATTERNS = [
    r"\b(bank|banking|government|govt|income tax|tax department|"
    r"police|court|university|college|recruitment|recruiter|"
    r"human resources|hr team|payroll|official support|customer support)\b"
]

# Each rule follows the same structure as cybersecurity.py:
# name, category, weight, patterns, reason.
RULES = [
    {
        "name": "Display Name and Sender Address Mismatch",
        "category": "Sender Impersonation",
        "weight": 30,
        "patterns": [
            r"\b(hdfc|icici|sbi|axis bank|kotak|paypal|apple|google|"
            r"microsoft|amazon|netflix|instagram|facebook|linkedin|"
            r"government|income tax|police|hr team|human resources|"
            r"recruitment|security team|customer support)\b"
        ],
        "reason": "The display name claims to represent a recognizable organization, but the actual sender domain does not match its configured official domain."
    },
    {
        "name": "Lookalike or Typosquatted Sender Domain",
        "category": "Domain Spoofing",
        "weight": 30,
        "patterns": [
            r"\b(domain|sender address)\b"
        ],
        "reason": "The sender domain resembles a known organization domain and may use character substitutions such as rn/m, 0/o, or 1/l."
    },
    {
        "name": "Free Webmail Used for an Official Claim",
        "category": "Sender Reputation",
        "weight": 18,
        "patterns": [
            r"\b(bank|banking|government|govt|income tax|tax department|"
            r"police|court|university|college|recruitment|recruiter|"
            r"human resources|hr team|payroll|official support|customer support)\b"
        ],
        "reason": "A free webmail address is being used for an official, business, banking, recruitment, or government-related claim."
    },
    {
        "name": "Random-Looking Sender Address",
        "category": "Sender Reputation",
        "weight": 10,
        "patterns": [
            r"\b(sender username)\b"
        ],
        "reason": "The sender username contains an unusually long random-looking sequence or excessive digits."
    },
    {
        "name": "Suspicious Sender Domain Extension",
        "category": "Domain Reputation",
        "weight": 10,
        "patterns": [
            r"\.(xyz|top|click|work|country|party|gq|tk|ml|cf|ga|buzz|monster|rest|loan)\b"
        ],
        "reason": "The sender domain uses an extension that deserves additional scrutiny. Such extensions can also be used by legitimate websites."
    },
    {
        "name": "Deceptive Subdomain Structure",
        "category": "Domain Spoofing",
        "weight": 25,
        "patterns": [
            r"\b(paypal|google|microsoft|apple|amazon|hdfc|icici|sbi|"
            r"axisbank|netflix|instagram|facebook)\.(com|in)\."
        ],
        "reason": "A trusted brand name appears inside a longer domain. The actual domain is read from right to left; for example, paypal.com.verify-account.net belongs to verify-account.net."
    },
    {
        "name": "Digit-Heavy Sender Domain",
        "category": "Domain Reputation",
        "weight": 10,
        "patterns": [
            r"\b[a-z0-9-]*\d{4,}[a-z0-9-]*\.(com|net|org|in|xyz|top|info)\b"
        ],
        "reason": "The sender domain contains an unusually high number of digits, which can occur in throwaway or deceptive domains."
    },
    {
        "name": "Hyphen-Heavy Sender Domain",
        "category": "Domain Reputation",
        "weight": 8,
        "patterns": [
            r"\b[a-z0-9]+(?:-[a-z0-9]+){2,}\.(com|net|org|in|xyz|top|info)\b"
        ],
        "reason": "The sender domain contains multiple hyphen-separated labels, a pattern sometimes used to imitate trusted domains."
    },
    {
        "name": "IP Address Used as Sender Domain",
        "category": "Sender Reputation",
        "weight": 18,
        "patterns": [
            r"@[0-9]{1,3}(?:\.[0-9]{1,3}){3}\b"
        ],
        "reason": "The sender address uses an IP address instead of a conventional domain name."
    },
    {
        "name": "Different Reply or Contact Address",
        "category": "Email Routing",
        "weight": 15,
        "patterns": [
            r"\b(reply[- ]to|send (?:your )?reply|contact|respond to)\b"
        ],
        "reason": "The message asks the recipient to reply to or contact a different email address. Verify the alternate address independently."
    },
    {
        "name": "Suspicious Link",
        "category": "Phishing Indicator",
        "weight": 10,
        "patterns": [
            r"https?://[^\s<>()]+",
            r"\bwww\.[^\s<>()]+"
        ],
        "reason": "The email contains a link. Its destination has not been verified and should be inspected before opening."
    },
    {
        "name": "Shortened URL",
        "category": "Phishing Indicator",
        "weight": 15,
        "patterns": [
            r"\b(bit\.ly|tinyurl\.com|t\.co|goo\.gl|cutt\.ly|rb\.gy|"
            r"is\.gd|rebrand\.ly|ow\.ly)/[^\s<>()]+"
        ],
        "reason": "The email contains a shortened URL that hides its final destination."
    },
    {
        "name": "IP Address Used in Email Link",
        "category": "Phishing Indicator",
        "weight": 18,
        "patterns": [
            r"https?://(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?"
        ],
        "reason": "A link in the email points directly to an IP address instead of a normal website domain."
    },
    {
        "name": "Brand Name in Unrelated Link Domain",
        "category": "Brand Impersonation",
        "weight": 18,
        "patterns": [
            r"https?://[^\s/]*(paypal|hdfc|icici|sbi|apple|microsoft|"
            r"google|amazon|netflix|instagram|facebook)[^\s/]*/"
        ],
        "reason": "A link uses a recognizable brand name inside a domain that may not belong to that brand."
    },
    {
        "name": "Credential and Account Verification Request",
        "category": "Credential Theft",
        "weight": 22,
        "patterns": [
            r"\b(verify|confirm|validate|restore|unlock|reactivate)\b.{0,55}\b(account|password|login|identity|credentials)\b",
            r"\b(password|login credentials|security code|otp|one[- ]time password)\b.{0,45}\b(reply|send|share|provide|enter|submit)\b",
            r"\b(click|open|visit)\b.{0,35}\b(link|button|portal|page)\b.{0,45}\b(sign in|log in|verify|update)\b"
        ],
        "reason": "The email asks the recipient to verify an account or provide login credentials, passwords, or security codes."
    },
    {
        "name": "OTP Theft",
        "category": "Credential Theft",
        "weight": 25,
        "patterns": [
            r"\b(share|send|forward|tell|provide|reveal|enter|submit)\b.{0,45}\b(otp|one[- ]time password|verification code|login code)\b",
            r"\b(otp|one[- ]time password|verification code|login code)\b.{0,45}\b(share|send|forward|tell|provide|reveal|submit)\b"
        ],
        "reason": "The email attempts to obtain an OTP or verification code."
    },
    {
        "name": "Password and PIN Theft",
        "category": "Credential Theft",
        "weight": 25,
        "patterns": [
            r"\b(share|send|provide|reveal|tell|enter|submit)\b.{0,45}\b(password|passwd|upi pin|atm pin|cvv|passcode)\b",
            r"\b(password|upi pin|atm pin|cvv|passcode)\b.{0,45}\b(share|send|provide|reveal|submit)\b"
        ],
        "reason": "The email requests confidential authentication or banking credentials."
    },
    {
        "name": "Financial Fraud and Payment Request",
        "category": "Payment Fraud",
        "weight": 22,
        "patterns": [
            r"\b(send|transfer|pay|deposit)\b.{0,45}\b(money|cash|amount|rupees|rs\.?|inr|upi|funds)\b",
            r"\b(pay|transfer|deposit)\b.{0,35}\b(fee|charges|tax|processing|registration)\b",
            r"\b(advance payment|processing fee|claim fee|refund fee|wire transfer)\b",
            r"\b(send money|transfer money|make payment|pay now)\b"
        ],
        "reason": "The email contains a potentially fraudulent payment, fee, or money-transfer request."
    },
    {
        "name": "Bank Account or Payment Detail Change",
        "category": "Payment Fraud",
        "weight": 25,
        "patterns": [
            r"\b(change|update|replace|new|revised)\b.{0,50}\b(bank account|account number|beneficiary|payment details|wire instructions|upi id)\b"
        ],
        "reason": "The email announces or requests a change to payment or bank details. Confirm such changes using a separate trusted channel."
    },
    {
        "name": "Threat and Account Suspension",
        "category": "Social Engineering",
        "weight": 20,
        "patterns": [
            r"\b(account|sim|card|number)\b.{0,35}\b(blocked|suspended|deactivated|terminated)\b",
            r"\b(arrest|police action|legal action|lawsuit|fine|penalty)\b",
            r"\b(you will be arrested|we will block|account will be closed)\b",
            r"\b(last warning|final warning|serious consequences)\b"
        ],
        "reason": "The email uses threats or account suspension warnings to pressure the recipient."
    },
    {
        "name": "Urgency Manipulation",
        "category": "Social Engineering",
        "weight": 12,
        "patterns": [
            r"\b(immediately|urgent|right now|act now|hurry|without delay)\b",
            r"\b(within \d+ minutes|within \d+ hours|today only|expires today)\b",
            r"\b(verify immediately|respond immediately|limited time|final notice)\b"
        ],
        "reason": "The email creates urgency to influence the recipient's decision. Urgency alone is not proof of fraud."
    },
    {
        "name": "Personal Information Theft",
        "category": "Identity Theft",
        "weight": 20,
        "patterns": [
            r"\b(send|share|provide|upload|submit)\b.{0,50}\b(aadhaar|aadhar|pan card|passport|date of birth|bank details)\b",
            r"\b(send|share|provide|reveal)\b.{0,40}\b(address|identity proof|account number|personal details)\b",
            r"\b(credit card|debit card|cvv|social security number)\b.{0,40}\b(send|share|provide|enter|submit)\b"
        ],
        "reason": "The email requests sensitive personal, identity, or financial information."
    },
    {
        "name": "Fake Prize and Reward",
        "category": "Reward Fraud",
        "weight": 15,
        "patterns": [
            r"\b(you have won|you are a winner|congratulations.{0,30}won)\b",
            r"\b(claim your prize|claim your reward|lottery winner|free gift)\b",
            r"\b(lucky draw|cash prize|prize money|reward points)\b"
        ],
        "reason": "The email uses a prize or reward offer that may be designed to lure the recipient."
    },
    {
        "name": "Impersonation of Organization or Authority",
        "category": "Identity Deception",
        "weight": 18,
        "patterns": [
            r"\b(we are from|i am from|writing on behalf of)\b.{0,50}\b(bank|police|government|support|customer care|income tax)\b",
            r"\b(bank officer|bank representative|official support team|government officer|security department)\b",
            r"\b(rbi|income tax department|customs department)\b.{0,50}\b(verify|pay|submit|share|update)\b"
        ],
        "reason": "The email may be impersonating an organization, institution, or authority."
    },
    {
        "name": "Remote Access Manipulation",
        "category": "Device Compromise",
        "weight": 25,
        "patterns": [
            r"\b(install|download)\b.{0,40}\b(anydesk|teamviewer|remote access|apk|ultraviewer)\b",
            r"\b(enable|allow|give)\b.{0,30}\b(screen sharing|remote access)\b",
            r"\b(control your phone|access your device remotely)\b"
        ],
        "reason": "The email requests remote device access or installation of potentially unsafe software."
    },
    {
        "name": "Secrecy and Blackmail",
        "category": "Coercion",
        "weight": 20,
        "patterns": [
            r"\b(don't tell anyone|do not tell anyone|keep this secret|tell nobody)\b",
            r"\b(blackmail|pay or else|leak your photos|leak your information)\b",
            r"\b(we will expose you|we will publish|we will leak)\b"
        ],
        "reason": "The email uses secrecy, coercion, or blackmail tactics."
    },
    {
        "name": "Malicious or Executable Attachment",
        "category": "Malicious Attachment",
        "weight": 22,
        "patterns": [
            r"\b[\w.-]+\.(exe|scr|js|vbs|bat|cmd|ps1|hta|iso|img|jar|msi)\b"
        ],
        "reason": "The email mentions a potentially executable attachment that could deliver malware. Do not open unexpected files."
    },
    {
        "name": "Request to Enable Macros or Active Content",
        "category": "Malicious Attachment",
        "weight": 20,
        "patterns": [
            r"\b(enable|turn on|allow)\b.{0,35}\b(macros|active content|editing)\b"
        ],
        "reason": "The email asks the recipient to enable macros or active content in a document."
    },
    {
        "name": "Secrecy or Process Bypass",
        "category": "Social Engineering",
        "weight": 16,
        "patterns": [
            r"\b(do not tell|don't tell|keep this confidential|keep this between us|bypass the usual process|do not contact|do not call)\b"
        ],
        "reason": "The sender discourages independent verification or asks the recipient to bypass normal procedures."
    },
    {
        "name": "Executive or Employee Impersonation",
        "category": "Business Email Compromise",
        "weight": 18,
        "patterns": [
            r"\b(ceo|cfo|managing director|director|human resources|hr team|it administrator|system administrator|security department)\b.{0,100}\b(transfer|gift cards?|buy|purchase|share|send|provide)\b"
        ],
        "reason": "The email invokes an executive, HR, IT, or security authority while requesting money, purchases, or sensitive information."
    },
    {
        "name": "Unexpected Refund or Benefit",
        "category": "Reward Fraud",
        "weight": 14,
        "patterns": [
            r"\b(unexpected refund|tax refund|refund approved|claim your refund|free gift|cashback credited)\b"
        ],
        "reason": "The email promises an unexpected refund or benefit that may be used to collect personal information or fees."
    },
    {
        "name": "Generic Recipient Greeting",
        "category": "Content Indicator",
        "weight": 4,
        "patterns": [
            r"^\s*(dear customer|dear user|dear account holder|hello user)\b"
        ],
        "reason": "The email uses a generic greeting rather than identifying the recipient. This is a weak indicator and can also occur in legitimate bulk emails."
    },
    {
        "name": "Request to Move Conversation to Another Channel",
        "category": "Social Engineering",
        "weight": 10,
        "patterns": [
            r"\b(contact me|message me|continue this conversation)\b.{0,50}\b(whatsapp|telegram|signal|personal email)\b"
        ],
        "reason": "The email asks the recipient to continue through a separate messaging or personal contact channel."
    },
    {
        "name": "Multiple Links in One Email",
        "category": "Phishing Indicator",
        "weight": 6,
        "patterns": [
            r"https?://[^\s<>()]+.*https?://[^\s<>()]+.*https?://[^\s<>()]+.*https?://[^\s<>()]+"
        ],
        "reason": "The email contains several links. Review each destination carefully before opening them."
    },
]


def _extract_sender_details(email_address: str):
    """Return display name, local part, and normalized sender domain."""
    display_name, parsed_address = parseaddr(email_address or "")
    parsed_address = parsed_address or (email_address or "").strip()

    if "@" not in parsed_address:
        return display_name.strip(), "", ""

    local_part, domain = parsed_address.rsplit("@", 1)
    return (
        display_name.strip().strip('"'),
        local_part.strip().lower(),
        domain.strip().lower().strip("."),
    )


def _brand_domain_matches(brand: str, domain: str) -> bool:
    for trusted_domain in TRUSTED_BRAND_DOMAINS.get(brand, []):
        if domain == trusted_domain or domain.endswith("." + trusted_domain):
            return True
    return False


def _is_lookalike_domain(domain: str, trusted_domain: str) -> bool:
    """Conservative comparison for common lookalike sender domains."""
    domain_label = domain.split(".")[0].lower()
    trusted_label = trusted_domain.split(".")[0].lower()

    substitutions = str.maketrans({
        "0": "o",
        "1": "l",
        "3": "e",
        "5": "s",
    })

    if domain_label.translate(substitutions) == trusted_label.translate(substitutions):
        return domain_label != trusted_label

    similarity = SequenceMatcher(None, domain_label, trusted_label).ratio()
    return domain_label != trusted_label and similarity >= 0.80


def analyze_email_security(email_address: str, message: str) -> dict[str, Any]:

    email_address = (email_address or "").strip()
    message = (message or "").strip()

    if not email_address:
        raise ValueError("Sender email address cannot be empty.")

    if not message:
        raise ValueError("Email message cannot be empty.")

    display_name, local_part, domain = _extract_sender_details(email_address)

    # Different rules inspect different parts of the email.
    combined_text = f"{email_address}\n{message}"
    sender_text = email_address
    message_text = message

    findings = []
    total_score = 0
    detected_rule_names = set()

    def add_finding(name, category, weight, reason, evidence=None):
        if name in detected_rule_names:
            return

        finding = {
            "indicator": name,
            "category": category,
            "points": weight,
            "reason": reason
        }

        if evidence:
            finding["evidence"] = str(evidence)[:240]

        findings.append(finding)
        detected_rule_names.add(name)

    # ------------------------------------------------------
    # Check regex-based email security rules
    # ------------------------------------------------------
    for rule in RULES:

        matched = False
        rule_name = rule["name"]

        # Sender-specific rules
        if rule_name in {
            "Suspicious Sender Domain Extension",
            "Digit-Heavy Sender Domain",
            "Hyphen-Heavy Sender Domain",
            "IP Address Used as Sender Domain",
            "Random-Looking Sender Address",
            "Deceptive Subdomain Structure",
        }:
            check_text = sender_text

        elif rule_name in {
            "Display Name and Sender Address Mismatch",
            "Free Webmail Used for an Official Claim",
            "Lookalike or Typosquatted Sender Domain",
        }:
            check_text = combined_text

        else:
            check_text = message_text

        for pattern in rule["patterns"]:
            if re.search(pattern, check_text, flags=re.IGNORECASE | re.DOTALL):
                matched = True
                break

        # Context-aware checks for rules that need parsed sender details.
        if rule_name == "Display Name and Sender Address Mismatch":
            if display_name and domain:
                for brand in TRUSTED_BRAND_DOMAINS:
                    if re.search(rf"\b{re.escape(brand)}\b", display_name, re.IGNORECASE):
                        if not _brand_domain_matches(brand, domain):
                            matched = True
                            break
            else:
                matched = False

        elif rule_name == "Lookalike or Typosquatted Sender Domain":
            matched = False
            if domain:
                for brand_domains in TRUSTED_BRAND_DOMAINS.values():
                    for trusted_domain in brand_domains:
                        if _is_lookalike_domain(domain, trusted_domain):
                            matched = True
                            break
                    if matched:
                        break

        elif rule_name == "Free Webmail Used for an Official Claim":
            matched = (
                domain in FREE_EMAIL_DOMAINS
                and any(
                    re.search(pattern, combined_text, flags=re.IGNORECASE)
                    for pattern in OFFICIAL_CLAIM_PATTERNS
                )
            )

        elif rule_name == "Random-Looking Sender Address":
            digit_count = sum(character.isdigit() for character in local_part)
            matched = (
                len(local_part) >= 10
                and (
                    digit_count >= 4
                    or bool(re.search(r"[a-z]{3,}\d{4,}", local_part))
                )
            )

        elif rule_name == "Deceptive Subdomain Structure":
            matched = False
            if domain:
                labels = domain.split(".")
                if len(labels) >= 3:
                    brand_names = list(TRUSTED_BRAND_DOMAINS.keys())
                    matched = any(
                        label in brand_names
                        for label in labels[:-2]
                    )

        if matched:
            add_finding(
                rule["name"],
                rule["category"],
                rule["weight"],
                rule["reason"],
                email_address if "Sender" in rule["name"] or "Domain" in rule["name"] else None
            )

    # ------------------------------------------------------
    # Additional context-aware brand and domain checks
    # ------------------------------------------------------
    if domain:
        for brand, trusted_domains in TRUSTED_BRAND_DOMAINS.items():
            brand_mentioned = bool(
                re.search(rf"\b{re.escape(brand)}\b", message, re.IGNORECASE)
            )

            if brand_mentioned and not _brand_domain_matches(brand, domain):
                add_finding(
                    "Brand Mentioned with Unrelated Sender Domain",
                    "Brand Impersonation",
                    18,
                    f'The message mentions "{brand}", but the sender domain "{domain}" '
                    "does not match the configured official domain list.",
                    domain
                )
                break

    # ------------------------------------------------------
    # Extract URLs for optional future reputation checks
    # ------------------------------------------------------
    urls = re.findall(
        r"(?:https?://|www\.)[^\s<>()]+",
        message,
        flags=re.IGNORECASE
    )

    # ------------------------------------------------------
    # Calculate cybersecurity score
    # ------------------------------------------------------
    total_score = sum(finding["points"] for finding in findings)
    cybersecurity_score = min(total_score, 100)

    # Determine risk level
    if cybersecurity_score >= 70:
        risk_level = "High Risk"

    elif cybersecurity_score >= 35:
        risk_level = "Medium Risk"

    elif cybersecurity_score > 0:
        risk_level = "Low Risk"

    else:
        risk_level = "No Rules Triggered"

    # Generate explanations
    if findings:
        reasons = [
            finding["reason"]
            for finding in findings
        ]

        classification = "Suspicious"

    else:
        reasons = [
            "No configured email cybersecurity rules were triggered."
        ]

        classification = "No Threat Indicators Detected"

    return {
        "success": True,
        "engine": "SENTINEL AI Email Cybersecurity Engine",

        # Keys consistent with the shared cybersecurity engine
        "score": cybersecurity_score,
        "urls": urls,

        # Detailed email cybersecurity report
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
        "sender": {
            "display_name": display_name,
            "email_address": email_address,
            "domain": domain,
        },
        "urls_found": urls,
        "disclaimer": (
            "This is a heuristic rule-based assessment, not a calibrated probability. "
            "No DNS, WHOIS, live domain reputation, mailbox authentication, or attachment "
            "sandbox checks are performed. A low score does not prove that an email is safe."
        )
    }


# Optional alias for callers that prefer this function name.
def analyze_email_message(email_address: str, message: str) -> dict[str, Any]:
    return analyze_email_security(email_address, message)
