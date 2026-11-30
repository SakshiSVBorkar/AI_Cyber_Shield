import re
import urllib.parse

PHISHING_KEYWORDS = [
    "verify your account", "click here now", "you have won", "urgent action required",
    "your account will be suspended", "confirm your password", "free gift", "winner",
    "lottery", "act now", "limited time", "bank account", "otp", "pin number",
    "enter your details", "claim your prize", "wire transfer", "nigerian prince",
    "100% free", "make money fast", "work from home guarantee", "risk free"
]

SUSPICIOUS_URL_PATTERNS = [
    r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}',
    r'bit\.ly|tinyurl|goo\.gl|t\.co|ow\.ly|is\.gd|buff\.ly',
    r'paypa1|g00gle|arnazon|micros0ft|app1e|faceb00k',
    r'free-?money|win-?prize|claim-?reward|urgent-?verify',
    r'\.xyz$|\.tk$|\.ml$|\.ga$|\.cf$',
]

SUSPICIOUS_DOMAINS = [
    'login-secure', 'account-verify', 'update-info', 'confirm-details',
    'secure-login', 'verify-now', 'account-suspended'
]


def check_url(url):
    risk = 0
    reasons = []

    if not url.startswith('https://'):
        if url.startswith('http://'):
            risk += 2
            reasons.append("URL uses insecure HTTP instead of HTTPS")
        else:
            risk += 1
            reasons.append("URL does not have a proper protocol prefix")

    if len(url) > 100:
        risk += 1
        reasons.append(f"Unusually long URL ({len(url)} characters)")

    special_chars = url.count('@') + url.count('//') - 1 + url.count('%')
    if special_chars > 2:
        risk += 2
        reasons.append("URL contains suspicious special characters")

    for pattern in SUSPICIOUS_URL_PATTERNS:
        if re.search(pattern, url, re.IGNORECASE):
            risk += 2
            reasons.append(f"URL matches known phishing pattern")
            break

    try:
        parsed = urllib.parse.urlparse(url)
        domain = parsed.netloc.lower()
        subdomain_count = domain.count('.')
        if subdomain_count > 3:
            risk += 1
            reasons.append("Excessive subdomains in URL — common in phishing sites")
        for sus in SUSPICIOUS_DOMAINS:
            if sus in domain:
                risk += 2
                reasons.append(f"Suspicious keyword in domain: '{sus}'")
    except:
        pass

    if risk >= 5:
        result = "Phishing / Scam"
    elif risk >= 3:
        result = "Suspicious"
    else:
        result = "Likely Safe"

    return result, risk, reasons


def check_message(message):
    risk = 0
    reasons = []
    message_lower = message.lower()

    matched_keywords = []
    for keyword in PHISHING_KEYWORDS:
        if keyword in message_lower:
            matched_keywords.append(keyword)

    if len(matched_keywords) >= 3:
        risk += 3
        reasons.append(f"Multiple scam keywords found: {', '.join(matched_keywords[:3])}")
    elif len(matched_keywords) >= 1:
        risk += 2
        reasons.append(f"Scam keyword detected: '{matched_keywords[0]}'")

    url_pattern = r'http[s]?://(?:[a-zA-Z]|[0-9]|[$-_@.&+]|[!*\\(\\),]|(?:%[0-9a-fA-F][0-9a-fA-F]))+'
    urls = re.findall(url_pattern, message)
    if urls:
        risk += 1
        reasons.append(f"Message contains {len(urls)} URL(s) — verify before clicking")

    digits = sum(c.isdigit() for c in message)
    if digits > 15:
        risk += 1
        reasons.append("Message contains many numbers — possible account/OTP fraud")

    if len(message) < 30 and ("click" in message_lower or "win" in message_lower):
        risk += 2
        reasons.append("Very short message with urgent action word — typical scam pattern")

    if risk >= 5:
        result = "Scam / Phishing"
    elif risk >= 3:
        result = "Suspicious"
    else:
        result = "Likely Safe"

    return result, risk, reasons


def check_qr(qr_content):
    if qr_content.startswith('http') or qr_content.startswith('upi://'):
        if qr_content.startswith('upi://'):
            risk = 0
            reasons = []
            if 'pa=' not in qr_content:
                risk += 3
                reasons.append("QR UPI link missing payee address — suspicious")
            if 'am=' in qr_content:
                risk += 2
                reasons.append("QR code has pre-filled amount — verify before paying")
            if risk >= 3:
                result = "Suspicious QR"
            else:
                result = "Likely Safe QR"
            return result, risk, reasons
        else:
            return check_url(qr_content)
    else:
        return "Unknown QR Content", 1, ["QR code contains non-standard data — scan carefully"]
