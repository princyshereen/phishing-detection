import re
from urllib.parse import urlparse

# -------------------------------
# Configuration
# -------------------------------
PHISHING_THRESHOLD = 4  # Risk score threshold to classify as phishing

# -------------------------------
# URL Analysis Function
# -------------------------------
def analyze_url(url):
    """
    Analyze a URL for phishing characteristics using rule-based behavioral analysis.
    Returns a risk score and reasons for detection.
    """
    score = 0
    reasons = []

    parsed = urlparse(url)
    domain = parsed.netloc.lower()
    path = parsed.path.lower()
    full_url = url.lower()

    # 1️⃣ Long URL
    if len(url) > 75:
        score += 1
        reasons.append("[URL] Long URL detected (>75 characters)")

    # 2️⃣ IP address instead of domain
    if re.search(r"\b\d{1,3}(\.\d{1,3}){3}\b", domain):
        score += 3
        reasons.append("[URL] IP address used instead of domain name")

    # 3️⃣ @ symbol in URL (obfuscation technique)
    if '@' in url:
        score += 3
        reasons.append("[URL] '@' symbol detected (URL obfuscation)")

    # 4️⃣ Suspicious special characters (lowered score impact)
    suspicious_chars = [c for c in ['%', '--', '__'] if c in url]
    if suspicious_chars:
        score += 1
        reasons.append("[URL] Suspicious special characters in URL")

    # 5️⃣ Too many subdomains
    if domain.count('.') > 3:
        score += 2
        reasons.append("[URL] Excessive subdomains detected")

    # 6️⃣ URL Shorteners (high risk)
    url_shorteners = ["bit.ly", "tinyurl.com", "goo.gl", "ow.ly", "t.co", "is.gd", "buff.ly", "adf.ly"]
    if any(shortener in domain for shortener in url_shorteners):
        score += 2
        reasons.append("[URL] URL shortener detected (hides actual destination)")

    # 7️⃣ Open Redirect Detection (// in path)
    if '//' in path:
        score += 2
        reasons.append("[URL] Potential open redirect detected (// in path)")

    # 8️⃣ Suspicious keywords in URL
    url_keywords = ["login", "verify", "secure", "otp", "update", "bank", "account", "confirm", "signin", "password", "wallet"]
    matched_keywords = [word for word in url_keywords if word in full_url]
    if matched_keywords:
        score += 2
        reasons.append(f"[URL] Suspicious keywords found: {', '.join(matched_keywords)}")

    # 9️⃣ Brand Impersonation / Typosquatting
    trusted_brands = ["paypal", "amazon", "google", "microsoft", "apple", "facebook", "netflix", "instagram"]
    for brand in trusted_brands:
        # Check if brand name appears in subdomain (common phishing tactic)
        if brand in domain and not domain.endswith(f"{brand}.com"):
            score += 3
            reasons.append(f"[URL] Possible brand impersonation detected ({brand})")
            break

    # 🔟 HTTP instead of HTTPS
    if parsed.scheme == "http":
        score += 2
        reasons.append("[URL] Insecure HTTP protocol (no encryption)")

    return score, reasons

# -------------------------------
# Message Analysis Function
# -------------------------------
def analyze_message(message):
    """
    Analyze a message text for phishing characteristics using rule-based behavioral analysis.
    Returns a risk score and reasons for detection.
    """
    score = 0
    reasons = []

    message_lower = message.lower()
    
    # Expanded suspicious words with categories
    financial_words = ["bank", "account", "credit", "debit", "card", "wallet", "payment", "transaction", "bitcoin", "crypto"]
    credential_words = ["password", "pin", "otp", "verification", "verify", "confirm", "login", "signin", "username"]
    urgency_words = ["urgent", "immediately", "asap", "suspend", "locked", "expire", "limited time", "act now"]
    action_words = ["click", "update", "download", "install", "validate", "authenticate"]
    
    # Check financial keywords
    matched_financial = [word for word in financial_words if word in message_lower]
    if matched_financial:
        score += 2
        reasons.append(f"[MSG] Financial keywords detected: {', '.join(matched_financial)}")
    
    # Check credential keywords
    matched_credentials = [word for word in credential_words if word in message_lower]
    if matched_credentials:
        score += 2
        reasons.append(f"[MSG] Credential-related keywords: {', '.join(matched_credentials)}")
    
    # Check urgency phrases (higher weight)
    urgency_phrases = ["within 24 hours", "urgent action required", "immediate action", "account will be closed", "suspended"]
    matched_urgency_phrases = [phrase for phrase in urgency_phrases if phrase in message_lower]
    if matched_urgency_phrases:
        score += 3
        reasons.append(f"[MSG] High-pressure urgency tactics detected")
    
    # Check individual urgency words
    matched_urgency = [word for word in urgency_words if word in message_lower]
    if matched_urgency and not matched_urgency_phrases:  # Only count if phrases didn't trigger
        score += 1
        reasons.append(f"[MSG] Urgency language detected: {', '.join(matched_urgency)}")
    
    # Check action words
    matched_actions = [word for word in action_words if word in message_lower]
    if matched_actions:
        score += 1
        reasons.append(f"[MSG] Action prompts: {', '.join(matched_actions)}")

    # Multiple links detection
    links = re.findall(r'http[s]?://', message_lower)
    if len(links) > 2:
        score += 2
        reasons.append(f"[MSG] Multiple links detected ({len(links)} links)")
    elif len(links) > 0:
        score += 1
        reasons.append("[MSG] Contains embedded links")

    # Generic greetings (impersonal)
    generic_greetings = ["dear customer", "dear user", "dear member", "valued customer", "hello user"]
    if any(greeting in message_lower for greeting in generic_greetings):
        score += 2
        reasons.append("[MSG] Generic greeting detected (lack of personalization)")

    # All caps (shouting/urgency)
    if message.isupper() and len(message) > 20:
        score += 1
        reasons.append("[MSG] Excessive use of capital letters")

    # Grammar/spelling issues (basic check for multiple exclamation marks or question marks)
    if message.count('!') > 2 or message.count('?') > 2:
        score += 1
        reasons.append("[MSG] Excessive punctuation (urgency marker)")

    return score, reasons

# -------------------------------
# Main Program
# -------------------------------
def main():
    print("----------------------------------")
    print("Zero-Day Phishing Detection System")
    print("----------------------------------")
    print("1. URL-based Detection")
    print("2. Message-based Detection")
    print("3. URL + Message Detection")

    choice = input("Select an option (1/2/3): ")

    total_score = 0
    all_reasons = []

    if choice == "1":
        url = input("Enter URL: ")
        total_score, all_reasons = analyze_url(url)

    elif choice == "2":
        message = input("Enter message text: ")
        total_score, all_reasons = analyze_message(message)

    elif choice == "3":
        url = input("Enter URL: ")
        message = input("Enter message text: ")

        u_score, u_reasons = analyze_url(url)
        m_score, m_reasons = analyze_message(message)

        total_score = u_score + m_score
        all_reasons = u_reasons + m_reasons

    else:
        print("Invalid option selected.")
        return

    # -------------------------------
    # Detection Result
    # -------------------------------
    status = "PHISHING" if total_score >= PHISHING_THRESHOLD else "SAFE"

    print("\nDetection Result:")
    print("Status     :", status)
    print("Risk Score :", total_score)

    if all_reasons:
        print("\nReasons for detection:")
        for r in all_reasons:
            print("-", r)
    else:
        print("No suspicious behavior detected.")

# -------------------------------
# Entry Point
# -------------------------------
if __name__ == "__main__":
    main()