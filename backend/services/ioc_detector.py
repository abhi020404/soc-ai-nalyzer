import re
from typing import Dict, Optional, Tuple

# Regex patterns for IOC detection
IPV4_PATTERN = re.compile(r"^((25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$")
IPV6_PATTERN = re.compile(
    r"^(([0-9a-fA-F]{1,4}:){7,7}[0-9a-fA-F]{1,4}|([0-9a-fA-F]{1,4}:){1,7}:|([0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F]{1,4}|"
    r"([0-9a-fA-F]{1,4}:){1,5}(:[0-9a-fA-F]{1,4}){1,2}|([0-9a-fA-F]{1,4}:){1,4}(:[0-9a-fA-F]{1,4}){1,3}|"
    r"([0-9a-fA-F]{1,4}:){1,3}(:[0-9a-fA-F]{1,4}){1,4}|([0-9a-fA-F]{1,4}:){1,2}(:[0-9a-fA-F]{1,4}){1,5}|"
    r"[0-9a-fA-F]{1,4}:((:[0-9a-fA-F]{1,4}){1,6})|:((:[0-9a-fA-F]{1,4}){1,7}|:)|"
    r"fe80:(:[0-9a-fA-F]{0,4}){0,4}%[0-9a-zA-Z]{1,}|::(ffff(:0{1,4}){0,1}:){0,1}"
    r"((25[0-5]|(2[0-4]|1{0,1}[0-9]){0,1}[0-9])\.){3,3}"
    r"(25[0-5]|(2[0-4]|1{0,1}[0-9]){0,1}[0-9])|"
    r"([0-9a-fA-F]{1,4}:){1,4}:"
    r"((25[0-5]|(2[0-4]|1{0,1}[0-9]){0,1}[0-9])\.){3,3}"
    r"(25[0-5]|(2[0-4]|1{0,1}[0-9]){0,1}[0-9]))$"
)

DOMAIN_PATTERN = re.compile(
    r"^([a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,6}$"
)

# URL Pattern (covers http/https and various structures)
URL_PATTERN = re.compile(
    r"^https?://(?:[a-zA-Z0-9\-]+\.)+[a-zA-Z]{2,6}(?::\d+)?(?:/[^\s]*)?$"
)

MD5_PATTERN = re.compile(r"^[a-fA-F0-9]{32}$")
SHA256_PATTERN = re.compile(r"^[a-fA-F0-9]{64}$")
EMAIL_PATTERN = re.compile(r"^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,6}$")

def refang_ioc(ioc: str) -> str:
    """
    Cleans defanged IOCs to their standard clickable/queryable formats.
    e.g., 
      - 'hxxps://malicious[.]com/login' -> 'https://malicious.com/login'
      - '192[.]168[.]1[.]1' -> '192.168.1.1'
      - 'google(.)com' -> 'google.com'
    """
    if not ioc:
        return ""
    
    cleaned = ioc.strip()
    
    # Replace refanging domains and IPs: [.] or (.) -> .
    cleaned = re.sub(r"\[\.\]", ".", cleaned)
    cleaned = re.sub(r"\(\.\)", ".", cleaned)
    cleaned = re.sub(r"\[at\]", "@", cleaned, flags=re.IGNORECASE)
    cleaned = re.sub(r"\(at\)", "@", cleaned, flags=re.IGNORECASE)
    
    # Replace hxxp/hxxps -> http/https
    cleaned = re.sub(r"^hxxps://", "https://", cleaned, flags=re.IGNORECASE)
    cleaned = re.sub(r"^hxxp://", "http://", cleaned, flags=re.IGNORECASE)
    
    return cleaned

def detect_ioc_type(ioc: str) -> Tuple[Optional[str], str]:
    """
    Detects the type of the given IOC.
    Returns: Tuple[detected_type, refanged_value]
    detected_type can be one of: IP, IPv6, Domain, URL, MD5, SHA256, Email, or None if unknown.
    """
    refanged = refang_ioc(ioc)
    
    if IPV4_PATTERN.match(refanged):
        return "IP", refanged
    if IPV6_PATTERN.match(refanged):
        return "IPv6", refanged
    if MD5_PATTERN.match(refanged):
        return "MD5", refanged
    if SHA256_PATTERN.match(refanged):
        return "SHA256", refanged
    if EMAIL_PATTERN.match(refanged):
        return "Email", refanged
    if URL_PATTERN.match(refanged):
        return "URL", refanged
    if DOMAIN_PATTERN.match(refanged):
        return "Domain", refanged
        
    return None, refanged
