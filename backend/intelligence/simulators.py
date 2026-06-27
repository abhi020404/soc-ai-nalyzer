import hashlib
import random
from typing import Dict, Any, List

def get_hash_mod(val: str, mod: int) -> int:
    """Generates a deterministic integer from 0 to mod-1 for any string."""
    h = hashlib.md5(val.encode("utf-8")).hexdigest()
    return int(h, 16) % mod

def get_simulated_virustotal(value: str, ioc_type: str) -> Dict[str, Any]:
    score = get_hash_mod(value, 95)
    # EICAR or specific malicious signatures get high scores
    if any(x in value.lower() for x in ["eicar", "malicious", "ransom", "cobalt"]):
        score = 85
    elif any(x in value.lower() for x in ["google", "microsoft", "8.8.8.8", "github"]):
        score = 0

    harmless = 90 - score if score < 90 else 2
    malicious = score // 10
    suspicious = score // 20
    undetected = 100 - harmless - malicious - suspicious
    
    positives = malicious + suspicious
    total = harmless + malicious + suspicious + undetected

    # Determine risk category
    category = "harmless"
    if positives > 10:
        category = "malicious"
    elif positives > 2:
        category = "suspicious"

    return {
        "status": "success",
        "provider": "VirusTotal",
        "data": {
            "positives": positives,
            "total": total,
            "scans": {
                "Kaspersky": "clean" if malicious < 5 else "Trojan-Downloader.Win32.Generic",
                "CrowdStrike": "clean" if malicious < 3 else "Malicious_MS_Office_Doc",
                "Microsoft": "clean" if malicious < 4 else "Backdoor:Win32/CobaltStrike",
                "Sophos": "clean" if malicious < 6 else "Troj/Ransom-F",
                "Symantec": "clean" if malicious < 2 else "Trojan.Gen.MBT"
            },
            "reputation": score - 30 if category == "malicious" else 50,
            "category": category,
            "harmless_count": harmless,
            "malicious_count": malicious,
            "suspicious_count": suspicious,
            "undetected_count": undetected
        }
    }

def get_simulated_abuseipdb(value: str, ioc_type: str) -> Dict[str, Any]:
    if ioc_type not in ["IP", "IPv6"]:
        return {"status": "skipped", "provider": "AbuseIPDB"}

    score = get_hash_mod(value, 100)
    if any(x in value for x in ["8.8.8.8", "1.1.1.1", "localhost"]):
        score = 0
    elif "185." in value or "45." in value:
        score = max(score, 65)

    categories = [
        "18 - Brute-Force",
        "15 - Hacking",
        "4 - DDoS Attack",
        "21 - Phishing"
    ]
    reports_count = score * 3
    
    return {
        "status": "success",
        "provider": "AbuseIPDB",
        "data": {
            "abuseConfidenceScore": score,
            "totalReports": reports_count,
            "lastReportedAt": "2026-06-27T12:00:00Z" if score > 0 else None,
            "countryCode": "US" if score < 40 else "RU" if score < 70 else "CN",
            "countryName": "United States" if score < 40 else "Russian Federation" if score < 70 else "China",
            "usageType": "Data Center/Web Hosting/Transit" if score > 50 else "Fixed Line ISP",
            "isp": "DigitalOcean, LLC" if score > 50 else "Comcast Cable Communications, LLC",
            "domain": "digitalocean.com" if score > 50 else "comcast.net",
            "categories": [categories[i % len(categories)] for i in range(score // 20)] if score > 10 else []
        }
    }

def get_simulated_otx(value: str, ioc_type: str) -> Dict[str, Any]:
    score = get_hash_mod(value, 100)
    pulse_count = score // 15
    
    pulses = []
    if pulse_count > 0:
        names = ["APT29 Phishing Campaign", "CobaltStrike Infrastructure", "Redline Stealer C2", "Log4j Active Exploitation", "Lockbit Ransomware Indicators"]
        industries = ["Finance", "Healthcare", "Government", "Defense", "Energy"]
        for i in range(pulse_count):
            pulse_idx = (score + i) % len(names)
            pulses.append({
                "name": names[pulse_idx],
                "description": f"Observed infrastructure related to {names[pulse_idx]} targeting {industries[(score+i)%5]} sectors.",
                "author": "AlienVault Team" if i == 0 else "Community_Analyst_99",
                "created": "2025-10-12T08:14:00Z",
                "references": ["https://otx.alienvault.com", "https://github.com/threat-intel"],
                "tags": [names[pulse_idx].split()[0], "Malicious", "C2"]
            })

    return {
        "status": "success",
        "provider": "AlienVault OTX",
        "data": {
            "pulse_count": len(pulses),
            "pulses": pulses,
            "indicators_associated_count": len(pulses) * 12
        }
    }

def get_simulated_urlhaus(value: str, ioc_type: str) -> Dict[str, Any]:
    if ioc_type not in ["URL", "Domain"]:
        return {"status": "skipped", "provider": "URLHaus"}

    score = get_hash_mod(value, 100)
    is_malicious = score > 60 or "phish" in value or "malware" in value
    
    if any(x in value for x in ["google.com", "github.com", "microsoft.com"]):
        is_malicious = False

    return {
        "status": "success",
        "provider": "URLHaus",
        "data": {
            "query_status": "ok" if is_malicious else "no_match",
            "url_status": "online" if (is_malicious and score > 80) else "offline" if is_malicious else None,
            "threat": "malware_download" if score % 2 == 0 else "phishing" if is_malicious else None,
            "urlhaus_link": f"https://urlhaus.abuse.ch/url/{get_hash_mod(value, 100000)}/" if is_malicious else None,
            "reporter": "abuse_ch" if is_malicious else None,
            "tags": ["FormBook", "exe", "payload"] if is_malicious else []
        }
    }

def get_simulated_greynoise(value: str, ioc_type: str) -> Dict[str, Any]:
    if ioc_type not in ["IP", "IPv6"]:
        return {"status": "skipped", "provider": "GreyNoise"}

    score = get_hash_mod(value, 100)
    seen = score > 30
    classification = "benign" if score < 60 else "unknown" if score < 80 else "malicious"
    
    if any(x in value for x in ["8.8.8.8", "1.1.1.1"]):
        seen = True
        classification = "benign"

    return {
        "status": "success",
        "provider": "GreyNoise",
        "data": {
            "seen": seen,
            "classification": classification if seen else None,
            "actor": "Shodan.io" if (seen and score < 50) else "Unknown Scanner" if seen else None,
            "tags": ["SSH Worm", "Mirai Scanner", "Web Scanner"] if (seen and classification == "malicious") else ["Web Crawler", "DNS Resolver"] if seen else [],
            "last_seen": "2026-06-27" if seen else None,
            "spoofable": False
        }
    }

def get_simulated_cisa_kev(value: str, ioc_type: str) -> Dict[str, Any]:
    # Check if this IOC is associated with any CVEs
    score = get_hash_mod(value, 100)
    has_cve = score > 75 and ioc_type in ["IP", "Domain", "URL"]
    
    cves = []
    if has_cve:
        cve_num = 2000 + (score % 26)
        cve_id = f"CVE-{cve_num}-{3000 + score}"
        cves.append({
            "cveID": cve_id,
            "vendorProject": "Microsoft" if score % 3 == 0 else "Apache" if score % 3 == 1 else "F5",
            "product": "Windows HTML RCE" if score % 3 == 0 else "Log4j" if score % 3 == 1 else "BIG-IP",
            "vulnerabilityName": "Microsoft Support Diagnostic Tool (MSDT) Remote Code Execution Vulnerability" if score % 3 == 0 else "Apache Log4j2 Remote Code Execution Vulnerability",
            "dateAdded": "2022-06-01",
            "shortDescription": "CISA has active evidence of exploitation in the wild.",
            "requiredAction": "Apply updates per vendor instructions.",
            "dueDate": "2022-06-22"
        })

    return {
        "status": "success",
        "provider": "CISA KEV",
        "data": {
            "associated_cves_count": len(cves),
            "cves": cves
        }
    }

def get_simulated_whois(value: str, ioc_type: str) -> Dict[str, Any]:
    if ioc_type not in ["Domain", "IP", "IPv6", "URL"]:
        return {"status": "skipped", "provider": "WHOIS"}
        
    score = get_hash_mod(value, 100)
    tld = value.split(".")[-1].split("/")[0] if "." in value else "com"
    domain_name = value.split("/")[0] if ioc_type == "URL" else value
    
    creation_year = 2026 - (score // 10) - 1
    
    return {
        "status": "success",
        "provider": "WHOIS",
        "data": {
            "domain": domain_name,
            "registrar": "NameCheap, Inc." if score > 50 else "GoDaddy.com, LLC",
            "creation_date": f"{creation_year}-03-14T09:30:00Z",
            "expiration_date": f"{creation_year + 2}-03-14T09:30:00Z",
            "updated_date": f"{2026}-01-10T12:00:00Z",
            "registrant_country": "US" if score < 40 else "PA" if score < 80 else "UA",
            "registrant_organization": "Privacy Protection Service" if score > 30 else "Acme Corp",
            "dnssec": "unsigned",
            "name_servers": ["ns1.dns-hosting.com", "ns2.dns-hosting.com"]
        }
    }
