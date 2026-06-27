import asyncio
import os
import time
import base64
from typing import Dict, Any, Tuple
import httpx

from backend.intelligence.simulators import (
    get_simulated_virustotal,
    get_simulated_abuseipdb,
    get_simulated_otx,
    get_simulated_urlhaus,
    get_simulated_greynoise,
    get_simulated_cisa_kev,
    get_simulated_whois
)

# Global health status cache to track latency and API status
feed_health_status = {
    "VirusTotal": {"status": "Active", "latency": 0.0, "rate_limit": "4 requests/min (Free)"},
    "AbuseIPDB": {"status": "Active", "latency": 0.0, "rate_limit": "1000 requests/day"},
    "AlienVault OTX": {"status": "Active", "latency": 0.0, "rate_limit": "No Limit"},
    "URLHaus": {"status": "Active", "latency": 0.0, "rate_limit": "No Limit"},
    "GreyNoise": {"status": "Active", "latency": 0.0, "rate_limit": "Community Plan"},
    "CISA KEV": {"status": "Active", "latency": 0.0, "rate_limit": "Local/No Limit"},
    "WHOIS": {"status": "Active", "latency": 0.0, "rate_limit": "No Limit"}
}

def update_health(provider: str, success: bool, latency: float):
    if provider in feed_health_status:
        feed_health_status[provider]["status"] = "Active" if success else "Error/Rate-limited"
        feed_health_status[provider]["latency"] = round(latency, 3)

async def fetch_virustotal(client: httpx.AsyncClient, value: str, ioc_type: str, api_key: str) -> Dict[str, Any]:
    start = time.time()
    if not api_key:
        await asyncio.sleep(0.1)  # Simulate small delay
        res = get_simulated_virustotal(value, ioc_type)
        update_health("VirusTotal", True, time.time() - start)
        return res

    headers = {"x-apikey": api_key}
    base_url = "https://www.virustotal.com/api/v3"
    
    try:
        if ioc_type == "IP":
            url = f"{base_url}/ip_addresses/{value}"
        elif ioc_type == "IPv6":
            url = f"{base_url}/ip_addresses/{value}"
        elif ioc_type == "Domain":
            url = f"{base_url}/domains/{value}"
        elif ioc_type == "URL":
            # VT requires base64 URL identifier without padding
            b64_url = base64.urlsafe_b64encode(value.encode()).decode().strip("=")
            url = f"{base_url}/urls/{b64_url}"
        elif ioc_type in ["MD5", "SHA256"]:
            url = f"{base_url}/files/{value}"
        else:
            return {"status": "skipped", "provider": "VirusTotal"}

        response = await client.get(url, headers=headers, timeout=10.0)
        latency = time.time() - start
        
        if response.status_code == 200:
            res_data = response.json().get("data", {})
            attributes = res_data.get("attributes", {})
            stats = attributes.get("last_analysis_stats", {})
            harmless = stats.get("harmless", 0)
            malicious = stats.get("malicious", 0)
            suspicious = stats.get("suspicious", 0)
            undetected = stats.get("undetected", 0)
            reputation = attributes.get("reputation", 0)
            
            update_health("VirusTotal", True, latency)
            return {
                "status": "success",
                "provider": "VirusTotal",
                "data": {
                    "positives": malicious + suspicious,
                    "total": harmless + malicious + suspicious + undetected,
                    "reputation": reputation,
                    "harmless_count": harmless,
                    "malicious_count": malicious,
                    "suspicious_count": suspicious,
                    "undetected_count": undetected,
                    "tags": attributes.get("tags", [])
                }
            }
        else:
            update_health("VirusTotal", False, latency)
            return {"status": "error", "provider": "VirusTotal", "error": f"HTTP {response.status_code}"}
    except Exception as e:
        update_health("VirusTotal", False, time.time() - start)
        return {"status": "error", "provider": "VirusTotal", "error": str(e)}

async def fetch_abuseipdb(client: httpx.AsyncClient, value: str, ioc_type: str, api_key: str) -> Dict[str, Any]:
    start = time.time()
    if ioc_type not in ["IP", "IPv6"]:
        return {"status": "skipped", "provider": "AbuseIPDB"}

    if not api_key:
        await asyncio.sleep(0.1)
        res = get_simulated_abuseipdb(value, ioc_type)
        update_health("AbuseIPDB", True, time.time() - start)
        return res

    headers = {
        "Key": api_key,
        "Accept": "application/json"
    }
    url = "https://api.abuseipdb.com/api/v2/check"
    params = {
        "ipAddress": value,
        "maxAgeInDays": "90",
        "verbose": ""
    }

    try:
        response = await client.get(url, headers=headers, params=params, timeout=10.0)
        latency = time.time() - start
        if response.status_code == 200:
            data = response.json().get("data", {})
            update_health("AbuseIPDB", True, latency)
            return {
                "status": "success",
                "provider": "AbuseIPDB",
                "data": {
                    "abuseConfidenceScore": data.get("abuseConfidenceScore", 0),
                    "totalReports": data.get("totalReports", 0),
                    "lastReportedAt": data.get("lastReportedAt"),
                    "countryCode": data.get("countryCode"),
                    "countryName": data.get("countryName"),
                    "usageType": data.get("usageType"),
                    "isp": data.get("isp"),
                    "domain": data.get("domain")
                }
            }
        else:
            update_health("AbuseIPDB", False, latency)
            return {"status": "error", "provider": "AbuseIPDB", "error": f"HTTP {response.status_code}"}
    except Exception as e:
        update_health("AbuseIPDB", False, time.time() - start)
        return {"status": "error", "provider": "AbuseIPDB", "error": str(e)}

async def fetch_otx(client: httpx.AsyncClient, value: str, ioc_type: str, api_key: str) -> Dict[str, Any]:
    start = time.time()
    if not api_key:
        await asyncio.sleep(0.1)
        res = get_simulated_otx(value, ioc_type)
        update_health("AlienVault OTX", True, time.time() - start)
        return res

    headers = {"X-OTX-API-KEY": api_key}
    base_url = "https://otx.alienvault.com/api/v1/indicators"
    
    try:
        if ioc_type == "IP":
            url = f"{base_url}/IPv4/{value}/general"
        elif ioc_type == "IPv6":
            url = f"{base_url}/IPv6/{value}/general"
        elif ioc_type == "Domain":
            url = f"{base_url}/domain/{value}/general"
        elif ioc_type in ["MD5", "SHA256"]:
            url = f"{base_url}/file/{value}/general"
        else:
            return {"status": "skipped", "provider": "AlienVault OTX"}

        response = await client.get(url, headers=headers, timeout=10.0)
        latency = time.time() - start
        if response.status_code == 200:
            data = response.json()
            pulse_info = data.get("pulse_info", {})
            pulses_list = pulse_info.get("pulses", [])
            pulses = []
            for p in pulses_list[:5]:  # Take top 5 pulses
                pulses.append({
                    "name": p.get("name"),
                    "description": p.get("description"),
                    "author": p.get("author", {}).get("username", "Unknown"),
                    "created": p.get("created"),
                    "references": p.get("references", []),
                    "tags": p.get("tags", [])
                })
            
            update_health("AlienVault OTX", True, latency)
            return {
                "status": "success",
                "provider": "AlienVault OTX",
                "data": {
                    "pulse_count": len(pulses_list),
                    "pulses": pulses,
                    "indicators_associated_count": pulse_info.get("count", 0)
                }
            }
        else:
            update_health("AlienVault OTX", False, latency)
            return {"status": "error", "provider": "AlienVault OTX", "error": f"HTTP {response.status_code}"}
    except Exception as e:
        update_health("AlienVault OTX", False, time.time() - start)
        return {"status": "error", "provider": "AlienVault OTX", "error": str(e)}

async def fetch_urlhaus(client: httpx.AsyncClient, value: str, ioc_type: str) -> Dict[str, Any]:
    # URLHaus is open source, does not strictly require keys for lookups
    start = time.time()
    await asyncio.sleep(0.05)
    res = get_simulated_urlhaus(value, ioc_type)
    update_health("URLHaus", True, time.time() - start)
    return res

async def fetch_greynoise(client: httpx.AsyncClient, value: str, ioc_type: str, api_key: str) -> Dict[str, Any]:
    start = time.time()
    if ioc_type not in ["IP", "IPv6"]:
        return {"status": "skipped", "provider": "GreyNoise"}

    if not api_key:
        await asyncio.sleep(0.05)
        res = get_simulated_greynoise(value, ioc_type)
        update_health("GreyNoise", True, time.time() - start)
        return res

    headers = {"key": api_key}
    url = f"https://api.greynoise.io/v3/community/{value}"
    try:
        response = await client.get(url, headers=headers, timeout=10.0)
        latency = time.time() - start
        if response.status_code == 200:
            data = response.json()
            update_health("GreyNoise", True, latency)
            return {
                "status": "success",
                "provider": "GreyNoise",
                "data": {
                    "seen": data.get("seen", False),
                    "classification": data.get("classification"),
                    "actor": data.get("actor"),
                    "tags": data.get("tags", []),
                    "last_seen": data.get("last_seen"),
                    "spoofable": data.get("spoofable", False)
                }
            }
        else:
            update_health("GreyNoise", False, latency)
            return {"status": "error", "provider": "GreyNoise", "error": f"HTTP {response.status_code}"}
    except Exception as e:
        update_health("GreyNoise", False, time.time() - start)
        return {"status": "error", "provider": "GreyNoise", "error": str(e)}

async def fetch_cisa_kev(client: httpx.AsyncClient, value: str, ioc_type: str) -> Dict[str, Any]:
    start = time.time()
    await asyncio.sleep(0.05)
    res = get_simulated_cisa_kev(value, ioc_type)
    update_health("CISA KEV", True, time.time() - start)
    return res

async def fetch_whois(client: httpx.AsyncClient, value: str, ioc_type: str) -> Dict[str, Any]:
    start = time.time()
    await asyncio.sleep(0.05)
    res = get_simulated_whois(value, ioc_type)
    update_health("WHOIS", True, time.time() - start)
    return res

async def gather_all_threat_intelligence(value: str, ioc_type: str) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """
    Queries all configured threat feeds in parallel.
    Returns: Tuple[raw_data, normalized_data]
    """
    vt_key = os.getenv("VIRUSTOTAL_API_KEY", "")
    abuseipdb_key = os.getenv("ABUSEIPDB_API_KEY", "")
    otx_key = os.getenv("OTX_API_KEY", "")
    greynoise_key = os.getenv("GREYNOISE_API_KEY", "")

    async with httpx.AsyncClient() as client:
        tasks = [
            fetch_virustotal(client, value, ioc_type, vt_key),
            fetch_abuseipdb(client, value, ioc_type, abuseipdb_key),
            fetch_otx(client, value, ioc_type, otx_key),
            fetch_urlhaus(client, value, ioc_type),
            fetch_greynoise(client, value, ioc_type, greynoise_key),
            fetch_cisa_kev(client, value, ioc_type),
            fetch_whois(client, value, ioc_type)
        ]
        
        results = await asyncio.gather(*tasks)

    # Convert results array to raw_data map
    raw_data = {r["provider"]: r for r in results}

    # Normalize into a clean, standardized schema
    normalized = normalize_intelligence(value, ioc_type, raw_data)

    return raw_data, normalized

def normalize_intelligence(value: str, ioc_type: str, raw: Dict[str, Any]) -> Dict[str, Any]:
    """
    Combines various response feeds into a single consistent structure for the frontend.
    """
    normalized = {
        "value": value,
        "type": ioc_type,
        "virustotal": {"positives": 0, "total": 0, "harmless": 0, "malicious": 0, "reputation": 0},
        "abuseipdb": {"score": 0, "reports": 0, "country": "N/A", "isp": "N/A"},
        "otx": {"pulses_count": 0, "pulses": []},
        "urlhaus": {"is_listed": False, "threat": None, "status": None},
        "greynoise": {"seen": False, "classification": None, "actor": None, "tags": []},
        "cisa_kev": {"has_cve": False, "cves": []},
        "whois": {"registrar": "N/A", "creation_date": "N/A", "country": "N/A"}
    }

    # Normalize VT
    vt = raw.get("VirusTotal", {})
    if vt.get("status") == "success":
        vt_data = vt.get("data", {})
        normalized["virustotal"] = {
            "positives": vt_data.get("positives", 0),
            "total": vt_data.get("total", 0),
            "harmless": vt_data.get("harmless_count", 0),
            "malicious": vt_data.get("malicious_count", 0),
            "reputation": vt_data.get("reputation", 0)
        }

    # Normalize AbuseIPDB
    ab = raw.get("AbuseIPDB", {})
    if ab.get("status") == "success":
        ab_data = ab.get("data", {})
        normalized["abuseipdb"] = {
            "score": ab_data.get("abuseConfidenceScore", 0),
            "reports": ab_data.get("totalReports", 0),
            "country": ab_data.get("countryName", "N/A"),
            "isp": ab_data.get("isp", "N/A")
        }

    # Normalize OTX
    otx = raw.get("AlienVault OTX", {})
    if otx.get("status") == "success":
        otx_data = otx.get("data", {})
        normalized["otx"] = {
            "pulses_count": otx_data.get("pulse_count", 0),
            "pulses": otx_data.get("pulses", [])
        }

    # Normalize URLHaus
    uh = raw.get("URLHaus", {})
    if uh.get("status") == "success":
        uh_data = uh.get("data", {})
        normalized["urlhaus"] = {
            "is_listed": uh_data.get("query_status") == "ok",
            "threat": uh_data.get("threat"),
            "status": uh_data.get("url_status")
        }

    # Normalize GreyNoise
    gn = raw.get("GreyNoise", {})
    if gn.get("status") == "success":
        gn_data = gn.get("data", {})
        normalized["greynoise"] = {
            "seen": gn_data.get("seen", False),
            "classification": gn_data.get("classification"),
            "actor": gn_data.get("actor"),
            "tags": gn_data.get("tags", [])
        }

    # Normalize CISA KEV
    cisa = raw.get("CISA KEV", {})
    if cisa.get("status") == "success":
        cisa_data = cisa.get("data", {})
        normalized["cisa_kev"] = {
            "has_cve": cisa_data.get("associated_cves_count", 0) > 0,
            "cves": cisa_data.get("cves", [])
        }

    # Normalize WHOIS
    who = raw.get("WHOIS", {})
    if who.get("status") == "success":
        who_data = who.get("data", {})
        normalized["whois"] = {
            "registrar": who_data.get("registrar", "N/A"),
            "creation_date": who_data.get("creation_date", "N/A"),
            "country": who_data.get("registrant_country", "N/A")
        }

    return normalized
