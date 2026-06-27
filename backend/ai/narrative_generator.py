import os
import json
import httpx
from typing import Dict, Any

def generate_local_narrative(normalized: Dict[str, Any], score: float, risk_level: str) -> str:
    """
    Generates a structured, rich markdown security analysis explanation
    for the analyst based on raw metadata.
    """
    ioc_val = normalized.get("value")
    ioc_type = normalized.get("type")
    
    vt = normalized.get("virustotal", {})
    ab = normalized.get("abuseipdb", {})
    otx = normalized.get("otx", {})
    uh = normalized.get("urlhaus", {})
    gn = normalized.get("greynoise", {})
    cisa = normalized.get("cisa_kev", {})
    whois = normalized.get("whois", {})

    paragraphs = []
    
    # 1. Summary Header
    intro = (
        f"### Investigation Summary for `{ioc_val}`\n"
        f"The Indicator of Compromise (IOC) has been classified as **{risk_level}** with an overall risk score of **{score}%**. "
    )
    
    if risk_level in ["Critical", "High"]:
        intro += "This indicator exhibits multiple malicious indicators across external threat databases, suggesting active involvement in threat operations. Immediate containment is highly recommended."
    elif risk_level == "Medium":
        intro += "This indicator shows suspicious activity or is linked to historical incidents. It is recommended to monitor associated systems and review endpoint logs."
    else:
        intro += "No significant threat indicators were detected. The indicator appears to be benign or currently inactive, but standard baseline monitoring should apply."
        
    paragraphs.append(intro)
    
    # 2. Source-by-Source Technical Observations
    details = ["#### Technical Observations"]
    
    # VT detail
    if vt.get("positives", 0) > 0:
        details.append(
            f"- **VirusTotal Detection**: Flagged as malicious by **{vt['positives']} out of {vt['total']}** security vendors. "
            f"Reputation score is currently `{vt.get('reputation', 0)}`."
        )
    else:
        details.append("- **VirusTotal**: Clean scan. No security vendors have flagged this entity as malicious.")

    # AbuseIPDB detail
    if ioc_type in ["IP", "IPv6"] and ab.get("score", 0) > 0:
        details.append(
            f"- **AbuseIPDB reports**: This host has an abuse confidence score of **{ab['score']}%** based on **{ab['reports']} reports** filed by the analyst community. "
            f"The ISP is identified as `{ab.get('isp', 'N/A')}` operating out of `{ab.get('country', 'N/A')}`."
        )

    # URLHaus detail
    if ioc_type in ["URL", "Domain"] and uh.get("is_listed", False):
        details.append(
            f"- **URLHaus Active Blacklist**: Listed as an active distribution point for **{uh.get('threat', 'malware downloads')}**. "
            f"The listing status is currently reported as `{uh.get('status', 'online')}`. Ref link: [URLHaus Portal]({uh.get('urlhaus_link', '#')})."
        )

    # OTX Pulses
    if otx.get("pulses_count", 0) > 0:
        pulse_names = [p.get("name") for p in otx.get("pulses", []) if p.get("name")]
        details.append(
            f"- **AlienVault OTX Correlations**: Linked to **{otx['pulses_count']} threat intelligence pulses** "
            f"including campaigns like: *{', '.join(pulse_names[:3])}*. This suggests the IOC is part of established threat infrastructure."
        )

    # CISA KEV
    if cisa.get("has_cve", False):
        cve_ids = [c.get("cveID") for c in cisa.get("cves", [])]
        details.append(
            f"- **CISA Known Exploited Vulnerability**: Associated with active exploitation of **{', '.join(cve_ids)}** in the wild. "
            f"This raises the threat vector significance, as it targets known high-severity exposures."
        )

    # WHOIS age
    if whois.get("creation_date") != "N/A" and whois.get("creation_date"):
        details.append(
            f"- **Registration Info**: Registered via `{whois.get('registrar')}` on `{whois.get('creation_date')[:10]}`. "
            f"Registered in `{whois.get('country')}`. "
        )
        
    paragraphs.append("\n".join(details))

    # 3. Threat Assessment & MITRE Mapping
    assessment = ["#### Threat Assessment & Behavior"]
    if risk_level in ["Critical", "High"]:
        assessment.append(
            "Based on the correlated feeds, this IOC matches patterns of active threat infrastructure. "
            "Typical associated behaviors include: \n"
            "- **Network Infrastructure**: Host is likely a Command & Control (C2) node, a phishing landing page, or a malware distribution server.\n"
            "- **MITRE ATT&CK Mapping**: \n"
            "  - **T1071 (Application Layer Protocol)**: Web communication for C2 beacons.\n"
            "  - **T1566 (Phishing)**: Inbound link vector for initial access.\n"
            "  - **T1105 (Ingress Tool Transfer)**: Malware staging download."
        )
    elif risk_level == "Medium":
        assessment.append(
            "This IOC matches patterns of general network scanning or staging. "
            "Associated behaviors: \n"
            "- **Reconnaissance**: Network probing, open port scanning, or vulnerability checking.\n"
            "- **MITRE ATT&CK Mapping**: \n"
            "  - **T1595 (Active Scanning)**: Probing target networks."
        )
    else:
        assessment.append("This entity behaves as standard legitimate infrastructure. No current threat indicators map to malicious MITRE ATT&CK techniques.")
        
    paragraphs.append("\n".join(assessment))

    # 4. Recommended Actions
    actions = ["#### Recommended Playbook Actions"]
    if risk_level in ["Critical", "High"]:
        actions.extend([
            "1. **Block Network Outbound**: Implement firewall/proxy rules to block outbound traffic to this address/domain.",
            "2. **Host Isolation**: Isolate any endpoint displaying active connections to this IOC within the past 48 hours.",
            "3. **Credential Reset**: If the IOC is a phishing URL, trigger global credential resets for any user who visited the domain.",
            "4. **Collect Artifacts**: Retrieve memory dumps or PCAP captures from endpoints interacting with this indicator for deeper forensical review."
        ])
    elif risk_level == "Medium":
        actions.extend([
            "1. **Create Alert Rule**: Add this indicator to SIEM watchlists to alert on recurrent connections.",
            "2. **Verify Firewall Drops**: Confirm that firewall blocks or standard perimeter defenses are successfully dropping scanning attempts from this host.",
            "3. **Investigate Logs**: Inspect logs for successful logins from this IP or visits to this URL."
        ])
    else:
        actions.extend([
            "1. **Audit Logs**: No blocking action required. Retain logs for informational auditing."
        ])
        
    paragraphs.append("\n".join(actions))

    return "\n\n".join(paragraphs)

async def generate_ai_narrative(normalized: Dict[str, Any], score: float, risk_level: str) -> str:
    """
    Attempts to call Ollama (local) or external API (OpenAI/Gemini) if configured, 
    otherwise falls back to generating a high-quality deterministic narrative locally.
    """
    # Check if local Ollama is configured
    ollama_url = os.getenv("OLLAMA_API_URL", "http://localhost:11434/api/generate")
    ollama_model = os.getenv("OLLAMA_MODEL", "qwen2.5:7b-instruct") # default lightweight model
    
    use_ollama = os.getenv("USE_OLLAMA", "false").lower() == "true"
    openai_key = os.getenv("OPENAI_API_KEY", "")
    gemini_key = os.getenv("GEMINI_API_KEY", "")

    prompt = (
        f"You are an expert Cyber Threat Intelligence AI Analyst. Analyze this threat intelligence JSON data "
        f"and write a highly professional, structured analyst report summary.\n"
        f"Target IOC: {normalized.get('value')}\n"
        f"IOC Type: {normalized.get('type')}\n"
        f"Assigned Risk Score: {score}% ({risk_level})\n"
        f"Correlated Intel: {json.dumps(normalized, indent=2)}\n\n"
        f"Provide the report in Markdown format with the following sections:\n"
        f"1. Executive Investigation Summary\n"
        f"2. Deep Technical Observations (citing VirusTotal, AbuseIPDB, OTX etc.)\n"
        f"3. MITRE ATT&CK Mapping & Threat Actor Behaviors\n"
        f"4. Incident Response Recommended Actions"
    )

    if use_ollama:
        try:
            async with httpx.AsyncClient() as client:
                response = await client.post(
                    ollama_url,
                    json={
                        "model": ollama_model,
                        "prompt": prompt,
                        "stream": False
                    },
                    timeout=20.0
                )
                if response.status_code == 200:
                    return response.json().get("response", "")
        except Exception:
            # Fallback to local on error
            pass

    # Try Gemini API if key is present
    if gemini_key:
        try:
            url = f"https://generativelanguage.googleapis.com/v1beta/models/gemini-1.5-flash:generateContent?key={gemini_key}"
            headers = {"Content-Type": "application/json"}
            payload = {
                "contents": [{
                    "parts": [{"text": prompt}]
                }]
            }
            async with httpx.AsyncClient() as client:
                response = await client.post(url, headers=headers, json=payload, timeout=20.0)
                if response.status_code == 200:
                    return response.json()["candidates"][0]["content"]["parts"][0]["text"]
        except Exception:
            pass

    # Try OpenAI API if key is present
    if openai_key:
        try:
            url = "https://api.openai.com/v1/chat/completions"
            headers = {
                "Content-Type": "application/json",
                "Authorization": f"Bearer {openai_key}"
            }
            payload = {
                "model": "gpt-4o-mini",
                "messages": [
                    {"role": "system", "content": "You are a cyber security threat intelligence analyst."},
                    {"role": "user", "content": prompt}
                ]
            }
            async with httpx.AsyncClient() as client:
                response = await client.post(url, headers=headers, json=payload, timeout=20.0)
                if response.status_code == 200:
                    return response.json()["choices"][0]["message"]["content"]
        except Exception:
            pass

    # Fallback: High-quality rule-based local generator
    return generate_local_narrative(normalized, score, risk_level)
