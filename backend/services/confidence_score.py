from typing import Dict, Any, Tuple
import datetime

def calculate_ioc_score(normalized_data: Dict[str, Any]) -> Tuple[float, str, Dict[str, Any]]:
    """
    Calculates a weighted threat score (0-100) and returns:
    Tuple[score, risk_level, score_breakdown]
    
    Weights:
    - VirusTotal (Detection Rate): 35%
    - AbuseIPDB (Confidence Score): 25% (IPs only)
    - URLHaus (Blacklist Status): 20% (Domains/URLs only)
    - AlienVault OTX (Threat Pulses): 15%
    - CISA KEV (Active Exploitation): 15%
    - WHOIS Age (Anomalies/Recency): 15%
    """
    ioc_type = normalized_data.get("type")
    
    vt = normalized_data.get("virustotal", {})
    ab = normalized_data.get("abuseipdb", {})
    otx = normalized_data.get("otx", {})
    uh = normalized_data.get("urlhaus", {})
    gn = normalized_data.get("greynoise", {})
    cisa = normalized_data.get("cisa_kev", {})
    whois = normalized_data.get("whois", {})

    breakdown = {}
    weighted_scores = []
    
    # --- 1. VirusTotal Contribution (Weight: 35%) ---
    vt_positives = vt.get("positives", 0)
    vt_total = vt.get("total", 0)
    vt_score = 0.0
    if vt_total > 0:
        ratio = vt_positives / vt_total
        if ratio > 0.5:
            vt_score = 100.0
        elif ratio > 0.2:
            vt_score = 80.0
        elif ratio > 0.05:
            vt_score = 50.0
        elif vt_positives > 0:
            vt_score = 30.0
    else:
        # If VT reputation is available and positive
        rep = vt.get("reputation", 0)
        if rep < 0:
            vt_score = min(abs(rep) * 5, 80.0)

    breakdown["VirusTotal"] = {
        "score": vt_score,
        "weight": 0.35,
        "weighted": vt_score * 0.35,
        "detail": f"{vt_positives}/{vt_total} detections"
    }
    weighted_scores.append((vt_score, 0.35))

    # --- 2. AbuseIPDB Contribution (Weight: 25%) ---
    if ioc_type in ["IP", "IPv6"]:
        ab_conf = float(ab.get("score", 0))
        breakdown["AbuseIPDB"] = {
            "score": ab_conf,
            "weight": 0.25,
            "weighted": ab_conf * 0.25,
            "detail": f"Abuse confidence: {ab_conf}% ({ab.get('reports', 0)} reports)"
        }
        weighted_scores.append((ab_conf, 0.25))
    else:
        # Reallocate or keep at zero weight. Let's reallocate to URLHaus or VT.
        # We can just skip and adjust weights dynamically, or keep it 0.
        pass

    # --- 3. URLHaus Contribution (Weight: 25% for domains/URLs, otherwise 0) ---
    if ioc_type in ["URL", "Domain"]:
        uh_score = 100.0 if uh.get("is_listed", False) else 0.0
        breakdown["URLHaus"] = {
            "score": uh_score,
            "weight": 0.25,
            "weighted": uh_score * 0.25,
            "detail": f"Active threat listed: {uh.get('is_listed')}"
        }
        weighted_scores.append((uh_score, 0.25))

    # --- 4. AlienVault OTX Contribution (Weight: 15%) ---
    pulses = otx.get("pulses_count", 0)
    otx_score = min(pulses * 20.0, 100.0)
    breakdown["AlienVault OTX"] = {
        "score": otx_score,
        "weight": 0.15,
        "weighted": otx_score * 0.15,
        "detail": f"Associated with {pulses} pulses"
    }
    weighted_scores.append((otx_score, 0.15))

    # --- 5. CISA KEV (Weight: 15%) ---
    cisa_score = 100.0 if cisa.get("has_cve", False) else 0.0
    breakdown["CISA KEV"] = {
        "score": cisa_score,
        "weight": 0.15,
        "weighted": cisa_score * 0.15,
        "detail": f"Exploited CVEs associated: {len(cisa.get('cves', []))}"
    }
    weighted_scores.append((cisa_score, 0.15))

    # --- 6. WHOIS Age Threat (Weight: 10%) ---
    whois_score = 0.0
    creation_date = whois.get("creation_date", "N/A")
    age_detail = "Normal age or N/A"
    if creation_date != "N/A" and creation_date:
        try:
            # Parse year e.g. 2026-03-14T... or just check year
            year_match = re.search(r"(\d{4})", creation_date)
            if year_match:
                creation_year = int(year_match.group(1))
                current_year = datetime.datetime.now().year
                age_years = current_year - creation_year
                if age_years <= 0:
                    whois_score = 100.0
                    age_detail = "Newly created domain (< 1 year)"
                elif age_years <= 1:
                    whois_score = 70.0
                    age_detail = "Recently created domain (1-2 years)"
                elif age_years <= 3:
                    whois_score = 30.0
                    age_detail = "Domain age: 2-3 years"
        except Exception:
            pass

    breakdown["WHOIS Registration Age"] = {
        "score": whois_score,
        "weight": 0.10,
        "weighted": whois_score * 0.10,
        "detail": age_detail
    }
    weighted_scores.append((whois_score, 0.10))

    # --- 7. GreyNoise Adjustment (Heuristics) ---
    # GreyNoise seen scanner can REDUCE risk if benign, but increase if malicious scanning
    greynoise_seen = gn.get("seen", False)
    greynoise_class = gn.get("classification")
    gn_adj = 0.0
    gn_detail = "No scanning activity observed"
    if greynoise_seen:
        if greynoise_class == "benign":
            gn_adj = -20.0
            gn_detail = "Benign scanner (e.g. Shodan/Google DNS) - risk reduced"
        elif greynoise_class == "malicious":
            gn_adj = 20.0
            gn_detail = "Malicious scanning activity observed"
        else:
            gn_detail = "Scanning activity observed (Unknown classification)"
            
    breakdown["GreyNoise Scanner Adjust"] = {
        "score": gn_adj,
        "weight": 0.0,
        "weighted": gn_adj,  # Dynamic direct modifier
        "detail": gn_detail
    }

    # Calculate weighted average
    total_weight = sum(w for _, w in weighted_scores)
    raw_sum = sum(s * w for s, w in weighted_scores)
    
    score = (raw_sum / total_weight) if total_weight > 0 else 0.0
    
    # Apply GreyNoise modifier
    score = max(0.0, min(100.0, score + gn_adj))
    score = round(score, 1)

    # Determine risk level
    if score >= 85:
        risk_level = "Critical"
    elif score >= 60:
        risk_level = "High"
    elif score >= 35:
        risk_level = "Medium"
    elif score >= 15:
        risk_level = "Low"
    else:
        risk_level = "Info"

    return score, risk_level, breakdown

import re
