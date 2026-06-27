from typing import List, Dict, Any
from sqlalchemy.orm import Session
from backend.database.models import IOCRecord

def split_domain_tokens(value: str) -> set:
    """Cleans a domain/URL and returns its sub-word tokens."""
    # Remove protocols and paths
    cleaned = value.lower()
    if "://" in cleaned:
        cleaned = cleaned.split("://")[1]
    cleaned = cleaned.split("/")[0]
    cleaned = cleaned.split(":")[0]  # Remove port
    
    # Remove common TLDs and www
    tlds = ["com", "net", "org", "co", "io", "info", "ru", "cn", "biz", "xyz", "cc"]
    parts = cleaned.split(".")
    tokens = []
    for p in parts:
        if p != "www" and p not in tlds:
            # Split by hyphen or underscore or digits
            subparts = re.split(r"[-_\d]+", p)
            tokens.extend([sp for sp in subparts if len(sp) > 2])
            tokens.append(p)  # Keep the whole label as well
    return set(tokens)

def calculate_ip_similarity(ip1: str, ip2: str) -> float:
    """Calculates similarity between two IP addresses based on subnets."""
    if ip1 == ip2:
        return 100.0
    
    # Split octets
    parts1 = ip1.split(".")
    parts2 = ip2.split(".")
    
    if len(parts1) != 4 or len(parts2) != 4:
        return 0.0
        
    if parts1[0] == parts2[0] and parts1[1] == parts2[1] and parts1[2] == parts2[2]:
        return 90.0  # Same /24 subnet
    if parts1[0] == parts2[0] and parts1[1] == parts2[1]:
        return 65.0  # Same /16 subnet
    if parts1[0] == parts2[0]:
        return 30.0  # Same /8 subnet
        
    return 0.0

def calculate_token_similarity(val1: str, val2: str) -> float:
    """Calculates Jaccard similarity of domain/URL/email tokens."""
    toks1 = split_domain_tokens(val1)
    toks2 = split_domain_tokens(val2)
    
    if not toks1 or not toks2:
        return 0.0
        
    intersection = toks1.intersection(toks2)
    union = toks1.union(toks2)
    
    jaccard = len(intersection) / len(union)
    
    # If one is a direct substring of another, boost similarity
    if val1.lower() in val2.lower() or val2.lower() in val1.lower():
        jaccard = max(jaccard, 0.5)
        
    return round(jaccard * 100, 1)

def find_similar_iocs(db: Session, target_ioc: str, target_type: str, threshold: float = 30.0) -> List[Dict[str, Any]]:
    """
    Searches the database for previous IOC records that are similar to the target_ioc.
    Returns a list of dicts with similar records and similarity scores.
    """
    records = db.query(IOCRecord).filter(IOCRecord.value != target_ioc).all()
    results = []
    
    for rec in records:
        score = 0.0
        
        # 1. Exact match on related fields
        if rec.value == target_ioc:
            score = 100.0
            
        # 2. IP matching
        elif target_type in ["IP", "IPv6"] and rec.type in ["IP", "IPv6"]:
            score = calculate_ip_similarity(target_ioc, rec.value)
            
        # 3. Domain / URL / Email matching
        elif target_type in ["Domain", "URL", "Email"] and rec.type in ["Domain", "URL", "Email"]:
            score = calculate_token_similarity(target_ioc, rec.value)
            
        # 4. Hash matching (check if they share tags or risk profiles)
        elif target_type in ["MD5", "SHA256"] and rec.type in ["MD5", "SHA256"]:
            # Check if they share any tags
            target_tags = set([t.strip().lower() for t in (target_ioc or "").split(",") if t])
            rec_tags = set([t.strip().lower() for t in (rec.tags or "").split(",") if t])
            
            common_tags = target_tags.intersection(rec_tags)
            if common_tags:
                score = 50.0 + (len(common_tags) * 10.0)
                score = min(score, 95.0)
            elif rec.risk_level == "Critical" and score == 0:
                # If no tag intersection, character matching is not meaningful for cryptographic hashes,
                # but we can return very low similarity if they are both Critical hashes
                score = 10.0

        if score >= threshold:
            results.append({
                "id": rec.id,
                "value": rec.value,
                "type": rec.type,
                "risk_score": rec.risk_score,
                "risk_level": rec.risk_level,
                "tags": rec.tags,
                "similarity": score,
                "created_at": rec.created_at.strftime("%Y-%m-%d %H:%M:%S")
            })
            
    # Sort by similarity score descending
    results.sort(key=lambda x: x["similarity"], reverse=True)
    return results[:5]

import re
