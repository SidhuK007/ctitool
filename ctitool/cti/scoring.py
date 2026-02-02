from __future__ import annotations
from typing import List, Tuple

from cti.models import ProviderResult

RISKY_PORTS = {21, 22, 23, 25, 53, 80, 110, 139, 143, 443, 445, 3389, 5432, 6379, 9200, 27017}


def compute_score(artifact_type: str, results: List[ProviderResult]) -> Tuple[int, str, List[str]]:
    score = 0
    reasons: List[str] = []

    def add(points: int, reason: str):
        nonlocal score
        score += points
        reasons.append(reason)

    vt = next((r for r in results if r.provider == "virustotal" and r.ok), None)
    if vt:
        mal = int(vt.summary.get("malicious", 0) or 0)
        sus = int(vt.summary.get("suspicious", 0) or 0)
        if mal >= 10:
            add(60, f"VirusTotal: high detections (malicious={mal})")
        elif mal >= 3:
            add(40, f"VirusTotal: multiple detections (malicious={mal})")
        elif mal >= 1:
            add(20, f"VirusTotal: at least one detection (malicious={mal})")
        if sus >= 3:
            add(10, f"VirusTotal: suspicious detections (suspicious={sus})")
        if vt.summary.get("threat_label"):
            add(10, f"VirusTotal: threat label '{vt.summary.get('threat_label')}'")

    ha = next((r for r in results if r.provider == "hybrid_analysis" and r.ok), None)
    if ha and artifact_type == "sha256":
        verdict = str(ha.summary.get("verdict") or "").lower()
        if any(x in verdict for x in ["malicious", "suspicious", "high"]):
            add(30, f"Hybrid Analysis verdict: {ha.summary.get('verdict')}")
        if ha.summary.get("family"):
            add(10, f"Hybrid Analysis family: {ha.summary.get('family')}")

    ports = set()
    sh = next((r for r in results if r.provider == "shodan" and r.ok), None)
    if sh:
        ports |= set(sh.summary.get("ports", []) or [])
    ce = next((r for r in results if r.provider == "censys" and r.ok), None)
    if ce:
        ports |= set(ce.summary.get("ports", []) or [])

    risky = sorted(p for p in ports if p in RISKY_PORTS)
    if risky:
        add(min(25, 5 * len(risky)), f"Exposed risky ports observed ({', '.join(map(str, risky[:10]))}{'…' if len(risky)>10 else ''})")

    dnsr = next((r for r in results if r.provider == "dns" and r.ok), None)
    if artifact_type == "domain" and dnsr:
        ip_count = int(dnsr.summary.get("ip_count", 0) or 0)
        ttl = dnsr.summary.get("A_ttl")
        if ip_count >= 5:
            add(10, f"Domain resolves to many IPs (count={ip_count})")
        if isinstance(ttl, int) and ttl <= 120:
            add(10, f"Low DNS TTL observed (ttl={ttl})")

    score = max(0, min(100, score))

    if score >= 70:
        verdict = "malicious"
    elif score >= 40:
        verdict = "suspicious"
    elif score >= 15:
        verdict = "unknown"
    else:
        verdict = "benign"

    return score, verdict, reasons[:5]
