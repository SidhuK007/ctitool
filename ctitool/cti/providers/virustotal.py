from __future__ import annotations
from typing import Any, Dict

from cti.models import ProviderResult


class VirusTotalProvider:
    name = "virustotal"

    def enabled(self, cfg) -> bool:
        return bool(cfg["providers"].get(self.name, {}).get("enabled", False))

    def ttl(self, cfg) -> int:
        return int(cfg["cache"]["ttl_seconds"].get(self.name, 21600))

    def applies_to(self, artifact_type: str) -> bool:
        return artifact_type in ("ip", "domain", "sha256")

    

    def fetch(self, artifact_type: str, artifact: str, cfg, http) -> ProviderResult:
        key = (cfg.get("providers", {}).get(self.name, {}) or {}).get("api_key", "")
        key = str(key).strip()
        
        # Accept key unless it's empty or the literal placeholder
        if not key:
            return ProviderResult(self.name, False, {}, error="missing_api_key: empty api_key in config")
        if key == "Provider_API_key":
            return ProviderResult(self.name, False, {}, error="missing_api_key: placeholder api_key still set")
        if not key or key == "Provider_API_key":
            return ProviderResult(self.name, False, {}, error="missing_api_key")

        headers = {"x-apikey": key, "Accept": "application/json"}

        if artifact_type == "sha256":
            url = f"https://www.virustotal.com/api/v3/files/{artifact}"
        elif artifact_type == "ip":
            url = f"https://www.virustotal.com/api/v3/ip_addresses/{artifact}"
        else:
            url = f"https://www.virustotal.com/api/v3/domains/{artifact}"

        try:
            resp = http.request("GET", url, headers=headers)
            if resp.status_code != 200:
                return ProviderResult(self.name, False, {}, error=f"HTTP {resp.status_code}")

            data: Dict[str, Any] = resp.json()
            attrs = (((data.get("data") or {}).get("attributes")) or {})

            stats = attrs.get("last_analysis_stats", {}) or {}
            malicious = int(stats.get("malicious", 0) or 0)
            suspicious = int(stats.get("suspicious", 0) or 0)

            popular = attrs.get("popular_threat_classification") or {}
            threat_label = (popular.get("suggested_threat_label") if isinstance(popular, dict) else None)

            summary = {
                "malicious": malicious,
                "suspicious": suspicious,
                "harmless": int(stats.get("harmless", 0) or 0),
                "undetected": int(stats.get("undetected", 0) or 0),
                "reputation": attrs.get("reputation"),
                "threat_label": threat_label,
                "tags": (attrs.get("tags") or [])[:20],
                "last_analysis_date": attrs.get("last_analysis_date"),
            }

            if artifact_type == "sha256":
                summary["names"] = (attrs.get("names") or [])[:10]
                summary["type_description"] = attrs.get("type_description")
                if "crowdsourced_yara_results" in attrs:
                    summary["yara_hits"] = [
                        {"rule_name": r.get("rule_name"), "author": r.get("author")}
                        for r in (attrs.get("crowdsourced_yara_results") or [])[:20]
                        if isinstance(r, dict)
                    ]

            return ProviderResult(self.name, True, summary, raw=data)
        except Exception as e:
            return ProviderResult(self.name, False, {}, error=str(e))
