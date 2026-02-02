from __future__ import annotations
from typing import Any, Dict

from cti.models import ProviderResult


class HybridAnalysisProvider:
    name = "hybrid_analysis"

    def enabled(self, cfg) -> bool:
        return bool(cfg["providers"].get(self.name, {}).get("enabled", False))

    def ttl(self, cfg) -> int:
        return int(cfg["cache"]["ttl_seconds"].get(self.name, 21600))

    def applies_to(self, artifact_type: str) -> bool:
        return artifact_type == "sha256"

    def fetch(self, artifact_type: str, artifact: str, cfg, http) -> ProviderResult:
        api_key = cfg["providers"][self.name].get("api_key", "")
        if not api_key or api_key == "Provider_API_key":
            return ProviderResult(self.name, False, {}, error="missing_api_key")

        headers = {
            "api-key": api_key,
            "user-agent": cfg["providers"][self.name].get("user_agent", "FalconSandbox"),
            "accept": "application/json",
        }
        url = "https://hybrid-analysis.com/api/v2/search/hash"
        try:
            resp = http.request("GET", url, headers=headers, params={"hash": artifact})
            if resp.status_code != 200:
                return ProviderResult(self.name, False, {}, error=f"HTTP {resp.status_code}")

            data = resp.json()
            top = data[0] if isinstance(data, list) and data else {}
            summary = {
                "verdict": top.get("verdict") or top.get("threat_level") or top.get("classification"),
                "family": top.get("vx_family") or top.get("family"),
                "threat_level": top.get("threat_level"),
                "type": top.get("type"),
                "submit_name": top.get("submit_name"),
                "tags": (top.get("tags") or [])[:20] if isinstance(top.get("tags"), list) else top.get("tags"),
            }
            return ProviderResult(self.name, True, summary, raw={"matches": data})
        except Exception as e:
            return ProviderResult(self.name, False, {}, error=str(e))
