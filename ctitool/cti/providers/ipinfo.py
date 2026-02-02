from __future__ import annotations
from typing import Any, Dict

from cti.models import ProviderResult


class IPinfoProvider:
    name = "ipinfo"

    def enabled(self, cfg) -> bool:
        return bool(cfg["providers"].get(self.name, {}).get("enabled", False))

    def ttl(self, cfg) -> int:
        return int(cfg["cache"]["ttl_seconds"].get(self.name, 21600))

    def applies_to(self, artifact_type: str) -> bool:
        return artifact_type == "ip"

    def fetch(self, artifact_type: str, artifact: str, cfg, http) -> ProviderResult:
        token = cfg["providers"][self.name].get("token", "")
        if not token or token == "Provider_API_key":
            return ProviderResult(self.name, False, {}, error="missing_api_token")

        url = f"https://api.ipinfo.io/{artifact}/json"
        try:
            resp = http.request("GET", url, params={"token": token})
            if resp.status_code != 200:
                return ProviderResult(self.name, False, {}, error=f"HTTP {resp.status_code}")

            data: Dict[str, Any] = resp.json()
            summary = {
                "country": data.get("country"),
                "region": data.get("region"),
                "city": data.get("city"),
                "loc": data.get("loc"),
                "org": data.get("org"),
                "timezone": data.get("timezone"),
            }
            return ProviderResult(self.name, True, summary, raw=data)
        except Exception as e:
            return ProviderResult(self.name, False, {}, error=str(e))
