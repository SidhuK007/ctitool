from __future__ import annotations
from typing import Any, Dict

from cti.models import ProviderResult


class IPAPIProvider:
    name = "ipapi"

    def enabled(self, cfg) -> bool:
        return bool(cfg["providers"].get(self.name, {}).get("enabled", False))

    def ttl(self, cfg) -> int:
        return int(cfg["cache"]["ttl_seconds"].get(self.name, 21600))

    def applies_to(self, artifact_type: str) -> bool:
        return artifact_type == "ip"

    def fetch(self, artifact_type: str, artifact: str, cfg, http) -> ProviderResult:
        base = cfg["providers"][self.name].get("base_url", "http://ip-api.com/json").rstrip("/")
        url = f"{base}/{artifact}"
        try:
            resp = http.request("GET", url, params={"fields": "status,message,country,regionName,city,lat,lon,isp,org,as,query"})
            if resp.status_code != 200:
                return ProviderResult(self.name, False, {}, error=f"HTTP {resp.status_code}")

            data: Dict[str, Any] = resp.json()
            if data.get("status") != "success":
                return ProviderResult(self.name, False, {}, error=data.get("message", "lookup_failed"))

            summary = {
                "country": data.get("country"),
                "region": data.get("regionName"),
                "city": data.get("city"),
                "lat": data.get("lat"),
                "lon": data.get("lon"),
                "isp": data.get("isp"),
                "org": data.get("org"),
                "as": data.get("as"),
            }
            return ProviderResult(self.name, True, summary, raw=data)
        except Exception as e:
            return ProviderResult(self.name, False, {}, error=str(e))
