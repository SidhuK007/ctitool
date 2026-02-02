from __future__ import annotations
from typing import Any, Dict

from cti.models import ProviderResult


class CensysProvider:
    name = "censys"

    def enabled(self, cfg) -> bool:
        return bool(cfg["providers"].get(self.name, {}).get("enabled", False))

    def ttl(self, cfg) -> int:
        return int(cfg["cache"]["ttl_seconds"].get(self.name, 21600))

    def applies_to(self, artifact_type: str) -> bool:
        return artifact_type == "ip"

    def fetch(self, artifact_type: str, artifact: str, cfg, http) -> ProviderResult:
        api_id = cfg["providers"][self.name].get("api_id", "")
        api_secret = cfg["providers"][self.name].get("api_secret", "")
        if not api_id or not api_secret or api_id == "Provider_API_key" or api_secret == "Provider_API_key":
            return ProviderResult(self.name, False, {}, error="missing_api_credentials")

        url = f"https://search.censys.io/api/v2/hosts/{artifact}"
        try:
            resp = http.request("GET", url, auth=(api_id, api_secret), headers={"Accept": "application/json"})
            if resp.status_code != 200:
                return ProviderResult(self.name, False, {}, error=f"HTTP {resp.status_code}")

            data: Dict[str, Any] = resp.json()
            result = data.get("result", {}) or {}
            services = result.get("services", []) or []
            ports = sorted({svc.get("port") for svc in services if isinstance(svc, dict) and svc.get("port")})[:100]

            summary = {
                "asn": ((result.get("autonomous_system") or {}).get("asn")),
                "as_name": ((result.get("autonomous_system") or {}).get("name")),
                "country": ((result.get("location") or {}).get("country")),
                "city": ((result.get("location") or {}).get("city")),
                "ports": ports,
                "services_count": len(services),
                "last_updated_at": result.get("last_updated_at"),
            }
            return ProviderResult(self.name, True, summary, raw=data)
        except Exception as e:
            return ProviderResult(self.name, False, {}, error=str(e))
