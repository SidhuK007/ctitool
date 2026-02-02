from __future__ import annotations
from typing import Any, Dict

from cti.models import ProviderResult


class ShodanProvider:
    name = "shodan"

    def enabled(self, cfg) -> bool:
        return bool(cfg["providers"].get(self.name, {}).get("enabled", False))

    def ttl(self, cfg) -> int:
        return int(cfg["cache"]["ttl_seconds"].get(self.name, 21600))

    def applies_to(self, artifact_type: str) -> bool:
        return artifact_type == "ip"

    def fetch(self, artifact_type: str, artifact: str, cfg, http) -> ProviderResult:
        key = str(cfg["providers"][self.name].get("api_key", "")).strip()
        if not key or key == "Provider_API_key":
            return ProviderResult(self.name, False, {}, error="missing_api_key")

        # Try Python library first (nicer error handling + consistent objects)
        try:
            import shodan  # type: ignore
            api = shodan.Shodan(key)
            data: Dict[str, Any] = api.host(artifact)

            summary = {
                "org": data.get("org"),
                "isp": data.get("isp"),
                "asn": data.get("asn"),
                "country": data.get("country_name"),
                "city": data.get("city"),
                "ports": sorted(data.get("ports", []) or [])[:100],
                "tags": (data.get("tags") or [])[:20],
                "hostnames": (data.get("hostnames") or [])[:20],
                "last_update": data.get("last_update"),
            }
            return ProviderResult(self.name, True, summary, raw=data)

        except ModuleNotFoundError:
            pass  # fall back to REST
        except Exception as e:
            # fall back to REST but keep library error in case REST fails too
            lib_err = str(e)

        # REST fallback
        try:
            url = f"https://api.shodan.io/shodan/host/{artifact}"
            resp = http.request("GET", url, params={"key": key})
            if resp.status_code != 200:
                return ProviderResult(self.name, False, {}, error=f"HTTP {resp.status_code}: {resp.text[:200]}")
            data = resp.json()

            summary = {
                "org": data.get("org"),
                "isp": data.get("isp"),
                "asn": data.get("asn"),
                "country": data.get("country_name"),
                "city": data.get("city"),
                "ports": sorted(data.get("ports", []) or [])[:100],
                "tags": (data.get("tags") or [])[:20],
                "hostnames": (data.get("hostnames") or [])[:20],
                "last_update": data.get("last_update"),
            }
            return ProviderResult(self.name, True, summary, raw=data)

        except Exception as e:
            if "lib_err" in locals():
                return ProviderResult(self.name, False, {}, error=f"lib_error={lib_err}; rest_error={e}")
            return ProviderResult(self.name, False, {}, error=str(e))
