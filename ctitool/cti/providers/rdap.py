from __future__ import annotations
from typing import Any, Dict

from cti.models import ProviderResult


class RDAPProvider:
    name = "rdap"

    def enabled(self, cfg) -> bool:
        return bool(cfg["providers"].get(self.name, {}).get("enabled", False))

    def ttl(self, cfg) -> int:
        return int(cfg["cache"]["ttl_seconds"].get(self.name, 21600))

    def applies_to(self, artifact_type: str) -> bool:
        return artifact_type in ("ip", "domain")

    def fetch(self, artifact_type: str, artifact: str, cfg, http) -> ProviderResult:
        base = cfg["providers"][self.name].get("base_url", "https://rdap.org").rstrip("/")

        if artifact_type == "ip":
            paths = [
                f"{base}/ip/{artifact}",
                # fallback if rdap.org blocks
                f"https://rdap.arin.net/registry/ip/{artifact}",
            ]
        else:
            paths = [
                f"{base}/domain/{artifact}",
                # fallback for domains may vary; rdap.org often works better than hardcoding
            ]

        headers = {
            "Accept": "application/rdap+json, application/json",
            "User-Agent": "cti-triage/1.0 (+https://example.invalid)",
        }

        last_err = None
        for url in paths:
            try:
                resp = http.request("GET", url, headers=headers)
                if resp.status_code == 403:
                    last_err = f"HTTP 403 from {url}"
                    continue
                if resp.status_code != 200:
                    last_err = f"HTTP {resp.status_code} from {url}"
                    continue

                data: Dict[str, Any] = resp.json()
                summary = {
                    "handle": data.get("handle"),
                    "name": data.get("name"),
                    "type": data.get("type"),
                    "startAddress": data.get("startAddress"),
                    "endAddress": data.get("endAddress"),
                    "ipVersion": data.get("ipVersion"),
                    "status": data.get("status"),
                    "events": (data.get("events") or [])[:5],
                }
                return ProviderResult(self.name, True, summary, raw=data)

            except Exception as e:
                last_err = str(e)

        return ProviderResult(self.name, False, {}, error=last_err or "rdap_lookup_failed")
