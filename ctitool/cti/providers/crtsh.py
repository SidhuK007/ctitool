from __future__ import annotations
from typing import Any, Dict, List

from cti.models import ProviderResult


class CrtShProvider:
    name = "crtsh"

    def enabled(self, cfg) -> bool:
        return bool(cfg["providers"].get(self.name, {}).get("enabled", False))

    def ttl(self, cfg) -> int:
        return int(cfg["cache"]["ttl_seconds"].get(self.name, 21600))

    def applies_to(self, artifact_type: str) -> bool:
        return artifact_type == "domain"

    def fetch(self, artifact_type: str, artifact: str, cfg, http) -> ProviderResult:
        base = cfg["providers"][self.name].get("base_url", "https://crt.sh").rstrip("/")
        url = f"{base}/"
        try:
            resp = http.request("GET", url, params={"q": f"%.{artifact}", "output": "json"})
            if resp.status_code != 200:
                return ProviderResult(self.name, False, {}, error=f"HTTP {resp.status_code}")

            data = resp.json()
            names: List[str] = []
            for row in data[:2000]:
                nv = row.get("name_value")
                if not nv:
                    continue
                for line in str(nv).splitlines():
                    line = line.strip().lstrip("*.").rstrip(".")
                    if line and line.lower().endswith(artifact):
                        names.append(line.lower())
            uniq = sorted(set(names))
            summary = {"subdomains_found": len(uniq), "sample": uniq[:25]}
            return ProviderResult(self.name, True, summary, raw={"entries": data[:200]})
        except Exception as e:
            return ProviderResult(self.name, False, {}, error=str(e))
