from __future__ import annotations

import dataclasses
import datetime as dt
from typing import Any, Dict, List, Optional

ISO = "%Y-%m-%dT%H:%M:%SZ"


def utc_now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime(ISO)


@dataclasses.dataclass
class ProviderResult:
    provider: str
    ok: bool
    summary: Dict[str, Any]
    raw: Optional[Dict[str, Any]] = None
    error: Optional[str] = None


@dataclasses.dataclass
class EnrichmentRecord:
    artifact_type: str
    artifact: str
    timestamp_utc: str
    verdict: str
    score: int
    top_reasons: List[str]
    provider_results: List[ProviderResult]

    @staticmethod
    def invalid(artifact_type: str, artifact: str, error: str) -> "EnrichmentRecord":
        return EnrichmentRecord(
            artifact_type=artifact_type,
            artifact=artifact,
            timestamp_utc=utc_now_iso(),
            verdict="unknown",
            score=0,
            top_reasons=[error],
            provider_results=[],
        )

    @staticmethod
    def run(artifact_type: str, artifact: str, cfg, cache, http) -> "EnrichmentRecord":
        from cti.dns_enrich import dns_enrich
        from cti.providers import get_providers

        provider_results: List[ProviderResult] = []

        # Local DNS enrichment for domains (no API key)
        if artifact_type == "domain":
            try:
                dnsr = dns_enrich(artifact)
                provider_results.append(ProviderResult("dns", True, dnsr, raw=dnsr))
            except Exception as e:
                provider_results.append(ProviderResult("dns", False, {}, error=str(e)))

        for prov in get_providers():
            if not prov.enabled(cfg):
                continue
            if not prov.applies_to(artifact_type):
                continue

            ttl = prov.ttl(cfg)
            cached = cache.get(prov.name, artifact_type, artifact, ttl)
            if cached is not None:
                provider_results.append(
                    ProviderResult(
                        prov.name,
                        bool(cached.get("ok", True)),
                        cached.get("summary", {}) or {},
                        raw=cached.get("raw"),
                        error=cached.get("error"),
                    )
                )
                continue

            res = prov.fetch(artifact_type, artifact, cfg, http)
            # Don't cache "you forgot to configure it" errors — lets users add keys without waiting TTL
            non_cache_errors = {"missing_api_key", "missing_api_token", "missing_api_credentials"}
            if (res.error or "") not in non_cache_errors:
                cache.set(prov.name, artifact_type, artifact, {"ok": res.ok, "summary": res.summary, "raw": res.raw, "error": res.error})

            cache.set(prov.name, artifact_type, artifact, {"ok": res.ok, "summary": res.summary, "raw": res.raw, "error": res.error})
            provider_results.append(res)

        return EnrichmentRecord(
            artifact_type=artifact_type,
            artifact=artifact,
            timestamp_utc=utc_now_iso(),
            verdict="unknown",
            score=0,
            top_reasons=[],
            provider_results=provider_results,
        )

    def to_dict(self, cfg) -> Dict[str, Any]:
        art = self.artifact
        if cfg.get("policy", {}).get("redact_artifacts_in_output"):
            art = art[:4] + "…" + art[-4:] if len(art) > 8 else "***"

        return {
            "artifact_type": self.artifact_type,
            "artifact": art,
            "timestamp_utc": self.timestamp_utc,
            "verdict": self.verdict,
            "score": self.score,
            "top_reasons": self.top_reasons,
            "providers": [
                {"provider": r.provider, "ok": r.ok, "summary": r.summary, "error": r.error}
                for r in self.provider_results
            ],
        }
