from __future__ import annotations

from typing import Any, Dict, List

import dns.resolver


def dns_enrich(domain: str) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    r = dns.resolver.Resolver()
    r.lifetime = 4.0

    def q(rrtype: str, limit: int = 20) -> List[str]:
        try:
            ans = r.resolve(domain, rrtype)
            return [str(a).strip() for a in ans[:limit]]
        except Exception:
            return []

    out["A"] = q("A", 50)
    out["AAAA"] = q("AAAA", 50)
    out["NS"] = q("NS", 20)
    out["MX"] = q("MX", 20)
    out["TXT"] = q("TXT", 20)

    try:
        ans = r.resolve(domain, "A")
        out["A_ttl"] = getattr(ans.rrset, "ttl", None)
    except Exception:
        out["A_ttl"] = None

    out["ip_count"] = len(set(out["A"] + out["AAAA"]))
    return out
