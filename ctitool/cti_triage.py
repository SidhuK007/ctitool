#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import sys
from typing import List, Tuple

from cti.cache import Cache
from cti.config import load_config
from cti.http_client import HttpClient
from cti.normalize import collect_artifacts, validate_artifact
from cti.models import EnrichmentRecord
from cti.scoring import compute_score
from cti.formatters import render_table, render_md, render_quiet




def parse_args(argv: List[str]) -> argparse.Namespace:
    p = argparse.ArgumentParser(description="SOC L1 CTI enrichment CLI (IP/Domain/SHA256).")

    g = p.add_argument_group("artifact selection")
    g.add_argument("--ip", action="append", default=[], help="IP address (repeatable)")
    g.add_argument("--sha256", action="append", default=[], help="SHA256 hash (repeatable)")
    g.add_argument("--domain", action="append", default=[], help="Domain (repeatable)")
    g.add_argument("--auto", action="store_true", help="Auto-detect artifacts from stdin")

    o = p.add_argument_group("output")
    o.add_argument("--table", action="store_true", help="Table output (default)")
    o.add_argument("--json", action="store_true", help="JSON output")
    o.add_argument("--md", action="store_true", help="Markdown output")
    o.add_argument("--quiet", action="store_true", help="One-line verdict/score output")
    o.add_argument("--explain", action="store_true", help="Show more detail per provider")

    c = p.add_argument_group("config")
    c.add_argument("--config", help="Path to YAML config (default: %USERPROFILE%\\.ctitool\\config.yml)")
    c.add_argument("--no-cache", action="store_true", help="Disable cache reads/writes")
    c.add_argument("--redact", action="store_true", help="Redact artifacts in output")
    c.add_argument("--purge-cache",action="store_true",help="Delete all cached enrichment results and exit",)
    c.add_argument("--purge-provider",help="Delete cached results for a single provider (e.g. virustotal, rdap)",)

    return p.parse_args(argv)


def main(argv: List[str]) -> int:
    ns = parse_args(argv)

    # default output mode
    if not (ns.table or ns.json or ns.md or ns.quiet):
        ns.table = True

    cfg = load_config(ns.config)
    if ns.redact:
        cfg["policy"]["redact_artifacts_in_output"] = True

    cache = Cache(cfg["cache"]["path"])
    if ns.no_cache:
        cache.disable()
        # Cache purge actions
    if ns.purge_cache:
        cache.purge()
        print("Cache purged (all providers).")
        return 0

    if ns.purge_provider:
        cache.purge(ns.purge_provider)
        print(f"Cache purged for provider: {ns.purge_provider}")
        return 0


    http = HttpClient(
        timeout_s=int(cfg["timeouts"]["per_request_seconds"]),
        max_attempts=int(cfg["retries"]["max_attempts"]),
        backoff_s=float(cfg["retries"]["backoff_seconds"]),
    )

    targets: List[Tuple[str, str]] = collect_artifacts(ns, sys.stdin)

    if not targets:
        print("No artifacts provided. Use --ip/--sha256/--domain or --auto with stdin.", file=sys.stderr)
        return 2

    outputs: List[dict] = []
    for artifact_type, artifact in targets:
        ok, err = validate_artifact(artifact_type, artifact)
        if not ok:
            rec = EnrichmentRecord.invalid(artifact_type, artifact, err)
            outputs.append(rec.to_dict(cfg))
            continue

        rec = EnrichmentRecord.run(artifact_type, artifact, cfg, cache, http)
        score, verdict, top_reasons = compute_score(artifact_type, rec.provider_results)
        rec.score = score
        rec.verdict = verdict
        rec.top_reasons = top_reasons

        out = rec.to_dict(cfg)
        outputs.append(out)

        if ns.table:
            render_table(out, cfg, explain=ns.explain)
            print()
        elif ns.md:
            render_md(out, cfg)
            print()
        elif ns.quiet:
            render_quiet(out, cfg)

    if ns.json:
        print(json.dumps(outputs, ensure_ascii=False, indent=2))

    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
