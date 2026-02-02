from __future__ import annotations

import json
import os
from typing import Any, Dict, Optional

import yaml

DEFAULT_CONFIG: Dict[str, Any] = {
    "cache": {
        "path": "~/.ctitool/cache.sqlite",
        "ttl_seconds": {
            "rdap": 86400,
            "shodan": 21600,
            "censys": 21600,
            "ipinfo": 86400,
            "ipapi": 86400,
            "virustotal": 21600,
            "hybrid_analysis": 21600,
            "crtsh": 86400,
        },
    },
    "timeouts": {"per_request_seconds": 12},
    "retries": {"max_attempts": 3, "backoff_seconds": 1.0},
    "providers": {
        "rdap": {"enabled": True, "base_url": "https://rdap.org"},
        "shodan": {"enabled": True, "api_key": "Provider_API_key"},
        "censys": {"enabled": True, "api_id": "Provider_API_key", "api_secret": "Provider_API_key"},
        "ipinfo": {"enabled": True, "token": "Provider_API_key"},
        "ipapi": {"enabled": False, "base_url": "http://ip-api.com/json"},
        "virustotal": {"enabled": True, "api_key": "Provider_API_key"},
        "hybrid_analysis": {"enabled": True, "api_key": "Provider_API_key", "user_agent": "FalconSandbox"},
        "crtsh": {"enabled": True, "base_url": "https://crt.sh"},
    },
    "policy": {
        "redact_artifacts_in_output": False,
        "allow_submissions": False,
    },
}

ENV_MAP = {
    "providers.virustotal.api_key": "VT_API_KEY",
    "providers.shodan.api_key": "SHODAN_API_KEY",
    "providers.censys.api_id": "CENSYS_API_ID",
    "providers.censys.api_secret": "CENSYS_API_SECRET",
    "providers.ipinfo.token": "IPINFO_TOKEN",
    "providers.hybrid_analysis.api_key": "HA_API_KEY",
}


def deep_merge(a: Dict[str, Any], b: Dict[str, Any]) -> Dict[str, Any]:
    out = dict(a)
    for k, v in (b or {}).items():
        if k in out and isinstance(out[k], dict) and isinstance(v, dict):
            out[k] = deep_merge(out[k], v)
        else:
            out[k] = v
    return out


def set_dotted(cfg: Dict[str, Any], dotted: str, value: Any) -> None:
    parts = dotted.split(".")
    cur = cfg
    for p in parts[:-1]:
        if p not in cur or not isinstance(cur[p], dict):
            cur[p] = {}
        cur = cur[p]
    cur[parts[-1]] = value


def load_config(path: Optional[str]) -> Dict[str, Any]:
    cfg = json.loads(json.dumps(DEFAULT_CONFIG))
    default_path = os.path.expanduser(r"~\.ctitool\config.yml")
    p = os.path.expanduser(path) if path else default_path

    if os.path.exists(p):
        with open(p, "r", encoding="utf-8") as f:
            user_cfg = yaml.safe_load(f) or {}
        cfg = deep_merge(cfg, user_cfg)

    for dotted, env in ENV_MAP.items():
        val = os.environ.get(env)
        if val:
            set_dotted(cfg, dotted, val)

    # expand cache path
    cfg["cache"]["path"] = os.path.expanduser(cfg["cache"]["path"])
    return cfg
