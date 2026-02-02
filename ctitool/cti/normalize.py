from __future__ import annotations

import ipaddress
import re
from typing import IO, List, Tuple


def is_sha256(s: str) -> bool:
    return bool(re.fullmatch(r"[a-fA-F0-9]{64}", s.strip()))


def is_domain(s: str) -> bool:
    s = s.strip().lower().rstrip(".")
    if len(s) < 3 or len(s) > 253:
        return False
    if " " in s or "/" in s:
        return False
    if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", s):
        return False
    labels = s.split(".")
    if len(labels) < 2:
        return False
    for lab in labels:
        if not lab or len(lab) > 63:
            return False
        if not re.fullmatch(r"[a-z0-9-]+", lab):
            return False
        if lab.startswith("-") or lab.endswith("-"):
            return False
    return True


def detect_artifact(s: str) -> Tuple[str, str]:
    s = s.strip()
    try:
        ipaddress.ip_address(s)
        return ("ip", s)
    except Exception:
        pass
    if is_sha256(s):
        return ("sha256", s.lower())
    if is_domain(s):
        return ("domain", s.lower().rstrip("."))
    return ("unknown", s)


def validate_artifact(artifact_type: str, artifact: str) -> Tuple[bool, str]:
    if artifact_type == "ip":
        try:
            ipaddress.ip_address(artifact)
            return True, ""
        except Exception:
            return False, "Invalid IP"
    if artifact_type == "sha256":
        return (True, "") if is_sha256(artifact) else (False, "Invalid SHA256")
    if artifact_type == "domain":
        return (True, "") if is_domain(artifact) else (False, "Invalid domain")
    return False, "Unknown artifact type"


def collect_artifacts(ns, stdin: IO[str]) -> List[Tuple[str, str]]:
    artifacts: List[Tuple[str, str]] = []

    for ip in ns.ip:
        artifacts.append(("ip", ip.strip()))
    for h in ns.sha256:
        artifacts.append(("sha256", h.strip().lower()))
    for d in ns.domain:
        artifacts.append(("domain", d.strip().lower().rstrip(".")))

    if ns.auto and not stdin.isatty():
        for line in stdin:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            t, v = detect_artifact(line)
            if t != "unknown":
                artifacts.append((t, v))

    # de-dup
    seen = set()
    uniq: List[Tuple[str, str]] = []
    for t, v in artifacts:
        key = (t, v)
        if key not in seen:
            seen.add(key)
            uniq.append(key)
    return uniq
