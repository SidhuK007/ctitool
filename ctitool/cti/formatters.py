from __future__ import annotations

import datetime as dt
import json
from typing import Any, Dict, List, Optional

try:
    from rich.console import Console
    from rich.table import Table
    from rich.text import Text
    from rich import box
    RICH = True
except Exception:
    RICH = False


def _unavailable(v: Any) -> str:
    if v is None:
        return "unavailable"
    if isinstance(v, str) and not v.strip():
        return "unavailable"
    if v == [] or v == {}:
        return "unavailable"
    return str(v)


def _fmt_epoch_maybe(value: Any) -> str:
    """
    VirusTotal last_analysis_date is often an epoch (seconds).
    Convert if it looks like an int epoch; otherwise return as string.
    """
    try:
        if value is None:
            return "unavailable"
        # some APIs return as int, some as str
        n = int(value)
        # heuristic: epoch seconds in plausible range (2000-01-01 to 2100-01-01)
        if 946684800 <= n <= 4102444800:
            return dt.datetime.fromtimestamp(n, dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        return str(value)
    except Exception:
        return _unavailable(value)


def _fmt_rdap_events(events: Any) -> List[str]:
    """
    events is a list of dicts with eventAction/eventDate.
    Render as lines:
      - registration: 2023-12-28T...
      - last changed: 2023-12-28T...
    If missing, show unavailable.
    """
    if not isinstance(events, list) or not events:
        return ["- unavailable"]
    lines: List[str] = []
    for ev in events:
        if not isinstance(ev, dict):
            continue
        action = _unavailable(ev.get("eventAction"))
        date = _unavailable(ev.get("eventDate"))
        lines.append(f"- {action}: {date}")
    return lines if lines else ["- unavailable"]


def _verdict_style(verdict: str) -> str:
    v = (verdict or "").lower()
    if v == "malicious":
        return "bold red"
    if v == "suspicious":
        return "bold yellow"
    if v == "benign":
        return "bold green"
    return "bold white"


def _field_line(field: str, value: Any) -> str:
    # field in blue, value normal
    return f"[blue]{field}[/blue]: {_unavailable(value)}"


def _provider_lines(provider: str, summary: Dict[str, Any]) -> List[str]:
    """
    One field per line. Also normalize specific fields to be readable.
    Fill missing fields with 'unavailable'.
    """
    if not isinstance(summary, dict):
        return [_field_line("data", "unavailable")]

    lines: List[str] = []

    if provider == "rdap":
        # pick key fields for RDAP
        lines.append(_field_line("handle", summary.get("handle")))
        lines.append(_field_line("name", summary.get("name")))
        lines.append(_field_line("type", summary.get("type")))
        lines.append(_field_line("startAddress", summary.get("startAddress")))
        lines.append(_field_line("endAddress", summary.get("endAddress")))
        lines.append(_field_line("ipVersion", summary.get("ipVersion")))
        lines.append(_field_line("status", json.dumps(summary.get("status")) if summary.get("status") is not None else None))

        # events: pretty multi-line block
        lines.append("[blue]events[/blue]:")
        for ev_line in _fmt_rdap_events(summary.get("events")):
            lines.append(f"  {ev_line}")

        return lines

    if provider == "virustotal":
        # VT fields, with nicer date handling
        lines.append(_field_line("malicious", summary.get("malicious")))
        lines.append(_field_line("suspicious", summary.get("suspicious")))
        lines.append(_field_line("harmless", summary.get("harmless")))
        lines.append(_field_line("undetected", summary.get("undetected")))
        lines.append(_field_line("reputation", summary.get("reputation")))
        lines.append(_field_line("threat_label", summary.get("threat_label")))
        lines.append(_field_line("tags", json.dumps(summary.get("tags")) if summary.get("tags") is not None else None))

        lad = summary.get("last_analysis_date")
        lines.append(_field_line("last_analysis_date", _fmt_epoch_maybe(lad)))
        return lines

    # Default: render each key on its own line, sorted
    for k in sorted(summary.keys()):
        v = summary.get(k)
        if isinstance(v, (dict, list)):
            v_str = json.dumps(v, ensure_ascii=False, indent=None)
        else:
            v_str = v
        lines.append(_field_line(k, v_str))
    return lines or [_field_line("data", "unavailable")]


def render_table(record: Dict[str, Any], cfg: Dict[str, Any], explain: bool) -> None:
    """
    New output style:
    - Artifact type in yellow
    - Verdict colored (benign green, malicious red, suspicious yellow)
    - Score line separate
    - Reasons on next line(s)
    - Provider table with "Field: value" one per line
    """
    art_type = record.get("artifact_type", "unavailable")
    art_value = record.get("artifact", "unavailable")
    verdict = record.get("verdict", "unknown")
    score = record.get("score", 0)
    reasons = record.get("top_reasons", []) or []

    if not RICH:
        # fallback (basic, no color)
        print(f"Artifact: {art_type}  {art_value}")
        print(f"Verdict: {verdict}")
        print(f"Score: {score}")
        if reasons:
            print("Why:")
            for r in reasons:
                print(f"  - {r}")
        print("Provider summaries:")
        for p in record.get("providers", []):
            print(f"\n[{p.get('provider')}] ok={p.get('ok')}")
            if p.get("ok"):
                for line in _provider_lines(p.get("provider", ""), p.get("summary", {}) or {}):
                    print(line.replace("[blue]", "").replace("[/blue]", ""))
            else:
                print(f"error: {p.get('error') or 'unavailable'}")
        return

    console = Console()

    # Artifact line: type yellow
    console.print(f"[bold]Artifact:[/bold] [yellow]{art_type}[/yellow]  {art_value}")

    # Verdict line: colored by value
    console.print(f"[bold]Verdict:[/bold] [{_verdict_style(verdict)}]{verdict}[/]")

    # Score + reasons
    console.print(f"[bold]Score:[/bold] {score}")
    if reasons:
        console.print("[bold]Why:[/bold]")
        for r in reasons:
            console.print(f"  • {r}")

    # Provider table
    t = Table(title="Provider summaries", box=box.SIMPLE_HEAVY)
    t.add_column("Provider", style="bold")
    t.add_column("Status", justify="center")
    t.add_column("Details")

    for p in record.get("providers", []):
        prov = p.get("provider", "unavailable")
        ok = bool(p.get("ok", False))
        status = "[green]OK[/green]" if ok else "[red]FAIL[/red]"

        if ok:
            summary = p.get("summary", {}) or {}
            lines = _provider_lines(prov, summary)
            details = "\n".join(lines)
        else:
            details = f"[blue]error[/blue]: {_unavailable(p.get('error'))}"

        t.add_row(prov, status, details)

    console.print(t)


def render_md(record: Dict[str, Any], cfg: Dict[str, Any]) -> None:
    # unchanged from your prior version; keep if you use --md
    print(f"### CTI Triage: `{record.get('artifact_type')}` `{record.get('artifact')}`")
    print(f"- **Verdict:** {record.get('verdict')}")
    print(f"- **Score:** {record.get('score')}/100")
    if record.get("top_reasons"):
        print("- **Why:**")
        for r in record["top_reasons"]:
            print(f"  - {r}")
    print("\n**Provider highlights**")
    for p in record.get("providers", []):
        if not p.get("ok"):
            continue
        print(f"- **{p.get('provider')}**: {json.dumps(p.get('summary', {}), ensure_ascii=False)}")


def render_quiet(record: Dict[str, Any], cfg: Dict[str, Any]) -> None:
    print(f"{record.get('verdict')}\t{record.get('score')}\t{record.get('artifact_type')}\t{record.get('artifact')}")
