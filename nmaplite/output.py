from __future__ import annotations

import json
from typing import Any

def to_text(results: list[dict[str, Any]]) -> str:
    lines: list[str] = []
    for host in results:
        ip = host["ip"]
        name = host.get("hostname")
        status = host.get("status")
        header = f"{ip}" + (f" ({name})" if name else "") + f" - {status}"
        lines.append(header)

        for p in host.get("ports", []):
            svc = p.get("service")
            info = p.get("info")
            banner = p.get("banner")

            extra = []
            if svc:
                extra.append(svc)
            if info:
                extra.append(info)
            elif banner:
                extra.append(banner.replace("\r", " ").replace("\n", " ").strip()[:120])

            extra_s = "  " + " | ".join(extra) if extra else ""
            lines.append(f"  {p['port']:>5}/tcp  {p['state']}{extra_s}")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"

def to_grep(results: list[dict[str, Any]]) -> str:
    lines: list[str] = []
    for host in results:
        ip = host["ip"]
        name = host.get("hostname") or ""
        ports = host.get("ports", [])
        if not ports:
            lines.append(f"Host: {ip} ({name}) Status: {host.get('status','unknown')}")
            continue
        port_parts = []
        for p in ports:
            svc = p.get("service") or ""
            info = p.get("info") or ""
            tag = f"{svc} {info}".strip()
            port_parts.append(f"{p['port']}/{p['state']}/tcp//{tag}///")
        lines.append(f"Host: {ip} ({name}) Ports: " + ", ".join(port_parts))
    return "\n".join(lines).rstrip() + "\n"

def to_json(results: list[dict[str, Any]]) -> str:
    return json.dumps(results, indent=2, sort_keys=False) + "\n"
