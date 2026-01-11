from __future__ import annotations

import re
from typing import Optional

HTTP_STATUS_RE = re.compile(r"^(HTTP/\d(?:\.\d)?)\s+(\d{3})\s*(.*)$", re.IGNORECASE)

def parse_http(text: str) -> tuple[Optional[str], Optional[str]]:
    'Return (service, info) for HTTP-ish responses.'
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    if not lines:
        return None, None
    m = HTTP_STATUS_RE.match(lines[0])
    if not m:
        return None, None
    proto, code, msg = m.group(1), m.group(2), m.group(3)
    server = None
    for ln in lines[1:]:
        if ln.lower().startswith("server:"):
            server = ln.split(":", 1)[1].strip()
            break
    info = f"{proto} {code} {msg}".strip()
    if server:
        info = f"{info} | Server: {server}"
    return "http", info

def parse_ssh(text: str) -> tuple[Optional[str], Optional[str]]:
    first = text.strip().splitlines()[0] if text.strip() else ""
    if first.startswith("SSH-"):
        return "ssh", first[:120]
    return None, None

def parse_smtp(text: str) -> tuple[Optional[str], Optional[str]]:
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    if not lines:
        return None, None
    if lines[0].startswith("220") or "esmtp" in lines[0].lower() or "smtp" in lines[0].lower():
        info = lines[0][:120]
        caps = [ln for ln in lines[1:8] if ln.startswith("250")]
        if caps:
            info = info + " | " + " ".join(caps)[:160]
        return "smtp", info
    return None, None

def parse_ftp(text: str) -> tuple[Optional[str], Optional[str]]:
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    if not lines:
        return None, None
    if lines[0].startswith("220") and ("ftp" in lines[0].lower() or len(lines[0]) > 3):
        return "ftp", lines[0][:120]
    return None, None

def parse_pop3(text: str) -> tuple[Optional[str], Optional[str]]:
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    if not lines:
        return None, None
    if lines[0].startswith("+OK"):
        return "pop3", lines[0][:120]
    return None, None

def parse_imap(text: str) -> tuple[Optional[str], Optional[str]]:
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    if not lines:
        return None, None
    if lines[0].startswith("* OK") or "imap" in lines[0].lower():
        cap = None
        for ln in lines[:10]:
            if "capability" in ln.lower():
                cap = ln
                break
        return "imap", (cap or lines[0])[:180]
    return None, None

def parse_redis(text: str) -> tuple[Optional[str], Optional[str]]:
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    if not lines:
        return None, None
    if lines[0] in ("+PONG", "PONG") or "redis" in lines[0].lower():
        return "redis", lines[0][:120]
    return None, None
