from __future__ import annotations

import asyncio
import socket
import ssl
from dataclasses import dataclass
from typing import Any

from .utils import RateLimiter
from .fingerprints import parse_http, parse_ssh, parse_smtp, parse_ftp, parse_pop3, parse_imap, parse_redis

@dataclass
class ScanOptions:
    timeout: float = 0.8
    retries: int = 1
    concurrency: int = 500
    rate: float = 0.0
    service_detect: bool = False
    no_dns: bool = False
    ping: bool = True
    ping_ports: tuple[int, ...] = (80, 443, 22, 445, 3389)

async def _try_connect(ip: str, port: int, timeout: float, limiter: RateLimiter) -> tuple[bool, str | None]:
    await limiter.acquire()
    try:
        conn = asyncio.open_connection(ip, port)
        reader, writer = await asyncio.wait_for(conn, timeout=timeout)
        writer.close()
        await writer.wait_closed()
        return True, None
    except asyncio.TimeoutError:
        return False, "timeout"
    except ConnectionRefusedError:
        return False, "refused"
    except OSError as e:
        msg = (str(e) or "").lower()
        if "unreachable" in msg or "no route" in msg or "network is down" in msg:
            return False, "unreachable"
        return False, "other"

async def is_host_up(ip: str, opts: ScanOptions, limiter: RateLimiter) -> bool:
    probe_timeout = min(0.5, opts.timeout)
    for port in opts.ping_ports:
        open_, err = await _try_connect(ip, port, probe_timeout, limiter)
        if open_ or err == "refused":
            return True
    return False

def guess_service_by_port(port: int) -> str | None:
    return {
        21: "ftp", 22: "ssh", 25: "smtp", 53: "domain", 80: "http",
        110: "pop3", 143: "imap", 443: "https", 445: "microsoft-ds",
        465: "smtps", 587: "smtp", 993: "imaps", 995: "pop3s",
        3306: "mysql", 3389: "ms-wbt-server", 5432: "postgresql",
        6379: "redis", 27017: "mongodb", 8443: "https-alt",
    }.get(port)

async def _read_until(reader: asyncio.StreamReader, marker: bytes, max_bytes: int, timeout: float) -> bytes:
    buf = b""
    while marker not in buf and len(buf) < max_bytes:
        chunk = await asyncio.wait_for(reader.read(256), timeout=timeout)
        if not chunk:
            break
        buf += chunk
    return buf[:max_bytes]

async def detect_service(ip: str, port: int, timeout: float, limiter: RateLimiter) -> dict[str, Any]:
    await limiter.acquire()

    use_tls = port in (443, 8443, 993, 995, 465)
    ssl_ctx = None
    if use_tls:
        ssl_ctx = ssl.create_default_context()
        ssl_ctx.check_hostname = False
        ssl_ctx.verify_mode = ssl.CERT_NONE

    try:
        conn = asyncio.open_connection(ip, port, ssl=ssl_ctx, server_hostname=ip if use_tls else None)
        reader, writer = await asyncio.wait_for(conn, timeout=timeout)

        probe = b""
        if port in (80, 81, 8080, 8000, 8008, 8010, 8888, 443, 8443):
            probe = b"HEAD / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"
        elif port in (25, 587, 465):
            probe = b"EHLO x\r\n"
        elif port in (143, 993):
            probe = b". CAPABILITY\r\n"
        elif port in (6379,):
            probe = b"*1\r\n$4\r\nPING\r\n"
        elif port in (21, 110, 995):
            probe = b"QUIT\r\n"

        if probe:
            writer.write(probe)
            await writer.drain()

        if port in (80, 81, 8080, 8000, 8008, 8010, 8888, 443, 8443):
            raw = await _read_until(reader, b"\r\n\r\n", 4096, timeout)
        else:
            raw = await asyncio.wait_for(reader.read(1024), timeout=timeout)

        writer.close()
        await writer.wait_closed()

        text = raw.decode(errors="ignore").replace("\x00", "").strip()

        service, info = None, None
        for parser in (parse_http, parse_ssh, parse_smtp, parse_ftp, parse_imap, parse_pop3, parse_redis):
            service, info = parser(text)
            if service:
                break

        if not service:
            service = guess_service_by_port(port)

        out: dict[str, Any] = {}
        if service:
            out["service"] = service
        if info:
            out["info"] = info
        if text and not info:
            out["banner"] = text[:300]
        return out
    except Exception:
        return {}

async def scan_host(ip: str, ports: list[int], opts: ScanOptions) -> dict[str, Any]:
    limiter = RateLimiter(opts.rate)
    sem = asyncio.Semaphore(opts.concurrency)

    host: dict[str, Any] = {"ip": ip, "status": "down", "ports": []}

    if not opts.no_dns:
        try:
            host["hostname"] = socket.gethostbyaddr(ip)[0]
        except Exception:
            host["hostname"] = None

    if opts.ping:
        if not await is_host_up(ip, opts, limiter):
            host["status"] = "down"
            return host

    host["status"] = "up"

    async def scan_one(port: int) -> dict[str, Any] | None:
        async with sem:
            for _ in range(max(1, opts.retries)):
                open_, err = await _try_connect(ip, port, opts.timeout, limiter)
                if open_:
                    entry: dict[str, Any] = {"port": port, "state": "open"}
                    if opts.service_detect:
                        entry.update(await detect_service(ip, port, opts.timeout, limiter))
                    return entry
                if err == "refused":
                    break
            return None

    results = await asyncio.gather(*[asyncio.create_task(scan_one(p)) for p in ports])
    host["ports"] = sorted([r for r in results if r is not None], key=lambda x: x["port"])
    return host
