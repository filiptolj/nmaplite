from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass
from ipaddress import ip_network, ip_address
import socket

def parse_ports(spec: str) -> list[int]:
    spec = spec.strip()
    if not spec:
        return []
    ports: set[int] = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            a, b = part.split("-", 1)
            start = int(a.strip())
            end = int(b.strip())
            if start > end:
                start, end = end, start
            for p in range(start, end + 1):
                if 1 <= p <= 65535:
                    ports.add(p)
        else:
            p = int(part)
            if 1 <= p <= 65535:
                ports.add(p)
    return sorted(ports)

def expand_targets(target: str) -> list[str]:
    target = target.strip()
    if "/" in target:
        net = ip_network(target, strict=False)
        return [str(ip) for ip in net.hosts()]

    try:
        ip_address(target)
        return [target]
    except ValueError:
        pass

    infos = socket.getaddrinfo(target, None, proto=socket.IPPROTO_TCP)
    addrs = sorted({info[4][0] for info in infos})
    return addrs

def parse_exclude(exclude: list[str]) -> set[str]:
    out: set[str] = set()
    for item in exclude:
        item = item.strip()
        if not item:
            continue
        if "/" in item:
            net = ip_network(item, strict=False)
            out.update(str(ip) for ip in net.hosts())
        else:
            out.add(item)
    return out

@dataclass
class RateLimiter:
    rate: float
    _lock: asyncio.Lock = asyncio.Lock()
    _next_allowed: float = 0.0

    async def acquire(self) -> None:
        if self.rate <= 0:
            return
        async with self._lock:
            now = time.monotonic()
            if now < self._next_allowed:
                await asyncio.sleep(self._next_allowed - now)
                now = time.monotonic()
            self._next_allowed = now + (1.0 / self.rate)
