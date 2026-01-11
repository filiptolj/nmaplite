from __future__ import annotations

import argparse
import asyncio
from pathlib import Path
from typing import Any

from .ports import top_ports
from .scanner import ScanOptions, scan_host
from .utils import expand_targets, parse_ports, parse_exclude
from .output import to_text, to_json, to_grep

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="nmaplite", description="A small nmap-like TCP connect scanner (asyncio).")
    p.add_argument("target", help="Target: IP, CIDR, or hostname")

    ports_g = p.add_mutually_exclusive_group()
    ports_g.add_argument("-p", "--ports", help='Ports spec: "22,80,443" or "1-1024" or mixed.')
    ports_g.add_argument("--top-ports", type=int, help="Scan top N common TCP ports.")

    p.add_argument("-sV", dest="service_detect", action="store_true", help="Service detection (protocol-aware probes).")
    p.add_argument("-Pn", dest="pn", action="store_true", help="Skip host discovery (treat all targets as up).")
    p.add_argument("-n", dest="no_dns", action="store_true", help="No DNS resolution.")
    p.add_argument("--exclude", action="append", default=[], help="Exclude target (IP or CIDR). Can be repeated.")

    p.add_argument("--timeout", type=float, default=0.8, help="Per-connection timeout seconds.")
    p.add_argument("--retries", type=int, default=1, help="Retries per port (default 1).")
    p.add_argument("--concurrency", type=int, default=500, help="Max concurrent connections (per host).")
    p.add_argument("--rate", type=float, default=0.0, help="Max connection attempts per second (0=unlimited).")

    out_g = p.add_argument_group("output")
    out_g.add_argument("-oN", metavar="FILE", help="Normal output to file.")
    out_g.add_argument("-oJ", metavar="FILE", help="JSON output to file.")
    out_g.add_argument("-oG", metavar="FILE", help="Greppable output to file.")
    return p

async def run(args: argparse.Namespace) -> list[dict[str, Any]]:
    targets = [t for t in expand_targets(args.target) if t not in parse_exclude(args.exclude)]
    if args.ports:
        ports = parse_ports(args.ports)
    elif args.top_ports:
        ports = top_ports(args.top_ports)
    else:
        ports = top_ports(100)

    opts = ScanOptions(
        timeout=args.timeout,
        retries=args.retries,
        concurrency=args.concurrency,
        rate=args.rate,
        service_detect=args.service_detect,
        no_dns=args.no_dns,
        ping=not args.pn,
    )

    results: list[dict[str, Any]] = []
    for ip in targets:
        host_res = await scan_host(ip, ports, opts)
        results.append(host_res)
        print(to_text([host_res]))
    return results

def write_file(path: str, content: str) -> None:
    Path(path).write_text(content, encoding="utf-8")

def main() -> None:
    args = build_parser().parse_args()
    results = asyncio.run(run(args))
    if args.oN:
        write_file(args.oN, to_text(results))
    if args.oJ:
        write_file(args.oJ, to_json(results))
    if args.oG:
        write_file(args.oG, to_grep(results))

if __name__ == "__main__":
    main()
