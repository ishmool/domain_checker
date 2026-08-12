#!/usr/bin/env python3
"""
WHOIS fallback for domains that RDAP couldn't resolve.
Reads domain_results.csv, filters for 'unknown' status, queries via raw WHOIS sockets.

Usage:
    python3 check_whois.py [--concurrency 10] [--resume]

Output: whois_results.csv
"""

import argparse
import asyncio
import csv
import re
import sys
from pathlib import Path

from tqdm import tqdm

INPUT_CSV = Path(__file__).parent / "domain_results.csv"
OUTPUT_CSV = Path(__file__).parent / "whois_results.csv"

FIELDNAMES = [
    "domain", "registered", "registrar", "created", "expires",
    "status", "nameservers", "error",
]

WHOIS_SERVERS = {
    "com":      "whois.verisign-grs.com",
    "net":      "whois.verisign-grs.com",
    "org":      "whois.pir.org",
    "co":       "whois.registry.co",
    "io":       "whois.nic.io",
    "ai":       "whois.nic.ai",
    "de":       "whois.denic.de",
    "fr":       "whois.nic.fr",
    "ch":       "whois.nic.ch",
    "at":       "whois.nic.at",
    "it":       "whois.nic.it",
    "me":       "whois.nic.me",
    "biz":      "whois.biz",
    "mx":       "whois.mx",
    "in":       "whois.registry.in",
    "ca":       "whois.cira.ca",
    "co.uk":    "whois.nic.uk",
    "org.uk":   "whois.nic.uk",
    "com.au":   "whois.auda.org.au",
    "net.au":   "whois.auda.org.au",
    "org.au":   "whois.auda.org.au",
    "com.br":   "whois.registro.br",
    "co.in":    "whois.registry.in",
    "co.nz":    "whois.srs.net.nz",
    "co.za":    "whois.registry.net.za",
    "info":     "whois.afilias.net",
    "online":   "whois.nic.online",
    "store":    "whois.nic.store",
    "shop":     "whois.nic.shop",
    "site":     "whois.nic.site",
    "app":      "whois.nic.google",
    "dev":      "whois.nic.google",
    "xyz":      "whois.nic.xyz",
    "tech":     "whois.nic.tech",
    "studio":   "whois.identity.digital",
    "art":      "whois.identity.digital",
    "club":     "whois.identity.digital",
    "pro":      "whois.identity.digital",
    "life":     "whois.identity.digital",
    "world":    "whois.identity.digital",
    "design":   "whois.identity.digital",
    "space":    "whois.identity.digital",
    "care":     "whois.identity.digital",
    "agency":   "whois.identity.digital",
    "london":   "whois.nic.london",
    "nl":       "whois.domain-registry.nl",
    "be":       "whois.dns.be",
    "es":       "whois.nic.es",
    "pt":       "whois.dns.pt",
    "pl":       "whois.dns.pl",
    "se":       "whois.iis.se",
    "no":       "whois.norid.no",
    "fi":       "whois.fi",
    "dk":       "whois.punktum.dk",
    "jp":       "whois.jprs.jp",
    "kr":       "whois.kr",
    "cn":       "whois.cnnic.cn",
    "ru":       "whois.tcinet.ru",
    "eu":       "whois.eu",
    "us":       "whois.nic.us",
    "tv":       "whois.nic.tv",
    "cc":       "ccwhois.verisign-grs.com",
    "la":       "whois.nic.la",
    "co.il":    "whois.isoc.org.il",
    "org.il":   "whois.isoc.org.il",
    "ac.il":    "whois.isoc.org.il",
    "cl":       "whois.nic.cl",
    "pe":       "kero.yachay.pe",
    "ar":       "whois.nic.ar",
    "sg":       "whois.sgnic.sg",
    "hk":       "whois.hkirc.hk",
    "nz":       "whois.srs.net.nz",
    "ie":       "whois.weare.ie",
}

NOT_FOUND_PATTERNS = [
    re.compile(r"status:\s*free", re.I),
    re.compile(r"status:\s*available", re.I),
    re.compile(r"status:\s*AVAILABLE", re.I),
    re.compile(r"^No match", re.I | re.M),
    re.compile(r"^NOT FOUND", re.I | re.M),
    re.compile(r"Domain not found", re.I),
    re.compile(r"No Data Found", re.I),
    re.compile(r"No entries found", re.I),
    re.compile(r"^No Object Found", re.I | re.M),
    re.compile(r"AVAILABLE\s*$", re.I | re.M),
    re.compile(r"^% No match for", re.I | re.M),
    re.compile(r"is free$", re.I | re.M),
    re.compile(r"^El dominio no se encuentra registrado", re.I | re.M),
]

RATE_LIMIT_PATTERNS = [
    re.compile(r"rate limit", re.I),
    re.compile(r"too many", re.I),
    re.compile(r"queries exceeded", re.I),
    re.compile(r"not permitted", re.I),
    re.compile(r"try again later", re.I),
    re.compile(r"quota exceeded", re.I),
    re.compile(r"maximum.*queries", re.I),
]


def get_whois_server(domain: str) -> str | None:
    parts = domain.lower().split(".")
    for i in range(len(parts) - 1):
        suffix = ".".join(parts[i + 1:])
        if suffix in WHOIS_SERVERS:
            return WHOIS_SERVERS[suffix]
    return None


def parse_whois(text: str, domain: str) -> dict:
    result = {"domain": domain, "registered": "", "registrar": "",
              "created": "", "expires": "", "status": "", "nameservers": "", "error": ""}

    if not text or len(text.strip()) < 10:
        result["registered"] = "unknown"
        result["error"] = "empty_response"
        return result

    for pat in RATE_LIMIT_PATTERNS:
        if pat.search(text):
            result["registered"] = "unknown"
            result["error"] = "rate_limited"
            return result

    for pat in NOT_FOUND_PATTERNS:
        if pat.search(text):
            result["registered"] = "no"
            return result

    registrar = ""
    created = ""
    expires = ""
    nameservers = []
    status_codes = []

    for line in text.split("\n"):
        line = line.strip()
        if not line or line.startswith("%") or line.startswith("#") or line.startswith(">"):
            continue

        low = line.lower()

        if not registrar:
            for label in ["registrar:", "registrar name:", "registrant:", "sponsoring registrar:"]:
                if low.startswith(label):
                    registrar = line.split(":", 1)[1].strip()
                    break

        if not created:
            for label in ["creation date:", "created:", "created on:", "registration date:",
                          "registered:", "domain_dateregistered:", "registered on:"]:
                if low.startswith(label):
                    created = line.split(":", 1)[1].strip()
                    break

        if not expires:
            for label in ["registry expiry date:", "expiration date:", "expires:",
                          "expire date:", "paid-till:", "renewal date:", "expires on:"]:
                if low.startswith(label):
                    expires = line.split(":", 1)[1].strip()
                    break

        for label in ["name server:", "nserver:", "nameservers:"]:
            if low.startswith(label):
                ns = line.split(":", 1)[1].strip().split()[0]
                if ns and ns not in nameservers:
                    nameservers.append(ns)
                break

        if low.startswith("domain status:") or low.startswith("status:"):
            s = line.split(":", 1)[1].strip().split()[0]
            if s and s not in status_codes:
                status_codes.append(s)

    if registrar or created or expires or nameservers or status_codes:
        result["registered"] = "yes"
        result["registrar"] = registrar
        result["created"] = created
        result["expires"] = expires
        result["nameservers"] = "; ".join(nameservers[:4])
        result["status"] = "; ".join(status_codes[:3])
    elif any(kw in text.lower() for kw in ["domain name:", "domain:", "registr"]):
        result["registered"] = "yes"
        result["registrar"] = registrar
    else:
        result["registered"] = "unknown"
        result["error"] = "unparseable"

    return result


_server_locks: dict[str, asyncio.Semaphore] = {}
_server_delays: dict[str, float] = {
    "whois.nic.ch": 4.0,
    "whois.denic.de": 1.0,
    "whois.nic.it": 2.0,
    "whois.nic.fr": 1.5,
    "whois.dns.be": 2.0,
    "whois.mx": 1.5,
    "whois.nic.es": 2.0,
    "whois.registry.co": 2.0,
    "whois.nic.io": 2.0,
    "whois.nic.ai": 2.0,
    "whois.isoc.org.il": 2.0,
}

def _get_server_lock(server: str) -> asyncio.Semaphore:
    if server not in _server_locks:
        strict = server in _server_delays
        _server_locks[server] = asyncio.Semaphore(1 if strict else 3)
    return _server_locks[server]


async def whois_query(domain: str, server: str, semaphore: asyncio.Semaphore) -> dict:
    result = {"domain": domain, "registered": "", "registrar": "",
              "created": "", "expires": "", "status": "", "nameservers": "", "error": ""}

    if not server:
        result["registered"] = "unknown"
        result["error"] = "no_whois_server"
        return result

    server_lock = _get_server_lock(server)
    delay = _server_delays.get(server, 0.3)

    async with semaphore:
        async with server_lock:
            try:
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(server, 43), timeout=10
                )

                query = f"{domain}\r\n"
                writer.write(query.encode())
                await writer.drain()

                data = await asyncio.wait_for(reader.read(8192), timeout=15)
                writer.close()

                text = data.decode("utf-8", errors="replace")
                await asyncio.sleep(delay)
                return parse_whois(text, domain)

            except asyncio.TimeoutError:
                result["registered"] = "unknown"
                result["error"] = "timeout"
                return result
            except ConnectionRefusedError:
                result["registered"] = "unknown"
                result["error"] = f"connection_refused:{server}"
                return result
            except Exception as e:
                result["registered"] = "unknown"
                result["error"] = str(e)[:80]
                return result


async def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--concurrency", type=int, default=10)
    parser.add_argument("--resume", action="store_true")
    parser.add_argument("--limit", type=int, default=0)
    args = parser.parse_args()

    domains = []
    with open(INPUT_CSV) as f:
        for row in csv.DictReader(f):
            if row["registered"] == "unknown":
                domains.append(row["domain"])

    if args.limit > 0:
        domains = domains[:args.limit]

    print(f"Loaded {len(domains):,} unknown domains from {INPUT_CSV.name}")

    done = set()
    if args.resume and OUTPUT_CSV.exists():
        with open(OUTPUT_CSV) as f:
            for row in csv.DictReader(f):
                done.add(row["domain"])
        print(f"Resuming: {len(done):,} already checked, {len(domains) - len(done):,} remaining")

    remaining = [d for d in domains if d not in done]
    if not remaining:
        print("All domains already checked.")
        return

    no_server = sum(1 for d in remaining if not get_whois_server(d))
    print(f"WHOIS server mapped: {len(remaining) - no_server:,} | No server: {no_server:,}")

    mode = "a" if args.resume and done else "w"
    outfile = open(OUTPUT_CSV, mode, newline="")
    writer = csv.DictWriter(outfile, fieldnames=FIELDNAMES)
    if mode == "w":
        writer.writeheader()

    semaphore = asyncio.Semaphore(args.concurrency)
    progress = tqdm(total=len(remaining), desc="WHOIS lookup", unit="domain")
    stats = {"yes": 0, "no": 0, "unknown": 0, "errors": 0}

    batch_size = 100
    retry_queue = []

    for i in range(0, len(remaining), batch_size):
        batch = remaining[i:i + batch_size]
        tasks = []
        for d in batch:
            server = get_whois_server(d)
            tasks.append(whois_query(d, server, semaphore))

        results = await asyncio.gather(*tasks)

        for r in results:
            if r["error"] == "rate_limited":
                retry_queue.append(r["domain"])
                progress.update(1)
            else:
                writer.writerow(r)
                reg = r["registered"]
                if reg in stats:
                    stats[reg] += 1
                if r["error"]:
                    stats["errors"] += 1
                progress.update(1)

        outfile.flush()
        await asyncio.sleep(0.2)

    if retry_queue:
        print(f"\nRetrying {len(retry_queue):,} rate-limited domains with slower pace...")
        retry_sem = asyncio.Semaphore(3)
        for d in retry_queue:
            server = get_whois_server(d)
            r = await whois_query(d, server, retry_sem)
            writer.writerow(r)
            reg = r["registered"]
            if reg in stats:
                stats[reg] += 1
            if r["error"]:
                stats["errors"] += 1
            await asyncio.sleep(1.0)
        outfile.flush()

    progress.close()
    outfile.close()

    print(f"\nDone! Results in {OUTPUT_CSV}")
    print(f"  Registered:   {stats['yes']:>8,}")
    print(f"  Available:    {stats['no']:>8,}")
    print(f"  Unknown:      {stats['unknown']:>8,}")
    print(f"  Errors:       {stats['errors']:>8,}")


if __name__ == "__main__":
    asyncio.run(main())
