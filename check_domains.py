#!/usr/bin/env python3
"""
Check domain registration status and registrar via RDAP (the modern WHOIS replacement).
Reads domains from the Quix export CSV, writes results to a CSV.

Usage:
    python3 check_domains.py [--concurrency 15] [--resume]

Output: domain_results.csv in the same directory.
Resume: if interrupted, re-run with --resume to skip already-checked domains.
"""

import argparse
import asyncio
import csv
import json
import os
import sys
import time
from pathlib import Path

import httpx
from tqdm import tqdm

INPUT_CSV = Path(__file__).parent / "result_3172504_3596027.csv"
OUTPUT_CSV = Path(__file__).parent / "domain_results.csv"
BOOTSTRAP_CACHE = Path(__file__).parent / ".rdap_bootstrap.json"
IANA_BOOTSTRAP_URL = "https://data.iana.org/rdap/dns.json"

FIELDNAMES = [
    "domain", "registered", "registrar", "created", "expires",
    "status", "nameservers", "error",
]


async def fetch_rdap_bootstrap(client: httpx.AsyncClient) -> dict[str, str]:
    """Fetch IANA RDAP bootstrap and return {tld: rdap_base_url} mapping."""
    if BOOTSTRAP_CACHE.exists():
        age_hours = (time.time() - BOOTSTRAP_CACHE.stat().st_mtime) / 3600
        if age_hours < 24:
            return json.loads(BOOTSTRAP_CACHE.read_text())

    resp = await client.get(IANA_BOOTSTRAP_URL, timeout=30)
    resp.raise_for_status()
    data = resp.json()

    mapping = {}
    for entry in data.get("services", []):
        tlds, urls = entry
        base_url = urls[0].rstrip("/")
        for tld in tlds:
            mapping[tld.lower()] = base_url

    BOOTSTRAP_CACHE.write_text(json.dumps(mapping))
    return mapping


def get_rdap_url(domain: str, bootstrap: dict[str, str]) -> str | None:
    """Find the RDAP base URL for a domain by matching its TLD against the bootstrap."""
    parts = domain.lower().split(".")
    # Try longest suffix first: com.br before com
    for i in range(len(parts) - 1):
        suffix = ".".join(parts[i + 1:])
        if suffix in bootstrap:
            return bootstrap[suffix]
    return None


def parse_rdap_response(data: dict) -> dict:
    """Extract registrar, dates, status, nameservers from RDAP JSON."""
    registrar = ""
    for entity in data.get("entities", []):
        roles = entity.get("roles", [])
        if "registrar" in roles:
            vcard = entity.get("vcardArray", [None, []])[1] if entity.get("vcardArray") else []
            for item in vcard:
                if item[0] == "fn":
                    registrar = item[3]
                    break
            if not registrar:
                registrar = entity.get("handle", "")
            break

    events = {e["eventAction"]: e["eventDate"] for e in data.get("events", [])}
    nameservers = [ns.get("ldhName", "") for ns in data.get("nameservers", [])]
    status_list = data.get("status", [])

    return {
        "registered": "yes",
        "registrar": registrar,
        "created": events.get("registration", ""),
        "expires": events.get("expiration", ""),
        "status": "; ".join(status_list[:3]),
        "nameservers": "; ".join(nameservers[:4]),
    }


async def check_domain(
    client: httpx.AsyncClient,
    domain: str,
    bootstrap: dict[str, str],
    semaphore: asyncio.Semaphore,
) -> dict:
    """Look up a single domain via RDAP."""
    result = {"domain": domain, "registered": "", "registrar": "", "created": "",
              "expires": "", "status": "", "nameservers": "", "error": ""}

    base_url = get_rdap_url(domain, bootstrap)
    if not base_url:
        result["error"] = "no_rdap_server_for_tld"
        result["registered"] = "unknown"
        return result

    url = f"{base_url}/domain/{domain}"
    async with semaphore:
        try:
            resp = await client.get(url, timeout=15, follow_redirects=True)

            if resp.status_code == 200:
                parsed = parse_rdap_response(resp.json())
                result.update(parsed)
            elif resp.status_code == 404:
                result["registered"] = "no"
            elif resp.status_code == 429:
                result["error"] = "rate_limited"
                result["registered"] = "unknown"
            else:
                result["error"] = f"http_{resp.status_code}"
                result["registered"] = "unknown"

        except httpx.TimeoutException:
            result["error"] = "timeout"
            result["registered"] = "unknown"
        except Exception as e:
            result["error"] = str(e)[:100]
            result["registered"] = "unknown"

    return result


async def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--concurrency", type=int, default=15,
                        help="Max concurrent RDAP requests (default: 15)")
    parser.add_argument("--resume", action="store_true",
                        help="Skip domains already in the output CSV")
    parser.add_argument("--limit", type=int, default=0,
                        help="Only check first N domains (0 = all)")
    args = parser.parse_args()

    # Load domains from input CSV
    with open(INPUT_CSV) as f:
        reader = csv.DictReader(f)
        domains = [row["domain"] for row in reader]

    if args.limit > 0:
        domains = domains[:args.limit]

    print(f"Loaded {len(domains):,} domains from {INPUT_CSV.name}")

    # Resume: load already-checked domains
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

    # Open output file (append if resuming)
    mode = "a" if args.resume and done else "w"
    outfile = open(OUTPUT_CSV, mode, newline="")
    writer = csv.DictWriter(outfile, fieldnames=FIELDNAMES)
    if mode == "w":
        writer.writeheader()

    semaphore = asyncio.Semaphore(args.concurrency)
    progress = tqdm(total=len(remaining), desc="Checking domains", unit="domain")

    # Stats
    stats = {"yes": 0, "no": 0, "unknown": 0, "errors": 0}

    async with httpx.AsyncClient(
        headers={"Accept": "application/rdap+json, application/json"},
        limits=httpx.Limits(max_connections=args.concurrency + 5),
    ) as client:
        bootstrap = await fetch_rdap_bootstrap(client)
        print(f"RDAP bootstrap loaded: {len(bootstrap)} TLDs mapped")

        # Process in batches to flush results periodically
        batch_size = 200
        for i in range(0, len(remaining), batch_size):
            batch = remaining[i:i + batch_size]
            tasks = [check_domain(client, d, bootstrap, semaphore) for d in batch]
            results = await asyncio.gather(*tasks)

            for r in results:
                writer.writerow(r)
                reg = r["registered"]
                if reg in stats:
                    stats[reg] += 1
                if r["error"]:
                    stats["errors"] += 1
                progress.update(1)

            outfile.flush()

            # Brief pause between batches to be polite
            await asyncio.sleep(0.1)

    progress.close()
    outfile.close()

    print(f"\nDone! Results in {OUTPUT_CSV}")
    print(f"  Registered:   {stats['yes']:>8,}")
    print(f"  Available:    {stats['no']:>8,}")
    print(f"  Unknown:      {stats['unknown']:>8,}")
    print(f"  Errors:       {stats['errors']:>8,}")


if __name__ == "__main__":
    asyncio.run(main())
