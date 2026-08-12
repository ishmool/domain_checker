#!/usr/bin/env python3
"""
Merge RDAP results (domain_results.csv) with WHOIS fallback results (whois_results.csv).
WHOIS results override RDAP 'unknown' entries. Output: merged_results.csv + stats.
"""
import csv
import json
from collections import Counter
from pathlib import Path

BASE = Path(__file__).parent
RDAP_CSV = BASE / "domain_results.csv"
WHOIS_CSV = BASE / "whois_results.csv"
OUTPUT_CSV = BASE / "merged_results.csv"
STATS_JSON = BASE / "merged_stats.json"

FIELDNAMES = [
    "domain", "tld", "registered", "registrar", "created", "expires",
    "status", "nameservers", "source", "error",
]


def get_tld(domain):
    parts = domain.lower().split(".")
    if len(parts) >= 3:
        suffix2 = ".".join(parts[-2:])
        if suffix2 in ("co.uk", "org.uk", "com.au", "net.au", "org.au",
                        "com.br", "co.in", "co.nz", "co.za", "co.il",
                        "org.il", "ac.il"):
            return suffix2
    return parts[-1] if parts else ""


def main():
    # Load WHOIS results keyed by domain
    whois = {}
    if WHOIS_CSV.exists():
        with open(WHOIS_CSV) as f:
            for row in csv.DictReader(f):
                d = row["domain"]
                if row["registered"] != "unknown":
                    whois[d] = row

    print(f"WHOIS resolved entries: {len(whois):,}")

    stats = {
        "total": 0,
        "registered": 0,
        "available": 0,
        "unknown": 0,
        "source_rdap": 0,
        "source_whois": 0,
        "registrars": Counter(),
        "tld_registered": Counter(),
        "tld_available": Counter(),
        "tld_unknown": Counter(),
        "wix_dns": 0,
        "top_available_tlds": Counter(),
    }

    with open(RDAP_CSV) as f_in, open(OUTPUT_CSV, "w", newline="") as f_out:
        reader = csv.DictReader(f_in)
        writer = csv.DictWriter(f_out, fieldnames=FIELDNAMES)
        writer.writeheader()

        for row in reader:
            domain = row["domain"]
            tld = get_tld(domain)
            stats["total"] += 1

            if row["registered"] == "unknown" and domain in whois:
                w = whois[domain]
                out = {
                    "domain": domain,
                    "tld": tld,
                    "registered": "yes" if w["registered"] == "yes" else "no",
                    "registrar": w.get("registrar", ""),
                    "created": w.get("created", ""),
                    "expires": w.get("expires", ""),
                    "status": w.get("status", ""),
                    "nameservers": w.get("nameservers", ""),
                    "source": "whois",
                    "error": "",
                }
            elif row["registered"] == "unknown":
                out = {
                    "domain": domain,
                    "tld": tld,
                    "registered": "unknown",
                    "registrar": "",
                    "created": "",
                    "expires": "",
                    "status": "",
                    "nameservers": "",
                    "source": "none",
                    "error": row.get("error", ""),
                }
            else:
                out = {
                    "domain": domain,
                    "tld": tld,
                    "registered": row["registered"],
                    "registrar": row.get("registrar", ""),
                    "created": row.get("created", ""),
                    "expires": row.get("expires", ""),
                    "status": row.get("status", ""),
                    "nameservers": row.get("nameservers", ""),
                    "source": "rdap",
                    "error": "",
                }

            writer.writerow(out)

            reg = out["registered"]
            if reg == "yes":
                stats["registered"] += 1
                stats["registrars"][out["registrar"]] += 1
                stats["tld_registered"][tld] += 1
            elif reg == "no":
                stats["available"] += 1
                stats["tld_available"][tld] += 1
                stats["top_available_tlds"][tld] += 1
            else:
                stats["unknown"] += 1
                stats["tld_unknown"][tld] += 1

            if out["source"] == "whois":
                stats["source_whois"] += 1
            elif out["source"] == "rdap":
                stats["source_rdap"] += 1

            ns = out.get("nameservers", "").lower()
            if "wixdns" in ns or "wix" in ns:
                stats["wix_dns"] += 1

    # Convert counters for JSON
    stats["registrars"] = dict(stats["registrars"].most_common(30))
    stats["tld_registered"] = dict(stats["tld_registered"].most_common(20))
    stats["tld_available"] = dict(stats["tld_available"].most_common(20))
    stats["tld_unknown"] = dict(stats["tld_unknown"].most_common(20))
    stats["top_available_tlds"] = dict(stats["top_available_tlds"].most_common(20))

    with open(STATS_JSON, "w") as f:
        json.dump(stats, f, indent=2)

    print(f"\nMerged results: {OUTPUT_CSV}")
    print(f"  Total:        {stats['total']:>8,}")
    print(f"  Registered:   {stats['registered']:>8,}  ({stats['registered']/stats['total']*100:.1f}%)")
    print(f"  Available:    {stats['available']:>8,}  ({stats['available']/stats['total']*100:.1f}%)")
    print(f"  Unknown:      {stats['unknown']:>8,}  ({stats['unknown']/stats['total']*100:.1f}%)")
    print(f"  Source RDAP:  {stats['source_rdap']:>8,}")
    print(f"  Source WHOIS: {stats['source_whois']:>8,}")
    print(f"  Wix DNS:      {stats['wix_dns']:>8,}")
    print(f"\nTop 15 registrars:")
    for i, (reg, count) in enumerate(list(stats["registrars"].items())[:15]):
        print(f"  {i+1:>2}. {reg[:50]:<50} {count:>6,}")
    print(f"\nStats saved to {STATS_JSON}")


if __name__ == "__main__":
    main()
