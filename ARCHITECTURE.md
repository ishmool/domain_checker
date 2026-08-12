# Solution Architecture

## Overview

This tool checks the registration status of domains that were searched on Wix Storefront, shown as available, but never purchased through Wix. It answers: **did someone else register these domains, and if so, through which registrar?**

The pipeline runs in three stages:

```
┌──────────────┐     ┌──────────────┐     ┌──────────────┐
│   Stage 1    │     │   Stage 2    │     │   Stage 3    │
│  RDAP Scan   │────▶│ WHOIS Fallback│────▶│    Merge     │
│              │     │              │     │              │
│ check_domains│     │ check_whois  │     │merge_results │
│     .py      │     │    .py       │     │    .py       │
└──────────────┘     └──────────────┘     └──────────────┘
      │                    │                     │
      ▼                    ▼                     ▼
domain_results.csv   whois_results.csv   merged_results.csv
 (all domains)       (unknowns only)      (final output)
```

## Stage 1: RDAP Scan (`check_domains.py`)

**Input:** Source CSV with domain names (one `domain` column required).

**Protocol:** RDAP (Registration Data Access Protocol) — the modern replacement for WHOIS. Returns structured JSON over HTTPS, no parsing heuristics needed.

**How it works:**

1. Loads the IANA RDAP bootstrap file (`https://data.iana.org/rdap/dns.json`) which maps each TLD to its RDAP server URL. Cached locally for 24 hours.
2. For each domain, looks up the TLD in the bootstrap to find the correct RDAP server.
3. Makes an HTTP GET to `{rdap_server}/domain/{domain}`.
4. Interprets the response:
   - **HTTP 200** → registered. Parses JSON for registrar (from `entities[].vcardArray`), dates (from `events[]`), nameservers, and status codes.
   - **HTTP 404** → available (not registered).
   - **HTTP 429** → rate limited, marked as unknown.
   - **Other errors** → marked as unknown with error detail.

**Concurrency model:** Async Python (`asyncio` + `httpx`). A semaphore limits concurrent requests (default: 15). Domains are processed in batches of 200 with periodic CSV flushes for crash resilience.

**Limitations:** Not all TLDs have RDAP servers. Notable gaps include `.de`, `.co`, `.io`, `.com.au`, `.ch`. These return `no_rdap_server_for_tld` and are passed to Stage 2.

**Typical coverage:** ~83% of domains resolved.

## Stage 2: WHOIS Fallback (`check_whois.py`)

**Input:** `domain_results.csv` from Stage 1. Filters for rows where `registered == "unknown"`.

**Protocol:** Traditional WHOIS — raw TCP connections to port 43 on registry-specific WHOIS servers. Returns unstructured plain text.

**How it works:**

1. Maps each domain's TLD to a WHOIS server using a built-in lookup table (60+ TLDs covered).
2. Opens a TCP socket to the WHOIS server on port 43, sends `{domain}\r\n`, reads the response.
3. Parses the response using regex pattern matching:
   - **Not-found patterns** (13 patterns): `"No match"`, `"NOT FOUND"`, `"status: free"`, etc. → available.
   - **Rate-limit patterns** (7 patterns): `"rate limit"`, `"too many"`, etc. → queued for retry.
   - **Field extraction**: Registrar, created/expires dates, nameservers, status codes are extracted via line-by-line label matching.

**Per-server rate limiting:** Different registries have different tolerances. The script uses per-server semaphores and delays:

| Server | Concurrency | Delay | Reason |
|--------|------------|-------|--------|
| whois.nic.ch (Switzerland) | 1 | 4.0s | Aggressive rate limiting |
| whois.registry.co (.co) | 1 | 2.0s | Intermittent blocks |
| whois.nic.io (.io) | 1 | 2.0s | Intermittent blocks |
| whois.denic.de (Germany) | 1 | 1.0s | Minimal responses by policy |
| Default | 3 | 0.3s | — |

**Retry queue:** Domains that get rate-limited during the main pass are collected and retried at the end with concurrency=3 and 1s delay between queries.

**Typical runtime:** ~5-6 hours for ~55K domains.

## Stage 3: Merge (`merge_results.py`)

**Input:** `domain_results.csv` (Stage 1) + `whois_results.csv` (Stage 2).

**How it works:**

1. Loads WHOIS results into a lookup dict (only entries where `registered != "unknown"`).
2. Iterates through all RDAP results. For each domain:
   - If RDAP resolved it → keep the RDAP result (source: `rdap`).
   - If RDAP returned unknown AND WHOIS resolved it → use the WHOIS result (source: `whois`).
   - If neither resolved it → mark as unknown (source: `none`).
3. Writes `merged_results.csv` with an added `tld` and `source` column.
4. Computes aggregate statistics and writes `merged_stats.json`.

**Output columns:** `domain, tld, registered, registrar, created, expires, status, nameservers, source, error`

## Data Flow

```
Quix DataDoc 139418
(sandbox_ai.netanelc.sf_domain_abandoned_6m)
         │
         ▼ (manual CSV export from Quix UI)
  input.csv (~333K domains)
         │
         ▼ check_domains.py
  domain_results.csv
  ├── registered: yes (49K)
  ├── registered: no  (228K)
  └── registered: unknown (56K) ──▶ check_whois.py
                                         │
                                         ▼
                                  whois_results.csv
                                  ├── yes (13K)
                                  ├── no  (16K)
                                  └── unknown (27K)
         │                               │
         └───────── merge_results.py ─────┘
                         │
                         ▼
                  merged_results.csv
                  ├── registered: yes  (62K, 18.6%)
                  ├── registered: no   (244K, 73.2%)
                  └── registered: unknown (27K, 8.2%)
                         │
                         ▼
                  merged_stats.json
                  (aggregate stats for reporting)
```

## Key Design Decisions

**Why two protocols?** RDAP is preferred (structured JSON, standard HTTP, no parsing ambiguity) but doesn't cover all TLDs. WHOIS covers the gap but requires fragile text parsing and per-server rate limit tuning. Running RDAP first maximizes structured data; WHOIS fills in the rest.

**Why async?** Checking 333K domains sequentially at ~200ms per lookup would take 18+ hours. Async with concurrency=15 completes the RDAP pass in ~4 hours. WHOIS is slower due to stricter per-server rate limits.

**Why per-server semaphores?** A global semaphore would let 10 concurrent requests hit the same WHOIS server, triggering rate limits. Per-server semaphores ensure strict servers (`.ch`, `.co`) see at most 1 concurrent query with enforced delays.

**Why batch + flush?** Processing all 333K domains in one `gather()` would consume excessive memory and risk losing all progress on crash. Batches of 100-200 with CSV flushes after each batch provide crash resilience. The `--resume` flag enables restart from where it left off.

**Why not the system `whois` command?** macOS `whois` doesn't follow IANA referrals for many TLDs (e.g., `.de` returns only the IANA referral, not the actual registry data). Direct TCP connections to the correct WHOIS server bypass this limitation.
