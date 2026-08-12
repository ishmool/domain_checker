# Domain Registration Checker

Checks whether domains searched on Wix Storefront (but never purchased through Wix) were registered elsewhere, and identifies the registrar. Uses RDAP as the primary lookup protocol with a WHOIS fallback for TLDs that don't support RDAP.

## Prerequisites

- Python 3.10+
- pip

```bash
pip install -r requirements.txt
```

This installs:
- `httpx` — async HTTP client for RDAP queries
- `tqdm` — progress bars

## Input Data

The pipeline expects a CSV file with at least a `domain` column. The original data comes from Quix DataDoc 139418 (`sandbox_ai.netanelc.sf_domain_abandoned_6m`).

To export from Quix:
1. Open DataDoc 139418 in Quix
2. Run the query that produces the domain list
3. Click the download button on the results table
4. Save the CSV to this directory

**Default input filename:** `result_3172504_3596027.csv`

To use a different input file, edit the `INPUT_CSV` path at the top of `check_domains.py`.

## Running the Pipeline

### Step 1: RDAP Scan

```bash
python3 check_domains.py
```

**Options:**
| Flag | Default | Description |
|------|---------|-------------|
| `--concurrency N` | 15 | Max concurrent RDAP requests |
| `--resume` | off | Skip domains already in `domain_results.csv` |
| `--limit N` | 0 (all) | Only check the first N domains (for testing) |

**Test run (10 domains):**
```bash
python3 check_domains.py --limit 10
```

**Full run:**
```bash
python3 check_domains.py 2>&1 | tee run.log
```

**If interrupted, resume from where it stopped:**
```bash
python3 check_domains.py --resume 2>&1 | tee -a run.log
```

**Output:** `domain_results.csv` — one row per domain with columns:
`domain, registered, registrar, created, expires, status, nameservers, error`

**Typical runtime:** ~4 hours for 333K domains at concurrency=15.

### Step 2: WHOIS Fallback

Run this after Step 1 completes. It reads `domain_results.csv`, filters for domains where `registered == "unknown"`, and queries them via traditional WHOIS.

```bash
python3 check_whois.py 2>&1 | tee whois_run.log
```

**Options:**
| Flag | Default | Description |
|------|---------|-------------|
| `--concurrency N` | 10 | Max concurrent WHOIS connections |
| `--resume` | off | Skip domains already in `whois_results.csv` |
| `--limit N` | 0 (all) | Only check the first N domains |

**Output:** `whois_results.csv` — same column format as `domain_results.csv`.

**Typical runtime:** ~5-6 hours for ~55K domains. WHOIS is slower than RDAP due to per-server rate limits (some registries allow only 1 query every 2-4 seconds).

**To run in the background:**
```bash
nohup python3 check_whois.py 2>&1 > whois_run.log &
echo $!  # note the PID
```

Check progress:
```bash
wc -l whois_results.csv          # rows completed
tail -c 500 whois_run.log        # latest progress
```

### Step 3: Merge Results

Combines RDAP and WHOIS results into a single file. WHOIS results override RDAP "unknown" entries.

```bash
python3 merge_results.py
```

**Output:**
- `merged_results.csv` — final merged results with added `tld` and `source` columns
- `merged_stats.json` — aggregate statistics (registration counts, top registrars, per-TLD breakdown)

## Output Files

| File | Description | Committed |
|------|-------------|-----------|
| `domain_results.csv` | RDAP scan results (all domains) | No |
| `whois_results.csv` | WHOIS fallback results (unknowns only) | No |
| `merged_results.csv` | Final merged output | No |
| `merged_stats.json` | Aggregate statistics | No |
| `run.log` | RDAP scan log | No |
| `whois_run.log` | WHOIS scan log | No |
| `report.html` | Visual report with charts and tables | Yes |
| `index.html` | Script logic explainer page | Yes |

CSV and log files are gitignored due to size. Regenerate them by running the pipeline.

## Report

`report.html` is a self-contained dark-themed HTML report with:
- Headline numbers (registered vs. available vs. unknown)
- Search-to-purchase funnel visualization
- Registration rate by TLD
- Top registrars bar chart
- Wix DNS "boomerang" analysis
- Geographic and monthly breakdowns

Also deployed at: https://deckdrop.live/domain-loss-report

## How It Works

See [ARCHITECTURE.md](ARCHITECTURE.md) for the full solution architecture, including protocol details, concurrency model, rate limiting strategy, and design decisions.

**Quick summary:**

1. **RDAP** (Stage 1): Queries the IANA bootstrap to find the correct RDAP server for each TLD, then makes HTTP requests to check registration. Structured JSON responses — no parsing ambiguity. Covers ~83% of domains.

2. **WHOIS** (Stage 2): For domains whose TLD has no RDAP server, falls back to raw TCP connections on port 43 to traditional WHOIS servers. Regex-based response parsing. Per-server rate limiting with dedicated semaphores. Covers an additional ~8.6%.

3. **Merge** (Stage 3): Combines both result sets. WHOIS overrides RDAP unknowns. Final coverage: ~91.8%.

## Troubleshooting

### `ModuleNotFoundError: No module named 'httpx'`
Make sure you're using the right Python. If you use pyenv:
```bash
~/.pyenv/versions/3.10.4/bin/python3 check_domains.py
```
Or create a virtualenv:
```bash
python3 -m venv .venv && source .venv/bin/activate && pip install -r requirements.txt
```

### RDAP returns many "unknown" for a TLD
That TLD likely doesn't have an RDAP server. This is expected — the WHOIS fallback (Step 2) handles these.

### WHOIS is very slow
Certain registries (`.ch`, `.co`, `.io`) aggressively rate-limit. The script already has per-server delays baked in. Don't increase `--concurrency` beyond 10 — it won't help and may trigger longer blocks.

### Resuming after a crash
Both scripts support `--resume`. This reads the existing output CSV, collects already-checked domains, and skips them. Safe to run multiple times.

### `.com.au` domains all return unknown
The `.com.au` WHOIS server (`whois.auda.org.au`) aggressively rate-limits and blocks bulk queries. This is a known limitation — these domains remain unresolved.
