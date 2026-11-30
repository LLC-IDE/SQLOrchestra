# Auto Mode Anatomy — `sqlo 192.168.0.107 --auto`

What happens, stage by stage (code: `sqlo/core/auto.py::run_auto`):

## 1. Target parsing
- Bare IP/hostname → web ports are discovered (no port given = we find them).
- `host:port` → that port is trusted, discovery skipped.
- URL → parameter positions parsed; if no injectable param found, auto mode fuzzes common params (`id,q,page,user,...`).

## 2. Tool bootstrap check
Cached result from first run is consulted; missing core tools trigger background install (see [First Run](First-Run-and-Tool-Bootstrap.md)).

## 3. Recon (`sqlo/recon`)
- nmap quick scan (`-sV -T4 --top-ports 1000` fallback: built-in TCP connect scanner)
- DBMS ports watched: 3306 MySQL · 1433 MSSQL · 5432 Postgres · 1521 Oracle · 6379 Redis · 27017 Mongo
- HTTP banner grab on 80/443/8080/8443 + admin panels fingerprint

## 4. CF / WAF assessment (`sqlo/core/http_client`)
- Headers/DNS heuristics for Cloudflare; if behind CF → **unhide** routine (see [Cloudflare Unhide](Cloudflare-Unhide.md))
- WAF profile detection (error pages, response deltas)

## 5. CVE intelligence (`sqlo/cve`)
- Detected service/version matched against public feed (NVD mirror + offline seed list in `sources.py`)
- Relevant CVEs written into report and used to bias backend choice (e.g., old MSSQL → sqlninja xp_cmdshell path)

## 6. Payload & tamper selection
- If `config.json` contains LLM API keys (`openai_api_key`, `anthropic_api_key`, ...) → model asked to synthesize tailored tampers/payloads for the detected WAF profile.
- No keys → local corpus (`sqlo/payloads/grammar.py`, `advanced.py`) + GitHub feeds (`github_sources.py`), ranked by live-check freshness (`live_check.py`).

## 7. Detection & exploitation
- Native engine pass first (`--own` logic runs embedded): error-based → boolean → time → UNION.
- If sqlmap available and native inconclusive → orchestrated sqlmap run with chosen tamper chain.
- `--dump` extends to full data extraction.

## 8. Crack phase (`sqlo/crack`)
- Extracted hashes → format identification → hashcat/john command generation → optional execution when binaries present.

## 9. Report
HTML + JSON per target, summary for batch runs. Every stage logs reproducible commands.

## Timing
Typical LAN lab target: ~30–90 s without dump, minutes with dump+crack. Internet targets depend on rate limits.
