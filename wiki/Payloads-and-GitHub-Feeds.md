# Payloads & GitHub Feeds

## Local corpus (`sqlo/payloads/`)
- `grammar.py` — parameterized payload templates per DBMS (quote contexts: `'`, `"`, `)`, numeric; comment styles per backend).
- `advanced.py` — second-order, stacked queries, JSON/XML wrappers, wide-byte for legacy GBK filters.
- `detect.py` — minimal probe set for vector triage (error/boolean/time markers).
- `oob.py` — DNS/HTTP out-of-band payloads (uses `tools/oob_dns_server.py` or external OOB domain from config).

## GitHub feeds (`github_sources.py`)
Curated public repos cloned/parsed into the local cache on `--update-payloads`:
| Repo | Content |
|------|---------|
| sqlmapproject/sqlmap | tamper scripts reference |
| payloadbox/payloads-all-the-things | polyglots, error-based sets |
| WaCk1e/SQLi-Payloads | time/error blind collections |
| blastradius-sel/SQL-Injection-Payloads | WAF-specific bypass lists |
(+ more listed in `sqlo/payloads/github_sources.py::SOURCES`)

## Live checker (`live_check.py`)
`sqlo --update-payloads` runs it automatically:
- verifies each source repo is reachable (moved/dead repos flagged),
- records last-commit freshness,
- writes `sources_live.json`; dead sources are skipped during ranking, moved ones auto-followed via GitHub redirect.

## Dedup & ranking
Imported payloads are normalized (whitespace/comment variants collapsed), scored by:
1. success history in your own reports (feedback loop), 2. freshness of source, 3. specificity to detected DBMS/WAF profile.
