# CLI Reference

```
sqlo <target> [flags]
sqlo --gui | sqlo --version | sqlo --check-tools | sqlo --install-deps | sqlo --update-payloads
```

## Targets
| Form | Meaning |
|------|---------|
| `http://host/page.php?id=1` | full injectable URL |
| `192.168.0.107` | host — auto mode finds web ports itself |
| `192.168.0.107:3306` | host + explicit port (skips port discovery) |
| multiple positional args | batch run, one report per target + summary |

## Core flags
| Flag | Effect |
|------|--------|
| `--auto` | Full pipeline for dummies: recon → CF/WAF → detect → tamper/payload pick → exploit → crack → report |
| `--own` | Use native SQLO engine only (no sqlmap) |
| `--dump` | After detection: schemas → tables → columns → data dump |
| `--tamper-chain` | Auto-generate and test tamper chains against detected WAF |
| `--cve-match` | Match fingerprinted DBMS version to public CVE feed (`sqlo/cve`) |
| `--crack` | Pipe dumped hashes through identify → hashcat/john orchestration |
| `--new-window` | Run the scan in a fresh console window (WSL-aware) |
| `--gui` | Launch Tkinter GUI instead of CLI |
| `--proxy URL` | HTTP/SOCKS proxy passed to all backends |
| `--threads N` | Parallelism for probes/detection |
| `--timeout S` | Per-request timeout |
| `--out FILE` | Report base name (html+json produced) |
| `--config FILE` | JSON config (API keys, custom feeds, OOB domain) |
| `-v / -vv` | Verbose logging to `logs/` |

## Maintenance flags
| Flag | Effect |
|------|--------|
| `--check-tools` | Re-run dependency matrix (ignores cache) |
| `--install-deps` | Force bootstrap install of missing core kit |
| `--update-payloads` | Pull payload/tamper corpora from GitHub feeds, live-check sources (`sqlo/payloads/live_check.py`) |

## Exit codes
`0` success · `1` findings with errors · `2` bad arguments · `3` target unreachable
