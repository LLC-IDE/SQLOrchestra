# Reporting

Every run produces:
- `sqli_report.html` — styled summary: targets table, per-stage timeline, injection evidence (request/response excerpts), CVE intel block, cracked credentials block, reproducible commands.
- `sqli_result.json` — machine-readable twin (same schema as lab fixtures): target, dbms_detected, findings[], crack_summary{}, errors[].

## Sections
| Section | Source stage |
|---------|--------------|
| Target matrix | recon |
| Edge/WAF profile | http_client |
| Injection points | own engine / sqlmap parse |
| Dump excerpt | exploit phase |
| CVE intel | cve matcher |
| Cracked creds | crack orchestrator |

Batch runs append a cross-target summary table. Logs with full request traces go to `logs/`. Open from GUI via "Open report"; CLI prints absolute path at exit.
