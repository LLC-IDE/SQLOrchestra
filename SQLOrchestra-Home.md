# SQLOrchestra (SQLO) — Wiki

> *"Ogres have layers. SQLi has layers. Same energy."* 🧅💉

SQLO is a **SQL injection orchestration engine**: it does not replace sqlmap/nmap/hashcat — it drives them, adds its own native detection engine, CVE intelligence, tamper-chain generation, payload feeds and hash-cracking pipelines, and wraps everything into one CLI/GUI with a `--auto` mode.

## Pages

1. [Installation](Installation.md) — deb / rpm / Windows / pip / Docker
2. [First Run & Tool Bootstrap](First-Run-and-Tool-Bootstrap.md) — dependency check, syringe animation
3. [CLI Reference](CLI-Reference.md) — every flag
4. [GUI Reference](GUI-Reference.md) — widgets ↔ flags map
5. [Auto Mode Anatomy](Auto-Mode-Anatomy.md) — what `sqlo 1.2.3.4 --auto` really does
6. [Own SQLi Engine](Own-SQLi-Engine.md) — native injection without sqlmap
7. [Payloads & GitHub Feeds](Payloads-and-GitHub-Feeds.md) — corpus + live source checker
8. [Tamper Chains](Tamper-Chains.md) — builtin + generated WAF evaders
9. [Cloudflare Unhide](Cloudflare-Unhide.md) — origin discovery methods
10. [CVE Intelligence](CVE-Intelligence.md) — public feeds, DBMS version matching
11. [Hash Cracking ("Unsalting")](Hash-Cracking.md) — dump → identify → hashcat/john
12. [Reporting](Reporting.md) — HTML/JSON artifacts
13. [Troubleshooting](Troubleshooting.md) — common failures & fixes
14. [Tool Authors & Credits](Tool-Authors-&-Credits.md) — the giants we stand on

## Architecture at a glance

```
            ┌─────────────────────────── sqlo ───────────────────────────┐
 target ──► │ recon ──► http_client(CF/WAF) ──► detect ──► exploit ──►   │
            │ (ports)    (unhide/tampers)     (own+sqlmap) (dump)       │
            │                                              │            │
            │  cve feed ◄──── DBMS fingerprint ◄───────────┤            │
            │  crack (hashcat/john) ◄── dumped hashes ◄────┘            │
            │  reports (html/json) ◄── everything above                 │
            └───────────────────────────────────────────────────────────┘
 interfaces: bin/sqlo_cli.py (argparse) · sqlo/ui/app.py (Tkinter GUI)
```
