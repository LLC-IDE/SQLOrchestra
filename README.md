<div align="center">

```
███████╗  ██████╗ ██╗       ██████╗      ████ ███████╗   ██╗  ██╗   ██╗
██╔════╝ ██╔═══██╗██║      ██╔═══██╗  ██╔══██╗██╔════╝   ██║  ╚██╗ ██╔╝
███████╗ ██║   ██║██║      ██║   ██║       ██████╔╝█████╗ ██║   ╚████╔╝
╚════██║ ██║▄▄ ██║██║  ██╗ ██║   ██║       ██╔══██╗╚════╝ ██║    ╚██╔╝
███████║ ╚██████╔╝╚██████╔╝ ╚██████╔╝       ██║███████║   ██║     ██║
╚══════╝  ╚══▀▀═╝  ╚═════╝   ╚═════╝        ╚═╝╚══════╝   ╚═╝     ╚═╝
```

### 𝑰𝒕'𝒔 𝒃𝒆𝒂𝒖𝒕𝒊𝒇𝒖𝒍... 𝒂𝒏𝒅 𝒊𝒕 𝒉𝒂𝒔 𝒍𝒂𝒚𝒆𝒓𝒔.

**SQLi Orchestration Engine — onion-style attack pipeline with a syringe in the middle.**

`CLI` · `GUI` · `--auto` · `Own SQLi engine` · `Tamper chains` · `CVE-aware` · `Hash cracking`

</div>

---

## 🧅 The Matrix of Layers

Like a true ogre's onion, SQLO works in **layers** — each stage feeds the next:

| # | Layer | Module | What it peels |
|---|-------|--------|---------------|
| 1 | **Recon** | `sqlo/recon`, nmap | Ports, services, DBMS fingerprint |
| 2 | **WAF/CF** | `sqlo/core/http_client` | Cloudflare unhide, origin hunting, tamper selection |
| 3 | **Detection** | `sqlo/payloads/detect`, `sqlo/core/own_sql` | Error / boolean / time / UNION injection points |
| 4 | **Exploit** | sqlmap + own engine | Schema → tables → columns → data dump |
| 5 | **Decrypt** | `sqlo/crack` | Hash identification → hashcat/john orchestration |
| 6 | **Intel** | `sqlo/cve` | Public CVE matching by DBMS version |
| 7 | **Report** | HTML/JSON | Findings, evidence, reproducible commands |

```
URL/IP ──► [1 recon] ──► [2 CF/WAF] ──► [3 detect] ──► [4 exploit] ──► [5 crack] ──► report
                 ▲                                              │
                 └────────── [6 CVE intel feed] ◄───────────────┘
```

## ⚡ Quick Start

```bash
# One-shot full auto (the "for dummies" mode)
sqlo 192.168.0.107 --auto

# Auto with explicit port
sqlo http://target/search.php?q=1 --auto --dump

# Classic orchestrated run
sqlo -u "http://target/item.php?id=1" --tamper-chain --cve-match --crack

# GUI
sqlo --gui
```

First run checks the toolset (**sqlmap, nmap, sqlninja, hashcat, john**) and installs what's missing — while a syringe injects itself into the ASCII logo. 💉

## 📦 Installation

**Linux (deb/rpm):**
```bash
sudo dpkg -i sqlo_*.deb   # or: sudo rpm -i sqlo-*.rpm
sqlo --version
```

**Windows:** run `install.bat` (or NSIS installer) → `sqlo.exe` on PATH.

**Any OS from source:**
```bash
pip install -r requirements.txt
python sqli_orchestrator.py --help
```

## 🗂 Structure

```
sqlo/
├── core/       # orchestrator, HTTP client, own SQLi engine, auto-mode
├── payloads/   # payload grammar + GitHub feed + live source checker
├── tamper/     # builtin + generated tamper chains
├── cve/        # public CVE feed & DBMS version matcher
├── crack/      # hash id + hashcat/john orchestration ("unsalting")
├── recon/      # port scan, service fingerprint
├── tools/      # dependency manager, external tool launchers, console windows
├── logs/       # structured logging
├── reports/    # HTML/JSON output
└── ui/         # Tkinter GUI (mirrors every CLI capability)
tools/          # standalone helpers (origin hunter, OOB DNS server, ...)
packaging/      # deb / rpm / NSIS artifacts
```

## 🔧 Used Tools & Authors

SQLO is an **orchestrator**: its power multiplies thanks to the shoulders of giants.

| Tool | Author(s) | Role |
|------|-----------|------|
| [sqlmap](https://github.com/sqlmapproject/sqlmap) | **Bernardo Damele A. G.** (inception), project contributors | Core SQLi engine |
| [sqlninja](https://github.com/sqlmapproject/sqlninja) | **Giovanni Pepa** | MSSQL-focused exploitation |
| [Nmap](https://nmap.org) | **Gordon "Fyodor" Lyon** | Recon & fingerprinting |
| [hashcat](https://hashcat.net/hashcat/) | **Jens "atom" Steube** | GPU hash cracking |
| [John the Ripper](https://www.openwall.com/john/) | **Solar Designer (Alexander Peslyak)** | CPU hash cracking |
| [CloudFlare bypass research](https://blog.cloudflare.com) | community sources | Origin discovery heuristics |
| Payload/tamper feeds | [sqlmapproject](https://github.com/sqlmapproject), [payloadsallthethings](https://github.com/payloadbox/payloads-all-the-things), [WaCk1e](https://github.com/WaCk1e/SQLi-Payloads), [blastradius-sel](https://github.com/blastradius-sel/SQL-Injection-Payloads) and others | Extra payload corpus (`--update-payloads`) |

Own modules (`sqlo/core/own_sql.py`, `sqlo/tamper/*`, `sqlo/cve/*`, `sqlo/crack/*`) are native SQLO code — the engine can work **without** sqlmap when needed.

## 🎛 Modes

- **`--auto`** — give an IP/URL, get everything: portscan → CF check → detection → tamper/payload selection (LLM if API keys in config, otherwise local + GitHub corpora) → dump → crack.
- **`--own`** — native SQLi engine only (error-based, boolean, time-based, UNION; MySQL/MariaDB/PostgreSQL/MSSQL/Oracle fingerprints).
- **`--gui`** — Tkinter panel; every CLI flag has a widget.
- **CLI/GUI chooser** at first launch; new-console spawning supported (incl. WSL → second terminal).

## ⚖️ Legal

Educational / authorized-testing tooling only. Use against systems you own or have written permission to test. The authors take no responsibility for misuse.

<div align="center">

*𝓞𝓷𝓬𝓮 𝓶𝓸𝓻𝓮, 𝔂𝓸𝓾'𝓵𝓵 𝓱𝓪𝓿𝓮 𝓲𝓽 𝔀𝓲𝓽𝓱 𝓼𝓺𝓵.* 🧅💉

</div>
