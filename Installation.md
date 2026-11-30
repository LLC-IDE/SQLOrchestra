# Installation

## Linux — .deb (Debian/Ubuntu/Kali)
```bash
sudo dpkg -i sqlo_3.0.0_all.deb
sudo apt -f install          # pulls python3, pip deps if needed
sqlo --version
```
Package layout: `/usr/lib/sqlo/` (sources), `/usr/bin/sqlo` (launcher), `/usr/share/applications/sqlo.desktop`, man page `man sqlo`.

## Linux — .rpm (Fedora/RHEL/openSUSE)
```bash
sudo rpm -i sqlo-3.0.0-1.noarch.rpm   # or: sudo dnf install ./sqlo-3.0.0-1.noarch.rpm
```

## Windows
Option A — NSIS installer (`SQLO-Setup.exe`): wizard puts `sqlo.exe` shim into `%LOCALAPPDATA%\Programs\SQLO` and adds it to PATH.
Option B — manual:
```bat
git clone https://github.com/LLC-IDE/SQLOrchestra.git
cd SQLOrchestra
install.bat
sqlo --version
```
`install.bat` does: venv creation → `pip install -r requirements.txt` → copies launcher → appends PATH.

## WSL notes
- `sqlo` launched from WSL opens a **second WSL console** for long scans (`--new-window`).
- To pop a real Windows terminal from WSL: `wt.exe` is auto-detected and preferred.

## Any OS — from source
```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
alias sqlo="python $(pwd)/sqli_orchestrator.py"   # or run bin/sqlo_cli.py directly
```

## Docker (OOB lab helper)
`docker-compose.yml` ships a vulnerable test target + DNS OOB server for practice labs. See [Auto Mode Anatomy](Auto-Mode-Anatomy.md).

## Verify
```bash
sqlo --check-tools        # prints availability matrix of sqlmap/nmap/sqlninja/hashcat/john
```
If the bootstrap never ran (packaged installs do it on first launch), run `sqlo --install-deps` manually.
