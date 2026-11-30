# First Run & Tool Bootstrap

On the very first launch SQLO:

1. Shows the **CLI / GUI chooser** (packaged builds; plain `python sqli_orchestrator.py` goes straight to CLI unless `--gui`).
2. Prints the SQLO ASCII logo (bold block letters, syringe slot between Q and L).
3. Runs `sqlo/tools/deps.py` checks against the **core kit**:
   - `sqlmap` — main exploitation backend
   - `nmap` — recon/port scan
   - `sqlninja` — MSSQL helper
   - `hashcat` / `john` — hash cracking stage
   - `curl`, `openssl` — utility probes
4. Missing items are installed automatically:
   - Debian-family: `apt-get install -y nmap sqlmap ...` (+ pip fallback)
   - Fedora-family: `dnf install -y ...`
   - Arch: `pacman -S --noconfirm ...`
   - Windows: `choco install nmap sqlmap hashcat -y` if Chocolatey present, otherwise portable downloads into `%LOCALAPPDATA%\SQLO\tools`.
5. While checking, an **ASCII syringe animation** plays over the logo (`animate_syringe()` in `sqlo/brand.py`) — the plunger presses down frame by frame until the check completes.
6. Result cached in `~/.config/sqlo/tools.json`; subsequent launches skip re-checking (force with `--check-tools`).

## Failure modes
- No root/sudo → tools installed user-local (`~/.local/bin`, `%LOCALAPPDATA%`), SQLO still works with its own engine (`--own`).
- Offline → bootstrap records what's missing and continues; every external-tool call degrades gracefully.
