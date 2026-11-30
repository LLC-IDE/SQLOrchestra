# Troubleshooting

| Symptom | Cause | Fix |
|---------|-------|-----|
| `sqlo: command not found` after deb install | old package without `/usr/bin/sqlo` symlink | reinstall latest artifact from Releases, or run `python3 /usr/lib/sqlo/sqli_orchestrator.py` |
| First-run bootstrap stuck | no sudo / offline | `sqlo --install-deps` manually; offline mode is fine — engine still works with `--own` |
| GUI doesn't open | missing Tk (`python3-tk`) | `sudo apt install python3-tk` / on Windows reinstall Python with tcl/tk checked |
| "Target unreachable" but site opens in browser | CF edge blocking scanner UA | enable `--auto` (unhide routine) or set real browser headers via config |
| sqlmap never returns findings | WAF eating payloads | `--tamper-chain` first; check logs for block-rate per tamper |
| Crack phase prints commands but doesn't run | hashcat/john absent | `sqlo --check-tools`; install core kit or copy printed commands to GPU box |
| Empty CVE section | DBMS version not fingerprinted | run with nmap present; add `--cve-match -vv` and inspect resolver log |
| Scan too slow on big target | default thread count | `--threads 20`, narrow ports with `host:port` form |
| Windows Defender flags build | packer heuristic on pyinstaller shim | exclude folder or use pip source install |
| WSL window doesn't spawn | no DISPLAY/wt.exe path | plain console fallback used automatically; check `wt.exe` availability |
| Tests fail with libtmux error | pytest plugin clash | repo ships `pytest.ini` with `-p no:libtmux`; don't remove it |
| Payload feed empty | dead GitHub sources | `sqlo --update-payloads` reruns live_check; see `sources_live.json` |
