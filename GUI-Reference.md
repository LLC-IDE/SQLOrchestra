# GUI Reference (Tkinter)

Launch: `sqlo --gui` (or pick **GUI** in the first-run chooser).

## Widgets ↔ CLI map
| Widget | Maps to |
|--------|---------|
| Target entry (multi-line) | positional targets |
| ☑ Auto mode | `--auto` |
| ☑ Own engine only | `--own` |
| ☑ Dump data | `--dump` |
| ☑ Tamper chain | `--tamper-chain` |
| ☑ CVE match | `--cve-match` |
| ☑ Crack hashes | `--crack` |
| ☑ New console window | `--new-window` |
| Proxy / Threads / Timeout fields | same-named flags |
| Config path button | `--config` |
| **RUN** | spawns worker thread; progress log streams into panel |
| Open report | launches HTML report in default browser |

## Behavior notes
- GUI mirrors 100% of CLI capability — anything reachable by flag is reachable by widget.
- Long scans run off the UI thread; the log pane shows live tail of `logs/sqlo.log`.
- First launch inside GUI still performs tool bootstrap with the syringe animation rendered in the embedded terminal view.
- Closing the window mid-scan asks for confirmation and terminates child processes cleanly.
