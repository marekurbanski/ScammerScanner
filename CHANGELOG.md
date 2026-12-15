# Changelog

## 2.0 – 2026-12-02

ScammerScanner can now watch a **VirtualBox VM** that the scammer connects to, so they never
touch your real computer.

### Added
- `scan_connection_from_vm.sh`: one command that turns on VirtualBox packet capture, starts the VM,
  shows connections live and saves a report when you press Ctrl+C.
- `engine/scamtrace.py`: live analysis of the VM's traffic. No `sudo` and no extra Python packages needed.
  - Detects **direct peer-to-peer connections** (a public IP without a DNS lookup), the most likely
    address of the person on the other end.
  - Recognizes relay servers of ~20 remote-desktop tools (AnyDesk, TeamViewer, RustDesk, ScreenConnect, …).
  - Looks up whois and reverse DNS for each address: country, organization, abuse contact.
  - Markers (ENTER) to note when the scammer connected. New addresses after a marker are highlighted.
  - Reports in text and JSON, plus the raw `.pcap` for Wireshark, with its SHA-256 checksum.
  - Offline analysis of existing pcap files (`--read`).
  - Clean shutdown: powers off the VM and turns off capture.
  - English interface, reports and help.

### Changed
- `active_connections.sh` renamed to `active_local_connections.sh`, as it monitors the local computer.
  The `p` key now switches to the ports view, `-h` shows the help screen, and the script can be
  run from any folder.
- `active_local_connections.sh` refreshes much faster (no reverse DNS in `lsof`) and no longer
  stalls on unreachable network drives such as a Time Machine share. Location lookups now also
  work for European (RIPE) and IPv6 addresses.
- `active_local_connections.sh` shows a countdown to the next refresh (every 5 seconds). Typing pauses
  the refresh until ENTER, so input like `13` is no longer cut off, and an empty ENTER refreshes right away.
- Both scripts check for the required tools (VirtualBox, Python 3.8+, whois, lsof) on start and offer
  to install anything missing.

## 1.0 – 2023-07-24

First version: `active_connections.sh`.

- Live view of the computer's active connections, refreshed every 2 seconds.
- Grouped by application, with an option to pick which app to watch.
- Location of each remote IP (country, city, address) from whois, cached locally.
- Two views: geolocation and ports.
