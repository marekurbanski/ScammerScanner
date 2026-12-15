# ScammerScanner

A scammer tracker. Let the scammer into a throwaway Windows virtual machine instead of your
real computer, and see where they're actually connecting from.

## The idea

You know the call: someone from "your bank", "Microsoft support" or an "IT security company"
says your account is under attack and asks you to install AnyDesk or TeamViewer so they can
"secure it". Once they're in, they go after your passwords, banking and anything else they can grab.

ScammerScanner turns this around. You give them a Windows VM in VirtualBox, and the tool
records every connection that VM makes while they're inside. Remote-desktop tools often switch
to a direct peer-to-peer connection, and when that happens the scammer's IP address shows up
in the list, together with the country, the provider and an abuse contact to report it to.

It only listens to traffic from your own VM. It doesn't attack anyone.

## What's inside

| File | What it does |
|---|---|
| `scan_connection_from_vm.sh` | The main tool. Starts the VM with traffic capture on, shows connections live and saves a report when you stop it. |
| `engine/scamtrace.py` | The engine behind it. Can also analyze an existing `.pcap` file. |
| `active_local_connections.sh` | The original tool: shows active connections of your **local computer** (macOS), per app, with whois location. No VM needed. |

## Requirements

- macOS (Intel or Apple Silicon). Linux should work too, but it's only tested on macOS.
- [VirtualBox](https://www.virtualbox.org/) 7.x with `VBoxManage` in your PATH
- Python 3.8 or newer. No extra packages and no `sudo` needed.
- `whois` and `lsof` (built into macOS)

Both scripts check for these when they start. If something is missing, they tell you and ask
whether to install it: Homebrew on macOS (`xcode-select --install` for Python), `apt` or `dnf` on Linux.

## Setting up the Windows VM

1. Install VirtualBox and create a Windows VM: Windows 11 ARM on Apple Silicon, any Windows on Intel.
   By default the script looks for a VM named **`Windows 11 ARM`**. You can pass a different name.
2. **Network:** leave adapter 1 as NAT (the default). Bridged works too. The tool records the
   first enabled network adapter (choose another one with `--nic`).
3. **Make it look real:** a normal user name, a few documents and a browser with some history.
   You can install AnyDesk / TeamViewer / RustDesk upfront, or let the scammer "help" you install
   them, which is part of the show.
4. **Take a snapshot** of the clean VM and restore it after every session. Whatever they
   install stays in the VM.
5. **Keep it isolated:**
   - no shared folders,
   - shared clipboard and drag & drop turned off,
   - never log in to your real bank, e-mail or other accounts inside the VM.

## Usage

The VM must be **powered off**. The script turns on capture and starts the VM itself,
because on some adapters (e.g. `usbnet` used by Windows on ARM) VirtualBox can only enable
capture when the VM starts.

```bash
./scan_connection_from_vm.sh                    # VM "Windows 11 ARM"
./scan_connection_from_vm.sh "My Windows VM"    # another VM
```

While the scammer is connected:

- The table refreshes every second with every remote IP the VM talks to.
- Press **ENTER** to add a marker, optionally with a note (e.g. `anydesk connected`).
  New addresses that appear after the marker are flagged with `*`.
- Press **Ctrl+C** when you're done. The script shuts down the VM, stops the capture and saves
  everything to `captures/<date>_<vm>/`:
  - `traffic.pcap` – the raw traffic (opens in Wireshark),
  - `report.txt` – readable report,
  - `report.json` – the same data for scripts.

  The report includes the SHA-256 of the pcap file, useful if you hand it over as evidence.

Analyze a capture again later (or any pcap from a VirtualBox VM):

```bash
python3 engine/scamtrace.py --read captures/<folder>/traffic.pcap
python3 engine/scamtrace.py --read traffic.pcap --json result.json
```

Other options: `--no-lookup` (no whois / reverse DNS), `--nic N`, `--off` (turn off capture
if it was left on), `--version`. See `python3 engine/scamtrace.py -h`.

### Reading the results

Every remote address gets one of these labels:

| Label | Meaning |
|---|---|
| **`!! DIRECT`** | Public IP the VM talks to **without a DNS lookup first**. This is how peer-to-peer remote-desktop traffic looks, so it's your main suspect. |
| `tool` | Servers of AnyDesk, TeamViewer, RustDesk, ScreenConnect and ~20 other remote tools. These are relays, not the scammer. |
| `other` | Other named services. |
| `system` | Windows / Microsoft / CDN background traffic. |
| `LAN` | Your local network. |

Each row shows the country, organization (whois), DNS / TLS name, remote ports, traffic in both
directions and the time it was first and last seen.

Keep in mind:
- If the whole session went through the vendor's relay servers, there's no direct IP.
  The report tells you so.
- Scammers often sit behind a VPN or a rented server. The whois "organization" tells you
  whether it's a home ISP or a hosting / VPN company.

### What to do with it

Report the scam to the police and your bank, and send the IP with the report to the abuse
contact shown for that address. In Poland you can also report it to CERT Polska
([incydent.cert.pl](https://incydent.cert.pl)).

Don't attack the IP back. It's illegal, and it may well be someone else's hacked machine.

## active_local_connections.sh

The first version of this project. It runs **on your local computer** (macOS) and shows its
active connections (`ESTABLISHED` / `LISTEN`) every 5 seconds, grouped by application, with
the country and city of each remote IP from whois. It's a quick way to see what is talking to
the internet from your Mac, for example if you suspect someone already got in.

```bash
./active_local_connections.sh
```

Keys (type and press ENTER):

| Key | Action |
|---|---|
| number | pick the application to watch |
| `g` | view with geolocation |
| `p` | view with ports |
| `q` | quit |
| ENTER alone | refresh now |

The prompt counts down to the next refresh. Once you start typing, the countdown stops and waits
for ENTER, so your input is never cut off. The refresh interval is `REFRESH` at the top of the script.

Without `sudo` you only see your own user's processes.

## Versions

The current version is in [`VERSION`](VERSION). See [CHANGELOG.md](CHANGELOG.md) for history.

## Author

**Marek**
e-mail: [marek@www2.pl](mailto:marek@www2.pl)
GitHub: [github.com/marekurbanski](https://github.com/marekurbanski)

If it helped you catch one, let me know. Bug reports and pull requests are welcome.

## License

[MIT](LICENSE) © 2023–2026 Marek
