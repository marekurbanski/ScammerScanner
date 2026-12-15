#!/usr/bin/env python3
"""
scamtrace.py - find out who a VirtualBox virtual machine is talking to.

Turns on VirtualBox's built-in packet capture (nictrace) on the selected VM's
network adapter, reads the pcap file live and lists every remote IP address.
Addresses the VM talks to DIRECTLY (without a DNS lookup - typical for
peer-to-peer AnyDesk / TeamViewer / RustDesk connections) are highlighted:
they are candidates for the real address of the person on the other end.

Usage:
    python3 engine/scamtrace.py                  # pick a VM from the list, live view
    python3 engine/scamtrace.py --vm "Windows 11 ARM" --start
    python3 engine/scamtrace.py --read file.pcap # analyze an existing capture

Normally started via ./scan_connection_from_vm.sh in the project root.

No sudo and no extra libraries needed.
"""
import argparse
import collections
import datetime
import hashlib
import ipaddress
import json
import os
import queue
import re
import select
import shutil
import signal
import socket
import struct
import subprocess
import sys
import threading
import time

# Project root (this file lives in <root>/engine/). VERSION, .cache and captures are kept there.
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WHOIS_CACHE = os.path.join(ROOT, ".cache", "whois")


def read_version():
    try:
        with open(os.path.join(ROOT, "VERSION")) as fh:
            return fh.read().strip()
    except OSError:
        return "?"


VERSION = read_version()

# --------------------------------------------------------------------------
# Known services
# --------------------------------------------------------------------------
REMOTE_TOOLS = [
    ("AnyDesk", ("anydesk.com",)),
    ("TeamViewer", ("teamviewer.com",)),
    ("RustDesk", ("rustdesk.com",)),
    ("Supremo", ("supremocontrol.com", "nanosystems.it")),
    ("Splashtop", ("splashtop.com",)),
    ("LogMeIn/GoTo", ("logmein.com", "logmeinrescue.com", "logmein123.com",
                      "goto.com", "gotoassist.com", "getgo.com")),
    ("ScreenConnect", ("screenconnect.com", "connectwise.com")),
    ("UltraViewer", ("ultraviewer.net",)),
    ("Zoho Assist", ("zohoassist.com", "zoho.com", "zoho.eu")),
    ("Getscreen", ("getscreen.me",)),
    ("Chrome Remote Desktop", ("remotedesktop.google.com",
                               "remotedesktop-pa.googleapis.com")),
    ("Quick Assist", ("support.services.microsoft.com",)),
    ("AweSun", ("aweray.com", "aweray.net", "oray.com", "oray.net")),
    ("HopToDesk", ("hoptodesk.com",)),
    ("DWService", ("dwservice.net",)),
    ("Iperius Remote", ("iperiusremote.com",)),
    ("ToDesk", ("todesk.com",)),
    ("RemotePC", ("remotepc.com",)),
    ("NetSupport", ("netsupportsoftware.com", "netsupportmanager.com")),
    ("Atera", ("atera.com",)),
]
TOOL_WHOIS_WORDS = {"teamviewer": "TeamViewer", "anydesk": "AnyDesk",
                    "rustdesk": "RustDesk", "splashtop": "Splashtop",
                    "logmein": "LogMeIn/GoTo"}

SYSTEM_SUFFIXES = (
    "microsoft.com", "windows.com", "windowsupdate.com", "windows.net",
    "msftconnecttest.com", "msftncsi.com", "live.com", "office.com",
    "office.net", "msn.com", "bing.com", "skype.com", "xboxlive.com",
    "azure.com", "azureedge.net", "msedge.net", "digicert.com",
    "google.com", "gstatic.com", "googleapis.com", "ubuntu.com",
    "canonical.com", "apple.com", "mozilla.com", "mozilla.org",
    "mozilla.net", "lencr.org", "pki.goog",
)
INFRA_PORTS = {53, 123, 853}          # DNS / NTP - not counted as "direct"

PORT_HINTS = {
    6568: "AnyDesk", 7070: "AnyDesk-direct", 5938: "TeamViewer",
    3389: "RDP", 5900: "VNC", 3478: "STUN", 5349: "STUN/TURN",
    21115: "RustDesk", 21116: "RustDesk", 21117: "RustDesk",
    21118: "RustDesk", 21119: "RustDesk", 443: "https", 80: "http",
}

CAT_ORDER = {"DIRECT": 0, "TOOL": 1, "NAMED": 2, "SYSTEM": 3, "LAN": 4}
CAT_LABEL = {"DIRECT": "!! DIRECT", "TOOL": "tool", "NAMED": "other",
             "SYSTEM": "system", "LAN": "LAN"}

USE_COLOR = sys.stdout.isatty()


def color(code, text):
    return "\033[%sm%s\033[0m" % (code, text) if USE_COLOR else text


CAT_COLOR = {"DIRECT": "1;31", "TOOL": "33", "NAMED": "0", "SYSTEM": "2",
             "LAN": "2"}


def suffix_match(name, suffixes):
    name = name.lower().rstrip(".")
    return any(name == s or name.endswith("." + s) for s in suffixes)


# --------------------------------------------------------------------------
# pcap (classic format, which is what VirtualBox writes)
# --------------------------------------------------------------------------
PCAP_MAGICS = {
    b"\xd4\xc3\xb2\xa1": ("<", 1e-6), b"\xa1\xb2\xc3\xd4": (">", 1e-6),
    b"\x4d\x3c\xb2\xa1": ("<", 1e-9), b"\xa1\xb2\x3c\x4d": (">", 1e-9),
}


class PcapTail:
    """Reads a pcap file incrementally - poll() can be called repeatedly."""

    def __init__(self, path, live):
        self.path, self.live = path, live
        self.fh = None
        self.buf = b""
        self.endian = None
        self.frac = 1e-6
        self.offset = None        # correction for timestamps that start at 0
        self.relative_time = False
        self.error = None

    def poll(self):
        if self.fh is None:
            if not os.path.exists(self.path):
                return
            self.fh = open(self.path, "rb")
        chunk = self.fh.read()
        if chunk:
            self.buf += chunk
        if self.endian is None:
            if len(self.buf) < 24:
                return
            magic = self.buf[:4]
            if magic not in PCAP_MAGICS:
                self.error = "unsupported file format (not a classic pcap)"
                return
            self.endian, self.frac = PCAP_MAGICS[magic]
            linktype = struct.unpack(self.endian + "I", self.buf[20:24])[0]
            if linktype != 1:
                self.error = "unsupported link type %d (expected Ethernet)" % linktype
                return
            self.buf = self.buf[24:]
        pos, n = 0, len(self.buf)
        rec = struct.Struct(self.endian + "IIII")
        while n - pos >= 16:
            sec, frac, incl, _orig = rec.unpack_from(self.buf, pos)
            if incl > 1 << 20:
                self.error = "corrupted record in the pcap file"
                break
            if n - pos - 16 < incl:
                break
            ts = sec + frac * self.frac
            if ts < 946684800:    # < year 2000: VirtualBox counts time from zero
                self.relative_time = True
                if self.offset is None:
                    if self.live:
                        base = time.time()
                    else:
                        st = os.stat(self.path)
                        base = getattr(st, "st_birthtime", st.st_mtime)
                    self.offset = base - ts
                ts += self.offset
            yield ts, self.buf[pos + 16:pos + 16 + incl]
            pos += 16 + incl
        self.buf = self.buf[pos:]


def parse_frame(f):
    """-> (src_mac, dst_mac, src_ip, dst_ip, proto, sport, dport, flags, payload) or None"""
    n = len(f)
    if n < 14:
        return None
    dst, src = f[0:6], f[6:12]
    et = (f[12] << 8) | f[13]
    off = 14
    while et in (0x8100, 0x88A8) and n >= off + 4:
        et = (f[off + 2] << 8) | f[off + 3]
        off += 4
    frag = 0
    if et == 0x0800:
        if n < off + 20:
            return None
        ihl = (f[off] & 0x0F) * 4
        end = min(n, off + ((f[off + 2] << 8) | f[off + 3]))
        frag = ((f[off + 6] << 8) | f[off + 7]) & 0x1FFF
        proto = f[off + 9]
        sip, dip = f[off + 12:off + 16], f[off + 16:off + 20]
        l4 = off + ihl
    elif et == 0x86DD:
        if n < off + 40:
            return None
        proto = f[off + 6]
        sip, dip = f[off + 8:off + 24], f[off + 24:off + 40]
        l4, end = off + 40, n
        for _ in range(6):                       # extension headers
            if proto in (0, 43, 60) and n >= l4 + 2:
                proto, l4 = f[l4], l4 + (f[l4 + 1] + 1) * 8
            elif proto == 44 and n >= l4 + 8:
                frag = ((f[l4 + 2] << 8) | f[l4 + 3]) >> 3
                proto, l4 = f[l4], l4 + 8
            else:
                break
    else:
        return None
    sport = dport = None
    flags, payload = 0, b""
    if not frag:
        if proto == 6 and n >= l4 + 20:
            sport, dport = struct.unpack_from("!HH", f, l4)
            flags = f[l4 + 13]
            payload = f[l4 + (f[l4 + 12] >> 4) * 4:end]
        elif proto == 17 and n >= l4 + 8:
            sport, dport = struct.unpack_from("!HH", f, l4)
            payload = f[l4 + 8:end]
    return src, dst, sip, dip, proto, sport, dport, flags, payload


def dns_name(data, off):
    labels, jumps, end = [], 0, None
    while True:
        ln = data[off]
        if ln == 0:
            off += 1
            break
        if ln & 0xC0 == 0xC0:
            if end is None:
                end = off + 2
            off = ((ln & 0x3F) << 8) | data[off + 1]
            jumps += 1
            if jumps > 20:
                raise ValueError("loop")
            continue
        labels.append(data[off + 1:off + 1 + ln].decode("ascii", "replace"))
        off += 1 + ln
    return ".".join(labels).lower(), (end if end is not None else off)


def parse_dns_response(data):
    """-> list of (question_name, ip_bytes)"""
    out = []
    try:
        _id, flags, qd, an, _ns, _ar = struct.unpack_from("!6H", data, 0)
        if not flags & 0x8000 or qd < 1:
            return out
        off, qname = 12, None
        for _ in range(qd):
            name, off = dns_name(data, off)
            qname = qname or name
            off += 4
        for _ in range(an):
            _name, off = dns_name(data, off)
            rtype, _cls, _ttl, rdlen = struct.unpack_from("!HHIH", data, off)
            off += 10
            if (rtype == 1 and rdlen == 4) or (rtype == 28 and rdlen == 16):
                out.append((qname, data[off:off + rdlen]))
            off += rdlen
    except (IndexError, struct.error, ValueError):
        pass
    return out


def parse_sni(p):
    """Server name from a TLS ClientHello (if this is the start of a TLS connection)."""
    try:
        if len(p) < 48 or p[0] != 0x16 or p[1] != 0x03 or p[5] != 0x01:
            return None
        off = 5 + 4 + 2 + 32
        off += 1 + p[off]                                    # session id
        off += 2 + ((p[off] << 8) | p[off + 1])              # cipher suites
        off += 1 + p[off]                                    # compression
        ext_end = off + 2 + ((p[off] << 8) | p[off + 1])
        off += 2
        while off + 4 <= min(ext_end, len(p)):
            etype = (p[off] << 8) | p[off + 1]
            elen = (p[off + 2] << 8) | p[off + 3]
            if etype == 0:
                nlen = (p[off + 7] << 8) | p[off + 8]
                name = p[off + 9:off + 9 + nlen].decode("ascii")
                return name.lower() if re.match(r"^[\w.\-]+$", name) else None
            off += 4 + elen
    except IndexError:
        pass
    except UnicodeDecodeError:
        pass
    return None


# --------------------------------------------------------------------------
# whois / rDNS
# --------------------------------------------------------------------------
def parse_whois(text):
    pairs, abuse = [], None
    for line in text.splitlines():
        if line.startswith(("%", "#")):
            m = re.search(r"Abuse contact for .* is '([^']+)'", line)
            if m:
                abuse = m.group(1)
            continue
        m = re.match(r"^\s*([A-Za-z][\w\-]{1,30}):\s+(\S.*)$", line)
        if m:
            pairs.append((m.group(1), m.group(2).strip()))

    def first(*keys):
        return next((v for k, v in pairs if k in keys), None)

    def last(*keys):
        return next((v for k, v in reversed(pairs) if k in keys), None)

    country = first("country") or last("Country") or ""
    return {
        "org": last("OrgName", "CustName") or first("org-name") or first("owner")
               or first("descr") or "",
        "netname": first("netname") or last("NetName") or "",
        "country": country.upper()[:2],
        "abuse": abuse or first("abuse-mailbox") or last("OrgAbuseEmail") or "",
    }


def lookup_whois(ip):
    os.makedirs(WHOIS_CACHE, exist_ok=True)
    path = os.path.join(WHOIS_CACHE, ip.replace(":", "_") + ".txt")
    text = ""
    if os.path.exists(path) and os.path.getsize(path) > 0:
        with open(path, errors="replace") as fh:
            text = fh.read()
    else:
        try:
            text = subprocess.run(["whois", ip], capture_output=True, timeout=20
                                  ).stdout.decode("utf-8", "replace")
        except (OSError, subprocess.TimeoutExpired):
            text = ""
        if text.strip():
            with open(path, "w") as fh:
                fh.write(text)
    return parse_whois(text)


def lookup_rdns(ip):
    try:
        return socket.gethostbyaddr(ip)[0].lower()
    except (OSError, UnicodeError):
        return ""


# --------------------------------------------------------------------------
# Analysis
# --------------------------------------------------------------------------
class Peer:
    def __init__(self, ip, is_global, ts, direction):
        self.ip, self.is_global = ip, is_global
        self.first = self.last = ts
        self.initiator = "VM" if direction == "out" else "remote"
        self.pk_out = self.pk_in = self.by_out = self.by_in = 0
        self.ports = collections.Counter()      # (proto, remote port) -> packets
        self.sni = set()
        self.rdns = ""
        self.whois = {}
        self.looked_up = False

    @property
    def total(self):
        return self.by_out + self.by_in


class Analyzer:
    def __init__(self, vm_mac=None, do_lookup=True):
        self.vm_mac = vm_mac
        self.peers = {}
        self.dns = collections.defaultdict(set)   # ip -> names from DNS answers
        self.vm_ips = set()
        self.packets = 0
        self.markers = []                         # (ts, label)
        self._ipcache = {}
        self.do_lookup = do_lookup
        self.q = queue.PriorityQueue()
        self.pending = 0
        self._lock = threading.Lock()
        if do_lookup:
            for _ in range(3):
                threading.Thread(target=self._worker, daemon=True).start()

    def _ip(self, raw):
        hit = self._ipcache.get(raw)
        if hit is None:
            addr = ipaddress.ip_address(raw)
            mapped = getattr(addr, "ipv4_mapped", None)
            if mapped:
                addr = mapped
            hit = self._ipcache[raw] = (str(addr), addr.is_global and not addr.is_multicast)
        return hit

    def handle(self, ts, frame):
        p = parse_frame(frame)
        if p is None:
            return
        src, dst, sip, dip, proto, sport, dport, _flags, payload = p
        if src == self.vm_mac:
            direction, rraw, lraw, rport = "out", dip, sip, dport
        elif dst == self.vm_mac:
            direction, rraw, lraw, rport = "in", sip, dip, sport
        else:
            return                                # broadcasts etc.
        self.packets += 1
        if direction == "in" and proto == 17 and sport == 53:
            for name, raw in parse_dns_response(payload):
                self.dns[self._ip(raw)[0]].add(name)
        ip, is_global = self._ip(rraw)
        self.vm_ips.add(self._ip(lraw)[0])
        peer = self.peers.get(ip)
        if peer is None:
            peer = self.peers[ip] = Peer(ip, is_global, ts, direction)
            if is_global and self.do_lookup:
                with self._lock:
                    self.pending += 1
                self.q.put((1 if self.dns.get(ip) else 0, ip))
        peer.last = ts
        if direction == "out":
            peer.pk_out += 1
            peer.by_out += len(frame)
            if proto == 6 and payload:
                sni = parse_sni(payload)
                if sni:
                    peer.sni.add(sni)
        else:
            peer.pk_in += 1
            peer.by_in += len(frame)
        pname = {6: "tcp", 17: "udp", 1: "icmp", 58: "icmp6"}.get(proto, "ip%d" % proto)
        peer.ports[(pname, rport)] += 1

    def _worker(self):
        while True:
            _prio, ip = self.q.get()
            try:
                peer = self.peers[ip]
                peer.whois = lookup_whois(ip)
                peer.rdns = lookup_rdns(ip)
                peer.looked_up = True
            except Exception:                     # noqa - the thread must not die
                pass
            finally:
                with self._lock:
                    self.pending -= 1

    # ---- classification -----------------------------------------------------
    def names(self, peer):
        return sorted(self.dns.get(peer.ip, set()) | peer.sni)

    def classify(self, peer):
        """-> (category, tool_name_or_None)"""
        if not peer.is_global:
            return "LAN", None
        names = self.names(peer)
        for tool, suffixes in REMOTE_TOOLS:
            if any(suffix_match(nm, suffixes) for nm in names + [peer.rdns] if nm):
                return "TOOL", tool
        blob = (peer.whois.get("org", "") + " " + peer.whois.get("netname", "")).lower()
        for word, tool in TOOL_WHOIS_WORDS.items():
            if word in blob:
                return "TOOL", tool
        if {port for _p, port in peer.ports} <= INFRA_PORTS:
            return "SYSTEM", None
        if not names:
            # CDN / Microsoft edge servers - not the other person's home address
            org = peer.whois.get("org", "").lower()
            net = peer.whois.get("netname", "").lower()
            if net.startswith("akamai") or "fastly" in org or org.startswith("microsoft"):
                return "SYSTEM", None
            return "DIRECT", None
        if any(suffix_match(nm, SYSTEM_SUFFIXES) for nm in names):
            return "SYSTEM", None
        return "NAMED", None

    def sorted_peers(self):
        rows = [(self.classify(p), p) for p in self.peers.values()]
        rows.sort(key=lambda r: (CAT_ORDER[r[0][0]], -r[1].total))
        return rows

    def is_new(self, peer):
        return bool(self.markers) and peer.first >= self.markers[-1][0]


# --------------------------------------------------------------------------
# Display
# --------------------------------------------------------------------------
def human(n):
    for unit in ("B", "kB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return ("%d %s" if unit == "B" else "%.1f %s") % (n, unit)
        n /= 1024.0


def hms(ts):
    return datetime.datetime.fromtimestamp(ts).strftime("%H:%M:%S")


def port_text(peer, limit=2):
    parts = []
    for (proto, port), _cnt in peer.ports.most_common(limit):
        if port is None:
            parts.append(proto)
        else:
            hint = PORT_HINTS.get(port)
            parts.append("%s/%d%s" % (proto, port, "(%s)" % hint if hint else ""))
    if len(peer.ports) > limit:
        parts.append("+%d" % (len(peer.ports) - limit))
    return " ".join(parts)


def cut(text, width):
    text = str(text)
    return text if len(text) <= width else text[:max(width - 1, 0)] + "~"


def table(an, width, max_rows=None):
    rows = an.sorted_peers()
    ipw = min(max([len(p.ip) for _c, p in rows] + [15]), 39)
    rest = max(width - (13 + ipw + 3 + 26 + 19 + 9 + 9 + 8), 30)
    orgw = rest * 2 // 5
    namew = rest - orgw
    fmt = "%%-12s %%-%ds %%-2s %%-%ds %%-%ds %%-26s %%18s %%-8s %%-8s" % (ipw, orgw, namew)
    lines = [color("1", fmt % ("TYPE", "IP ADDRESS", "CC", "ORGANIZATION (whois)",
                               "NAME (DNS/SNI/rDNS)", "REMOTE PORTS",
                               "SENT/RECEIVED", "FIRST", "LAST"))]
    shown = 0
    for (cat, tool), p in rows:
        if max_rows is not None and shown >= max_rows:
            lines.append(color("2", "  ... and %d more (full list in the report)"
                               % (len(rows) - shown)))
            break
        names = an.names(p)
        name = ", ".join(names) if names else (("rDNS: " + p.rdns) if p.rdns else "-")
        if tool:
            name = "[%s] %s" % (tool, name)
        label = CAT_LABEL[cat] + (" *" if an.is_new(p) else "")
        line = fmt % (cut(label, 12), cut(p.ip, ipw), p.whois.get("country", ""),
                      cut(p.whois.get("org") or p.whois.get("netname") or "", orgw),
                      cut(name, namew), cut(port_text(p), 26),
                      "%s / %s" % (human(p.by_out), human(p.by_in)),
                      hms(p.first), hms(p.last))
        lines.append(color(CAT_COLOR[cat], line))
        shown += 1
    return lines


def render_live(an, title, tail):
    size = shutil.get_terminal_size((140, 40))
    head = [
        color("1", "ScamTrace") + "  " + title,
        "VM IP: %s   packets: %d   remote addresses: %d   whois queued: %d"
        % (", ".join(sorted(a for a in an.vm_ips if ":" not in a)) or "?",
           an.packets, len(an.peers), an.pending),
    ]
    if tail.fh is None:
        head.append(color("33", "Waiting for traffic - the pcap file appears once the VM "
                                "starts with capture turned on..."))
    if tail.error:
        head.append(color("1;31", "ERROR: " + tail.error))
    for ts, label in an.markers[-2:]:
        head.append(color("36", "marker %s  %s" % (hms(ts), label)))
    foot = [
        "",
        color("1;31", "!! DIRECT") + " = public address without a DNS lookup "
        "(candidate for a peer-to-peer connection to the other side)   * = new since marker",
        "ENTER = add a marker (you can type a note)      Ctrl+C = stop and save the report",
    ]
    body = table(an, size.columns, max_rows=max(size.lines - len(head) - len(foot) - 4, 5))
    sys.stdout.write("\033[H\033[J" + "\n".join(head + [""] + body + foot) + "\n")
    sys.stdout.flush()


def full_report(an, title, pcap_path=None, relative_time=False):
    out = ["ScamTrace %s - report" % VERSION, title,
           "Generated: " + datetime.datetime.now().astimezone().isoformat(timespec="seconds"),
           "VM IP addresses: " + (", ".join(sorted(an.vm_ips)) or "?"),
           "Packets: %d, remote addresses: %d" % (an.packets, len(an.peers))]
    if pcap_path and os.path.exists(pcap_path):
        h = hashlib.sha256()
        with open(pcap_path, "rb") as fh:
            for block in iter(lambda: fh.read(1 << 20), b""):
                h.update(block)
        out.append("pcap file: %s" % pcap_path)
        out.append("SHA-256:   %s" % h.hexdigest())
    if relative_time:
        out.append("Note: VirtualBox records relative time - clock times are reconstructed "
                   "from the host clock (accuracy about 1-2 s).")
    for ts, label in an.markers:
        out.append("Marker %s  %s" % (hms(ts), label))
    out.append("")

    rows = an.sorted_peers()
    direct = [(c, p) for c, p in rows if c[0] == "DIRECT"]
    out.append("=== DIRECT CONNECTIONS (public address, no DNS lookup): %d ===" % len(direct))
    if not direct:
        out.append("None. If there was a remote session, it went through the vendor's "
                   "relay servers (see 'tool' in the table).")
    for i, (_c, p) in enumerate(direct, 1):
        w = p.whois
        utc = lambda t: datetime.datetime.fromtimestamp(t, datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        out += [
            "",
            "[%d] %s%s" % (i, p.ip, "   (* appeared after the last marker)" if an.is_new(p) else ""),
            "    country: %s   organization: %s   network: %s" % (w.get("country") or "?", w.get("org") or "?", w.get("netname") or "?"),
            "    abuse contact: %s" % (w.get("abuse") or "?"),
            "    rDNS: %s" % (p.rdns or "-"),
            "    time: %s  ->  %s" % (utc(p.first), utc(p.last)),
            "    remote ports: " + ", ".join(
                "%s%s x%d" % (pr, "" if po is None else "/%d" % po, cnt)
                for (pr, po), cnt in p.ports.most_common(8)),
            "    traffic: sent %s (%d pkts), received %s (%d pkts), first packet from: %s"
            % (human(p.by_out), p.pk_out, human(p.by_in), p.pk_in, p.initiator),
        ]
    out += ["", "=== ALL ADDRESSES ==="]
    global USE_COLOR
    saved, USE_COLOR = USE_COLOR, False
    out += table(an, 200)
    USE_COLOR = saved
    return "\n".join(out) + "\n"


def json_report(an):
    peers = []
    for (cat, tool), p in an.sorted_peers():
        peers.append({
            "ip": p.ip, "category": cat, "tool": tool, "names": an.names(p),
            "rdns": p.rdns, "whois": p.whois,
            "first_seen": p.first, "last_seen": p.last, "first_packet_from": p.initiator,
            "packets_out": p.pk_out, "packets_in": p.pk_in,
            "bytes_out": p.by_out, "bytes_in": p.by_in,
            "ports": [{"proto": pr, "port": po, "packets": c}
                      for (pr, po), c in p.ports.most_common()],
            "new_since_marker": an.is_new(p),
        })
    return {"vm_ips": sorted(an.vm_ips), "packets": an.packets,
            "markers": [{"time": t, "label": l} for t, l in an.markers], "peers": peers}


def wait_lookups(an, seconds=45):
    deadline = time.time() + seconds
    while an.do_lookup and an.pending > 0 and time.time() < deadline:
        sys.stderr.write("\rLooking up whois... %d left   " % an.pending)
        sys.stderr.flush()
        time.sleep(0.3)
    sys.stderr.write("\r" + " " * 40 + "\r")


# --------------------------------------------------------------------------
# VirtualBox
# --------------------------------------------------------------------------
def vbox(*args):
    return subprocess.run(["VBoxManage"] + list(args), capture_output=True, text=True)


def vm_list():
    return re.findall(r'^"(.+)" \{', vbox("list", "vms").stdout, re.M)


def vm_info(vm):
    r = vbox("showvminfo", vm, "--machinereadable")
    if r.returncode != 0:
        sys.exit("VBoxManage: " + r.stderr.strip())
    return dict((k, v.strip('"')) for k, v in
                (line.split("=", 1) for line in r.stdout.splitlines() if "=" in line))


def vm_running(vm):
    return vm_info(vm).get("VMState") in ("running", "paused", "stuck")


def hot_toggle_ok(vm, nic):
    """usbnet adapter (typical for Windows on ARM): VirtualBox 7.x can't turn capture
    on or off while the VM is running - only when it starts."""
    return vm_info(vm).get("nictype%d" % nic, "").lower() != "usbnet"


def trace_on(vm, nic, path):
    if vm_running(vm):
        if not hot_toggle_ok(vm, nic):
            sys.exit(
                "VM '%s' is already running and its network adapter (usbnet) doesn't allow\n"
                "turning capture on while it runs - this is a VirtualBox limitation.\n"
                "Shut down the VM and run:\n"
                "    python3 engine/scamtrace.py --vm \"%s\" --start\n"
                "The script will turn on capture and start the VM itself." % (vm, vm))
        steps = [("controlvm", vm, "nictracefile%d" % nic, path),
                 ("controlvm", vm, "nictrace%d" % nic, "on")]
    else:
        steps = [("modifyvm", vm, "--nic-trace-file%d=%s" % (nic, path),
                  "--nic-trace%d=on" % nic)]
    for step in steps:
        r = vbox(*step)
        if r.returncode != 0:
            sys.exit("Couldn't turn on capture: " + r.stderr.strip())


def trace_off(vm, nic):
    """-> (turned_off?, message)"""
    if vm_running(vm):
        if not hot_toggle_ok(vm, nic):
            return False, ("the VM is still running and its usbnet adapter doesn't allow "
                           "turning capture off while it runs")
        r = vbox("controlvm", vm, "nictrace%d" % nic, "off")
    else:
        r = vbox("modifyvm", vm, "--nic-trace%d=off" % nic)
    return r.returncode == 0, r.stderr.strip()


def vm_shutdown(vm, grace=30):
    """Shuts down the VM: politely first (power button), after `grace`
    seconds - hard power off."""
    if not vm_running(vm):
        return
    vbox("controlvm", vm, "acpipowerbutton")
    deadline = time.time() + grace
    while time.time() < deadline:
        if not vm_running(vm):
            return
        sys.stdout.write("\rShutting down the VM... %2d s " % (deadline - time.time()))
        sys.stdout.flush()
        time.sleep(1)
    print("\nThe VM didn't shut down by itself - powering it off.")
    vbox("controlvm", vm, "poweroff")
    for _ in range(20):
        if not vm_running(vm):
            break
        time.sleep(0.5)
    time.sleep(1)                                # let VirtualBox release the config lock


def choose_vm(wanted):
    vms = vm_list()
    if not vms:
        sys.exit("No VirtualBox VMs found (VBoxManage list vms).")
    if wanted:
        if wanted not in vms:
            sys.exit("There is no VM '%s'. Available: %s" % (wanted, ", ".join(vms)))
        return wanted
    if len(vms) == 1:
        return vms[0]
    print("Virtual machines:")
    for i, name in enumerate(vms, 1):
        print("  %d) %s  [%s]" % (i, name, vm_info(name).get("VMState", "?")))
    while True:
        answer = input("Which one to monitor? [1-%d]: " % len(vms)).strip()
        if answer.isdigit() and 1 <= int(answer) <= len(vms):
            return vms[int(answer) - 1]


# --------------------------------------------------------------------------
# Modes
# --------------------------------------------------------------------------
def run_offline(args):
    tail = PcapTail(args.read, live=False)
    packets = list(tail.poll())
    if tail.error:
        sys.exit("ERROR: " + tail.error)
    if args.mac:
        mac = bytes.fromhex(re.sub(r"[^0-9a-fA-F]", "", args.mac))
    else:
        # Guess the VM's MAC: a VirtualBox adapter (08:00:27), and if there is none -
        # the frequent sender that uses the fewest IP addresses (the gateway uses many).
        counts, ips = collections.Counter(), collections.defaultdict(set)
        for _t, f in packets:
            p = parse_frame(f)
            if p:
                counts[p[0]] += 1
                ips[p[0]].add(p[2])
        if not counts:
            sys.exit("The file contains no IP packets.")
        vbox_macs = [m for m in counts if m[:3] == b"\x08\x00\x27"]
        if vbox_macs:
            mac = max(vbox_macs, key=lambda m: counts[m])
        else:
            busy = [m for m in counts if counts[m] * 10 >= sum(counts.values())]
            mac = min(busy, key=lambda m: (len(ips[m]), -counts[m]))
    an = Analyzer(mac, do_lookup=not args.no_lookup)
    for ts, frame in packets:
        an.handle(ts, frame)
    wait_lookups(an)
    title = "File: %s   VM MAC: %s" % (args.read, mac.hex(":"))
    sys.stdout.write(full_report(an, title, args.read, tail.relative_time))
    if args.json:
        with open(args.json, "w") as fh:
            json.dump(json_report(an), fh, indent=2)


def run_live(args):
    if not shutil.which("VBoxManage"):
        sys.exit("VBoxManage not found in PATH.")
    vm = choose_vm(args.vm)
    info = vm_info(vm)
    nic = args.nic or next((i for i in range(1, 9)
                            if info.get("nic%d" % i, "none") != "none"), None)
    if nic is None:
        sys.exit("VM '%s' has no network adapter enabled." % vm)
    mac_hex = info.get("macaddress%d" % nic, "")
    mode = info.get("nic%d" % nic, "?")
    if args.off:
        ok, err = trace_off(vm, nic)
        sys.exit(0 if ok else "Not turned off: %s. Shut down the VM and try again." % err)
    stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    outdir = os.path.join(ROOT, "captures", "%s_%s" % (stamp, re.sub(r"[^\w\-]+", "_", vm)))
    pcap = os.path.join(outdir, "traffic.pcap")
    if vm_running(vm) and not hot_toggle_ok(vm, nic):
        trace_on(vm, nic, pcap)                  # exits with a readable message
    os.makedirs(outdir)
    trace_on(vm, nic, pcap)

    def _stop(_sig, _frm):                       # closing the window / kill = like Ctrl+C
        raise KeyboardInterrupt
    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGHUP, _stop)
    if args.start and not vm_running(vm):
        r = vbox("startvm", vm)
        if r.returncode != 0:
            print("Couldn't start the VM: " + r.stderr.strip())
    title = "VM: %s   adapter %d (%s)   MAC %s\nSaving to: %s" % (
        vm, nic, mode, ":".join(re.findall("..", mac_hex.lower())), pcap)

    an = Analyzer(bytes.fromhex(mac_hex), do_lookup=not args.no_lookup)
    tail = PcapTail(pcap, live=True)
    interactive = sys.stdin.isatty()
    try:
        while True:
            for ts, frame in tail.poll():
                an.handle(ts, frame)
            render_live(an, title, tail)
            if interactive:
                ready, _, _ = select.select([sys.stdin], [], [], 1.0)
                if ready:
                    label = sys.stdin.readline().strip() or "marker"
                    an.markers.append((time.time(), label))
            else:
                time.sleep(1.0)
    except KeyboardInterrupt:
        pass
    finally:
        signal.signal(signal.SIGINT, signal.SIG_IGN)     # don't interrupt the cleanup
        print()
        if args.poweroff:
            vm_shutdown(vm)
        print("\nTurning off capture...")
        ok, err = trace_off(vm, nic)
        if not ok:
            print("WARNING: capture is still on (%s).\n"
                  "Packets will keep being added to the pcap file until the VM is shut down.\n"
                  "After shutting down the VM run:  python3 engine/scamtrace.py --vm \"%s\" --off"
                  % (err, vm))
        time.sleep(0.5)
        for ts, frame in tail.poll():
            an.handle(ts, frame)
        wait_lookups(an)
        report = full_report(an, title, pcap, tail.relative_time)
        with open(os.path.join(outdir, "report.txt"), "w") as fh:
            fh.write(report)
        with open(os.path.join(outdir, "report.json"), "w") as fh:
            json.dump(json_report(an), fh, indent=2)
        cut_at = report.find("=== ALL ADDRESSES ===")
        print(report[:cut_at])
        print("Full report, JSON and pcap file (opens in Wireshark): " + outdir)


def main():
    ap = argparse.ArgumentParser(description="Track the connections of a VirtualBox virtual machine.")
    ap.add_argument("--vm", help="VM name (default: pick from a list)")
    ap.add_argument("--nic", type=int, help="VM network adapter number (default: first enabled one)")
    ap.add_argument("--start", action="store_true", help="start the VM if it is powered off")
    ap.add_argument("--poweroff", action="store_true",
                    help="on Ctrl+C also shut down the VM (and turn off capture)")
    ap.add_argument("--off", action="store_true",
                    help="only turn off capture on the VM and exit")
    ap.add_argument("--read", metavar="FILE.pcap", help="analyze an existing file instead of the live view")
    ap.add_argument("--mac", help="VM MAC address (only with --read; guessed by default)")
    ap.add_argument("--json", metavar="FILE", help="with --read: also save the result as JSON")
    ap.add_argument("--no-lookup", action="store_true", help="no whois / reverse DNS lookups")
    ap.add_argument("--version", action="version", version="ScammerScanner / ScamTrace " + VERSION)
    args = ap.parse_args()
    if args.read:
        run_offline(args)
    else:
        run_live(args)


if __name__ == "__main__":
    main()
