"""Diagnostics the model can run inside an investigation session the owner approved.

lanowl needs more than pings when something is going wrong. One button opens a
short window (actions.session) in which the model runs checks from this catalog on its own,
reads each output and decides the next, the way a person at a terminal would. Anything that CHANGES something is not here:
restarts and reboots are actions (actions.py) and keep their own button even inside
a session.

Why a catalog and not a shell: lanowl's container holds the ssh keys, the logins, the bot
token and the LAN, where a Shelly switches a relay on a plain GET; and the model reads text
strangers write (a public server's auth log, DHCP host names, HTTP bodies). (Its free shell
is a separate sandbox holding none of that: shell.py.) So every check is a fixed program with fixed flags, and the model only fills typed
slots — an address, a name, a port list, a unit — each validated here before anything runs.
Local programs are exec'd without a shell; remote ones run over the host-log ssh connection
with every slot shlex-quoted (and already restricted to characters no shell cares about).

Four places to look from:
  here    lanowl's container on its own host (`observer.host_ip`). With host networking on
          Linux it has the host's real stack, so mtr/traceroute see every hop; behind Docker
          Desktop's NAT every hop answers as the target and per-hop checks are blind. On the
          real wire `arping` and `capture` (tcpdump, headers only) are worth having too;
  lan     another host ON the LAN (`actions.checks.home_server`), a second vantage point.
          If both are VMs on one hypervisor, comparing them tells lanowl's own stack from the
          LAN, but not the hypervisor's uplink from the network;
  vps     a public server (`actions.checks.vps`): the internet's view of the network, and the
          tunnels' own state;
  router  the main router, over its kept API connection (REST while that is down).
          Read-level commands work with lanowl's user; ping, traceroute and ip-scan need its
          group to have the `test` policy, torch `sniff`, and each is only offered once it works.

Per-link checks (with a backup internet link: model.wan_links) need no router help when the
router's own rules send one address ONLY over each link (`wan.path.main_probe` /
`backup_probe`, typically its failover's health probes). A STANDBY backup switches its own
uplink on only when the router selects it as the WAN: while the main link carries traffic, its
probe not answering is how it should be, not "dead". So the checks read which link is active
(`wanwatch.path`) and say "standby" instead.
"""
from __future__ import annotations

import asyncio
import calendar
import contextlib
import ipaddress
import json
import logging
import re
import shlex
import signal
import time
import xml.etree.ElementTree as ET
from typing import Optional

from .report import label
from .model import main_lans, router_host, scan_choice, wan_links

log = logging.getLogger("lanowl.checks")

OUT_MAX = 3500          # characters of output the model is shown per check
KEEP_OUT = 2500         # ...and kept on the session record, for the dashboard
ROUTER_TEST_TTL_S = 600

_IPV4 = re.compile(r"^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$")
_HOST = re.compile(r"^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
                   r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\.?$")
_UNIT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9@._:-]{0,63}$")
_IFACE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9@._-]{0,31}$")
_DNS_TYPES = ("A", "AAAA", "MX", "TXT", "NS", "CNAME", "SOA", "PTR", "SRV", "CAA")


def standby_note(on_backup: Optional[bool], links: dict) -> str:
    """Why the backup link not answering may be fine, in words, for a state of the WAN path
    (`wanwatch.path["on_backup"]`, None = unknown; `links`: model.wan_links). "" = its silence
    is a real fault: it is carrying the traffic, or it is not a standby link at all. The
    model's plain ping_host says the same (tools.py)."""
    if not links.get("standby"):
        return ""
    if on_backup is False:
        return (f"standby — expected: the {links['main']} carries traffic, and the {links['backup']} "
                "turns its uplink on only when the router fails over to it")
    if on_backup is None:
        return f"which link is active is unknown; the {links['backup']} only has internet while it is the active link"
    return ""


class CheckError(ValueError):
    """Why a check will not run — said to the model as is."""


async def _exec(argv: list, timeout_s: float, stdin: Optional[bytes] = None,
                env: Optional[dict] = None) -> tuple:
    """(returncode, stdout, stderr) of a program run WITHOUT a shell; rc None = did not run.
    stdin is /dev/null unless given: openssl s_client, for one, waits on an open stdin.
    `env` replaces the environment (access.py hands ssh its askpass that way)."""
    try:
        p = await asyncio.create_subprocess_exec(
            *argv, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
            stdin=asyncio.subprocess.PIPE if stdin is not None else asyncio.subprocess.DEVNULL,
            env=env)
    except (FileNotFoundError, PermissionError) as e:
        return None, "", f"{argv[0]} is not installed here ({type(e).__name__})"
    try:
        out, err = await asyncio.wait_for(p.communicate(stdin), timeout=timeout_s)
    except asyncio.TimeoutError:
        return None, "", f"no answer within {timeout_s:.0f}s"
    finally:
        if p.returncode is None:             # timed out, or stopped by whoever waited for it
            with contextlib.suppress(ProcessLookupError):
                p.kill()
    return p.returncode, out.decode(errors="replace"), err.decode(errors="replace")


def parse_nmap_xml(text: str) -> Optional[list]:
    """nmap -oX: [{port, proto, state, service, version}] for every port it reported, or None
    if the output is not nmap XML."""
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        return None
    out = []
    for port in root.iter("port"):
        st = port.find("state")
        sv = port.find("service")
        ver = " ".join(x for x in ((sv.get("product") if sv is not None else ""),
                                    (sv.get("version") if sv is not None else ""),
                                    (sv.get("extrainfo") if sv is not None else "")) if x)
        out.append({"port": int(port.get("portid") or 0), "proto": port.get("protocol") or "tcp",
                    "state": st.get("state") if st is not None else "?",
                    "service": (sv.get("name") if sv is not None else "") or "",
                    "version": ver})
    return out


def unknown(why: str, output: str = "") -> dict:
    """The result of a check that could not look: never "nothing there"."""
    return {"ok": False, "summary": f"UNKNOWN — {why}", "output": output}


def _last(text: str, n: int = 160) -> str:
    return ((text or "").strip().splitlines() or [""])[-1][:n]


def clip(text: str, n: int = OUT_MAX) -> str:
    text = (text or "").strip()
    if len(text) <= n:
        return text
    return text[:n].rstrip() + f"\n[… {len(text) - n} more characters cut]"


# --- the speed test ---------------------------------------------------------------------
# Cloudflare's speed endpoints: no account, and __down refuses 100 MB and more. One TCP stream
# reads a fast line short (on a gigabit fibre line: one 25 MB stream ~240 Mbit/s, four at once
# ~700), and a request's set-up is not the line's speed: four streams each way, timed from the
# first byte. A slow line stops at SPEED_MAX_S and is timed on what arrived. The ping beside
# them is the latency the line adds under load (bufferbloat: why calls stutter during a download).
SPEED_DOWN = "https://speed.cloudflare.com/__down?bytes=25000000"
SPEED_UP = "https://speed.cloudflare.com/__up"
SPEED_STREAMS = 4
SPEED_UP_BYTES = 10_000_000
SPEED_MAX_S = 12
SPEED_PING = "1.1.1.1"              # Cloudflare's own network, beside the test's servers
_PING = ["ping", "-n", "-i", "0.2", "-W", "1"]


async def _exec_while(argv: list, aw) -> tuple:
    """Run `argv` (a ping) for as long as `aw` takes, then stop it the way Ctrl-C does, so it
    prints its totals: ((returncode, stdout, stderr), what `aw` returned). rc None = did not run."""
    try:
        p = await asyncio.create_subprocess_exec(
            *argv, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
            stdin=asyncio.subprocess.DEVNULL)
    except (FileNotFoundError, PermissionError) as e:
        return (None, "", f"{argv[0]} is not installed here ({type(e).__name__})"), await aw
    try:
        res = await aw
    except BaseException:
        with contextlib.suppress(ProcessLookupError):
            p.kill()
        raise
    with contextlib.suppress(ProcessLookupError):
        p.send_signal(signal.SIGINT)
    try:
        out, err = await asyncio.wait_for(p.communicate(), timeout=5)
    except asyncio.TimeoutError:
        with contextlib.suppress(ProcessLookupError):
            p.kill()
        return (None, "", "ping did not stop"), res
    return (p.returncode, out.decode(errors="replace"), err.decode(errors="replace")), res


def _ping_words(out: str, what: str) -> tuple:
    """(median ms or None, one line for the output) from ping's own lines."""
    ms = sorted(float(x) for x in re.findall(r"time=([\d.]+) ?ms", out or ""))
    m = re.search(r"(\d+) packets transmitted, (\d+) (?:packets )?received", out or "")
    sent = int(m.group(1)) if m else len(ms)
    if not ms:
        return None, f"ping {what}: no reply" + (f" to {sent} sent" if sent else "")
    med = ms[len(ms) // 2]
    lost = f", {sent - len(ms)} of {sent} lost" if sent > len(ms) else ""
    return med, f"ping {what}: {len(ms)} replies, median {med:.1f} ms (min {ms[0]:.1f}, max {ms[-1]:.1f}){lost}"


def _speed_of(results: list, what: str) -> tuple:
    """(Mbit/s or None, one line for the output) of parallel curls, each `-w` "start end bytes
    ip": their bytes over the time from the first one's first byte to the last one's end."""
    rows, why = [], ""
    for rc, out, err in results:
        try:
            t0, t1, size, ip = out.split()[:4]
            t0, t1, size = float(t0), float(t1), float(size)
        except ValueError:
            why = why or (err or out).strip()[:120] or f"exit {rc}"
            continue
        if rc == 22 or rc not in (0, 28) and size <= 0:       # 22: an error page is not a speed
            why = why or (err or "").strip()[:120] or f"exit {rc}"
            continue
        rows.append((t0, t1, size, ip, rc == 28))
    if not rows or sum(r[2] for r in rows) <= 0:
        return None, f"{what}: UNKNOWN — {why or 'nothing arrived'}"
    start, end = min(r[0] for r in rows), max(r[1] for r in rows)
    total = sum(r[2] for r in rows)
    if end <= start:
        return None, f"{what}: UNKNOWN — no time to measure"
    mbit = total * 8 / (end - start) / 1e6
    cut = f", stopped at {SPEED_MAX_S}s: timed on what arrived" if any(r[4] for r in rows) else ""
    return mbit, (f"{what}: {len(rows)} streams, {total / 1e6:.1f} MB in {end - start:.1f}s from the "
                  f"first byte — {mbit:.0f} Mbit/s (server {rows[0][3]}){cut}")


# --- the catalog ------------------------------------------------------------------------
# name -> where it runs, what the model reads about it (one line: its slots, then what it
# answers), and how long it may take. `test`: needs the router user's `test` policy.
# `deny`: inventory groups it never touches. Order is the order the model reads them in.
CATALOG = {
    # here: lanowl's own container
    "ping":           {"where": "here", "t": 30, "d": "target[, count≤30] — loss and latency, 10 pings by default"},
    "link_test":      {"where": "here", "t": 30, "d": "link=main|backup|both — each internet link on its own, through an address the router sends only over that link. A STANDBY backup turns its uplink on only when the router fails over to it, so no answer from it while the main link carries traffic is NORMAL, not a fault"},
    "mtr":            {"where": "here", "t": 90, "d": "target[, count≤30] — loss and latency at every hop: WHERE along the path it breaks"},
    "traceroute":     {"where": "here", "t": 70, "d": "target[, mode=icmp|udp|tcp, port] — the path hop by hop, when mtr is blocked (tcp: through firewalls that drop the rest)"},
    "dns_compare":    {"where": "here", "t": 20, "d": "name[, type] — the same lookup from the router's DNS, Quad9, Cloudflare and Google: is the router's DNS broken or different?"},
    "dns_trace":      {"where": "here", "t": 45, "d": "name[, type] — dig +trace from the root: where resolution fails"},
    "http_timing":    {"where": "here", "t": 20, "d": "target[, port, mode=https|http] — GET / once: status, DNS/connect/TLS/first-byte times"},
    "tls_cert":       {"where": "here", "t": 20, "d": "target[, port=443] — certificate subject, issuer, expiry, and whether it verifies"},
    "port_check":     {"where": "here", "t": 60, "d": "device, ports (≤20) — open / closed / filtered, without nmap"},
    "whois":          {"where": "here", "t": 25, "d": "target (a public address) — who owns it: network, organisation, country, abuse contact"},
    "public_ip":      {"where": "here", "t": 15, "d": "— the network's public address and ISP right now, i.e. which link is carrying traffic"},
    "speed_test":     {"where": "here", "t": 50, "d": "— download and upload speed of the active link, and the ping idle and while each runs: the delay the line adds under load. Four streams each way to Cloudflare, about 100 MB down and 40 MB up, at most 12s each"},
    "arping":         {"where": "here", "t": 20, "d": "device (LAN)[, count≤10] — ARP ping from here: is it on the wire even if it ignores ICMP and every port (sleeping phones, some IoT)? Its MAC too"},
    "capture":        {"where": "here", "t": 35, "d": "[target (an address to filter on), port, proto=tcp|udp|icmp|arp, count≤100, seconds≤20] — tcpdump on this host's LAN interface: packet headers only, never contents; lanowl's own ssh is left out"},
    "ping_sweep":     {"where": "here", "t": 60, "d": "subnet (/24 or smaller, on a known network: the main LAN's, a site's) — which addresses answer; names the known ones, lists the strangers and the inventory devices that stayed silent"},
    "nmap_ports":     {"where": "here", "t": 180, "deny": ["security"], "d": "device — open TCP ports among the top 100"},
    "nmap_services":  {"where": "here", "t": 240, "deny": ["security", "iot"], "d": "device, ports (≤10) — what software answers on them (versions)"},
    "nmap_all_ports": {"where": "here", "t": 420, "deny": ["security", "iot"], "d": "device — every TCP port 1-65535 (takes minutes)"},
    "nmap_tls":       {"where": "here", "t": 180, "deny": ["security", "iot"], "d": "device, ports (≤5) — TLS certificate and cipher suites offered"},
    # router: the main router (routeros.py)
    "router_port":    {"where": "router", "t": 20, "d": "iface (e.g. ether1) — link state, speed/duplex, live traffic, error counters and link-downs of one router interface"},
    "router_ping":    {"where": "router", "t": 30, "needs": "test", "d": "target[, count≤10] — ping FROM the router itself"},
    "router_traceroute": {"where": "router", "t": 60, "needs": "test", "d": "target — traceroute from the router"},
    "router_arp_ping": {"where": "router", "t": 20, "needs": "test", "d": "device (LAN) — ARP ping: is it on the wire even if it ignores ICMP (sleeping phones, some IoT)?"},
    "router_torch":   {"where": "router", "t": 30, "needs": "sniff", "d": "iface[, seconds≤10] — the busiest flows on an interface right now. Use bridge-lan to see WHICH LAN device is using the bandwidth; a WAN port only shows the router's public address, after NAT"},
    "router_ip_scan": {"where": "router", "t": 30, "needs": "test", "d": "subnet[, seconds≤10] — what answers on the wire (ARP), from the router"},
    # lan: another host ON the LAN (actions.checks.home_server)
    "lan_ping":       {"where": "lan", "t": 30, "d": "target[, count≤30] — the same ping from the LAN host: compare with `ping` to tell lanowl's own host from the network"},
    "lan_mtr":        {"where": "lan", "t": 90, "d": "target[, count≤30] — mtr from the LAN host"},
    "lan_traceroute": {"where": "lan", "t": 70, "d": "target — traceroute from the LAN host"},
    "lan_dns":        {"where": "lan", "t": 20, "d": "name[, type] — the lookup from the LAN host, with its own resolver and with the router's"},
    "lan_neighbors":  {"where": "lan", "t": 15, "d": "— the LAN host's ARP/neighbour table: which LAN devices are reachable at layer 2, stale or FAILED"},
    # host: the LAN host or the VPS, by `host`
    "host_health":    {"where": "host", "t": 25, "d": "host — load, memory, disks, failed systemd units, busiest processes"},
    "unit_status":    {"where": "host", "t": 20, "d": "host, unit — `systemctl status` of one service with its last lines"},
    "host_net":       {"where": "host", "t": 20, "d": "host — addresses, routes, listening sockets, connection counts"},
    "nic_stats":      {"where": "host", "t": 20, "d": "host — per-interface packet, error and drop counters"},
    # vps: a public server (actions.checks.vps): the internet's view of the network, and the tunnels
    "outside_ping":   {"where": "vps", "t": 30, "d": "target[, count≤30] — ping from the VPS, i.e. from the internet (the network's public address, a remote site)"},
    "outside_mtr":    {"where": "vps", "t": 90, "d": "target[, count≤30] — mtr from the VPS towards the network or anything else"},
    "outside_traceroute": {"where": "vps", "t": 70, "d": "target — traceroute from the VPS"},
    "wg_status":      {"where": "vps", "t": 20, "d": "— every WireGuard peer on the hub: endpoint, last handshake, traffic (every site and phone)"},
    "vps_capture":    {"where": "vps", "t": 35, "d": "iface[, target (an address to filter on), port, proto=tcp|udp|icmp, count≤100, seconds≤20] — tcpdump summary on the VPS (its WAN interface, wg0); ssh is left out"},
    # a remote site's own router (sites.py): OpenWrt or MikroTik — over the tunnels, with the
    # logins in secrets.yaml
    "site_ping":      {"where": "site", "t": 40, "d": "site, target[, count≤10] — ping FROM that site's router: is its internet up, does a device on its network answer?"},
    "site_dhcp":      {"where": "site", "t": 30, "d": "site — who is on that site's DHCP right now: address, MAC, name"},
    "site_speed_test": {"where": "site", "t": 120, "d": "site — that site's internet download speed (10 MB, timed on its router). It uses THEIR bandwidth: only when the owner asks for it"},
}
# check -> the shape of its slots (Checks._slots_<shape>); a check without one cannot be planned
_SLOTS = {n: shape for shape, names in {
    "ping": "ping lan_ping outside_ping mtr lan_mtr outside_mtr router_ping site_ping",
    "trace": "traceroute lan_traceroute outside_traceroute router_traceroute",
    "site": "site_dhcp site_speed_test", "link": "link_test", "dns": "dns_compare dns_trace lan_dns",
    "web": "http_timing tls_cert", "whois": "whois", "subnet": "ping_sweep router_ip_scan",
    "scan": "port_check nmap_ports nmap_all_ports nmap_services nmap_tls",
    "iface": "router_port router_torch", "arp": "arping router_arp_ping",
    "host": "host_health host_net nic_stats unit_status", "capture": "capture vps_capture",
    "none": "public_ip speed_test lan_neighbors wg_status"}.items() for n in names.split()}
# The checks the hourly audit may run by itself, with no session:
# PASSIVE — they look at a path, a resolver, a certificate, a tunnel's or a host's state, and
# send a handful of packets at most. Not here, and still behind a session: nmap and port
# scans, sweeps, packet captures (they read traffic), torch, the speed test (~140 MB).
PASSIVE = frozenset({
    "ping", "link_test", "mtr", "traceroute", "dns_compare", "dns_trace", "http_timing",
    "tls_cert", "whois", "public_ip", "arping",
    "router_port", "router_ping", "router_traceroute", "router_arp_ping",
    "lan_ping", "lan_mtr", "lan_traceroute", "lan_dns", "lan_neighbors",
    "host_health", "unit_status", "host_net", "nic_stats",
    "outside_ping", "outside_mtr", "outside_traceroute", "wg_status",
    "site_ping", "site_dhcp",
})
# "here" is filled in per instance from observer.host_ip
WHERE_WORDS = {"here": "from here", "lan": "from the LAN host", "vps": "from the VPS", "router": "on the router",
               "site": "on a remote site's router"}


class Checks:
    def __init__(self, lanowl):
        self.a = lanowl
        self.cfg = lanowl.cfg
        c = (self.cfg.get("actions") or {}).get("checks") or {}
        self.deny_extra = c.get("deny_groups") or {}          # {check: [groups]} on top of CATALOG
        self.lan_nets = main_lans(self.cfg)
        self.home_server = str(c.get("home_server") or "")          # another LAN vantage point
        host = str((self.cfg.get("observer") or {}).get("host_ip") or "")
        self.here = f"lanowl's host ({host})" if host else "lanowl's host"
        self.where_words = dict(WHERE_WORDS)
        self.vps_iface = str(c.get("vps_iface") or "eth0")
        self.vps = str(c.get("vps") or "")                          # the outside vantage point
        self.bridge = str(c.get("router_lan_bridge") or "bridge-lan")
        self.router_dns = str(c.get("router_dns") or router_host(self.cfg))
        self.links = wan_links(self.cfg)
        # Can lanowl's router user run the router's tools? None = not probed yet. `test`: ping,
        # traceroute, arp-ping, ip-scan. `sniff`: torch (RouterOS files torch under the packet
        # sniffer's policy, not under `test`).
        self.router_test: Optional[bool] = None
        self.router_sniff: Optional[bool] = None
        self._router_test_at = 0.0

    def _on_backup(self) -> Optional[bool]:
        """Is the network on the backup link right now? None = the WAN watcher does not know."""
        p = getattr(getattr(self.a, "wanwatch", None), "path", None) or {}
        return bool(p["on_backup"]) if "on_backup" in p else None

    def _standby(self) -> str:
        """Why the backup link not answering may be fine, in words, for the current state."""
        return standby_note(self._on_backup(), self.links)

    def _link_test_ok(self) -> bool:
        """link_test needs a backup link and an address that goes only over each link."""
        L = self.links
        return bool(L["failover"] and L["main_probe"] and L["backup_probe"])

    # --- what the model reads -------------------------------------------------
    def available(self) -> list:
        """The checks on offer now: the router's test-policy ones only once it allows them."""
        can = {"test": self.router_test, "sniff": self.router_sniff}
        where_ok = {"lan": bool(self.home_server), "vps": bool(self.vps),
                    "host": bool(self.home_server or self.vps)}
        return [n for n, c in CATALOG.items() if (not c.get("needs") or can.get(c["needs"]))
                and where_ok.get(c["where"], True)
                and (n != "link_test" or self._link_test_ok())]

    def describe(self) -> str:
        lines = []
        for n in self.available():
            c = CATALOG[n]
            lines.append(f"{n} ({self.where_words.get(c['where'], 'on the LAN host or the VPS')}): {c['d']}")
        return "\n".join(lines)

    def vantage_words(self) -> str:
        """The places the checks can look from, as configured: the model compares them."""
        out = [f"{self.here} (here)"]
        if self.home_server:
            out.append(f"the LAN host {self.home_server} (on the LAN)")
        if self.vps:
            out.append(f"the VPS {self.vps} (the internet)")
        return ", ".join(out + ["the router"])

    # --- the router's test policy ----------------------------------------------
    async def refresh_router_test(self, force: bool = False):
        """Can this user run the router's tools? Found by TRYING each — a ping to the router's
        own loopback (`test`), a one-second torch on the LAN bridge (`sniff`) — every 10 min.

        Not by reading the group's policy, for two reasons: RouterOS files
        torch under `sniff`, not `test`, so a policy read would have offered a check that could
        only fail; and a session keeps the rights it logged in with, so right after the owner
        changes the group the policy says yes while the router still says "not enough
        permissions" (over REST, whose sessions live ~10 min, that lasts minutes; the kept
        API connection logs in again when the WAN watcher sees the change in the log). Trying
        measures what works."""
        now = time.time()
        if not force and now - self._router_test_at < ROUTER_TEST_TTL_S:
            return
        self._router_test_at = now
        for attr, what, path, body in (
                ("router_test", "ping/traceroute/arp-ping/ip-scan", "ping",
                 {"address": "127.0.0.1", "count": "1"}),
                ("router_sniff", "torch", "tool/torch",
                 {"interface": self.bridge, "duration": "1s"})):
            r = await self._rest("POST", path, body, timeout_s=10)
            if isinstance(r, dict) and "permission" not in str(r.get("error", "")):
                continue                    # unreachable or odd: keep the last answer
            allowed = isinstance(r, list)
            if allowed != getattr(self, attr):
                log.info("checks: the router %s this user run %s%s",
                         "lets" if allowed else "does not let", what,
                         "" if allowed else f" ({r.get('error')})")
            setattr(self, attr, allowed)

    # --- validating the model's slots ----------------------------------------
    def _who(self, ip: str) -> str:
        d = self.a.inv.get(ip)
        return label(d.name, ip) if d else ip

    def _in_lan(self, ip: str, main: bool = False) -> bool:
        """On a network lanowl looks after: `lan_subnets`, and every site's (sites.py
        — not only the main LAN). `main`: on the main LAN itself, where ARP can ask."""
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(a in n for n in (self.lan_nets if main else self._known_nets()))

    def _known_nets(self) -> list:
        """`lan_subnets` and every site's networks (sites.py)."""
        sites = getattr(self.a, "sites", None)
        return self.lan_nets + (sites.nets() if sites is not None else [])

    def _target(self, v, what: str = "target") -> str:
        """Any address or host name: pinging, tracing and resolving touch nothing."""
        v = str(v or "").strip().rstrip(".")
        if not v:
            raise CheckError(f"{what} is missing (an address or a host name)")
        if _IPV4.match(v) or (_HOST.match(v) and "." in v):
            return v
        if _HOST.match(v):
            raise CheckError(f"{v!r} is not an address or a full host name (a device's NAME "
                             "is not enough — use its address)")
        raise CheckError(f"{v!r} is not an address or a host name")

    def _device(self, v, check: str) -> str:
        """Something to scan or probe on purpose: an inventory device, or an address on the
        house LAN (a stranger found by ping_sweep). Never an arbitrary internet host."""
        ip = str(v or "").strip()
        if not _IPV4.match(ip):
            raise CheckError(f"device must be an IPv4 address, not {ip!r}")
        dev = self.a.inv.get(ip)
        if dev is None and not self._in_lan(ip):
            raise CheckError(f"{ip} is neither in the inventory nor on one of the owner's networks")
        # nmap: the device's own `scan` (inventory.yaml, chosen at setup) decides before its group
        own = scan_choice(dev) if dev is not None and check.startswith("nmap_") else None
        if own is False:
            raise CheckError(f"{dev.name}'s scans are switched off on its settings")
        deny = list(CATALOG[check].get("deny") or []) + list(self.deny_extra.get(check) or [])
        if dev is not None and dev.group in deny and not own:
            raise CheckError(f"{check} is not allowed on {dev.name} ({dev.group})")
        return ip

    @staticmethod
    def _name(v) -> str:
        v = str(v or "").strip().rstrip(".")
        if not v or not _HOST.match(v) or v.startswith("-"):
            raise CheckError(f"name must be a DNS name, not {v!r}")
        return v

    @staticmethod
    def _dtype(v) -> str:
        t = str(v or "A").strip().upper()
        if t not in _DNS_TYPES:
            raise CheckError(f"type must be one of {', '.join(_DNS_TYPES)}")
        return t

    @staticmethod
    def _ports(v, most: int) -> list:
        raw = v if isinstance(v, list) else [v] if v not in (None, "") else []
        if isinstance(v, str) and "," in v:
            raw = v.split(",")
        try:
            ports = sorted({int(x) for x in raw})
        except (TypeError, ValueError, OverflowError):
            raise CheckError("ports must be numbers")
        if not ports or len(ports) > most or not all(0 < x < 65536 for x in ports):
            raise CheckError(f"give 1 to {most} ports (1-65535)")
        return ports

    @staticmethod
    def _int(v, default: int, lo: int, hi: int, what: str) -> int:
        if v in (None, ""):
            return default
        try:
            n = int(float(v))
        except (TypeError, ValueError, OverflowError):
            raise CheckError(f"{what} must be a number")
        return max(lo, min(hi, n))

    def _host(self, v) -> str:
        s = str(v or "").strip().lower()
        alias = {"vps": self.vps, "hub": self.vps, "lan": self.home_server,
                 "home server": self.home_server, "lan host": self.home_server}
        ip = alias.get(s, s)
        hosts = [h.ip for h in (getattr(getattr(self.a, "hostlog", None), "hosts", None) or [])]
        if not ip or ip not in (self.home_server, self.vps) or (hosts and ip not in hosts):
            raise CheckError(f"host must be the LAN host {self.home_server or '(none configured)'} "
                             f"or the VPS {self.vps or '(none configured)'}")
        return ip

    def _subnet(self, v) -> str:
        try:
            n = ipaddress.ip_network(str(v or "").strip(), strict=False)
        except ValueError:
            raise CheckError(f"subnet must look like 192.168.10.0/24, not {v!r}")
        known = [x for x in self._known_nets() if x.version == 4]
        if n.version != 4 or n.prefixlen < 24 or not any(n.subnet_of(x) for x in known):
            raise CheckError(f"subnet must be /24 or smaller inside a known network "
                             f"({', '.join(map(str, known))})")
        return str(n)

    @staticmethod
    def _iface(v) -> str:
        s = str(v or "").strip()
        if not _IFACE.match(s):
            raise CheckError(f"iface must be an interface name, not {s!r}")
        return s

    # --- planning: the model's call -> something that can run -----------------
    async def plan(self, name: str, args: dict) -> dict:
        """Validate a call. {"check", "where", "args", "label", "command"} or CheckError."""
        name = str(name or "").strip()
        if name not in CATALOG:
            raise CheckError(f"unknown check {name!r}; the catalog: {', '.join(self.available())}")
        c = CATALOG[name]
        if c.get("needs"):
            await self.refresh_router_test()
            if not {"test": self.router_test, "sniff": self.router_sniff}.get(c["needs"]):
                raise CheckError(f"{name} is not allowed for lanowl's router user (it "
                                 f"needs the `{c['needs']}` policy on its group, in Winbox). "
                                 f"Use the checks from {self.here} or the LAN host instead.")
        n = getattr(self, "_slots_" + _SLOTS[name])(name, args if isinstance(args, dict) else {})
        where = c["where"]
        if where == "host":
            where = "lan" if n["host"] == self.home_server else "vps"
        return {"check": name, "where": where, "args": n, "label": self._label(name, where, n),
                "command": self._command(name, n)}

    # One method per shape of slots (_SLOTS says which check has which): what the model gave, held
    # to it. Only what these return ever reaches a command.
    def _slots_none(self, name: str, a: dict) -> dict:
        return {}

    def _tgt(self, a: dict) -> str:
        return self._target(a.get("target") or a.get("ip") or a.get("device"))

    @staticmethod
    def _addr(a: dict):
        return a.get("device") or a.get("target") or a.get("ip")

    def _slots_ping(self, name: str, a: dict) -> dict:
        dflt, most = (5, 10) if name in ("router_ping", "site_ping") else (10, 30)
        n = {"site": self._site(a)} if name == "site_ping" else {}
        return {**n, "target": self._tgt(a), "count": self._int(a.get("count"), dflt, 1, most, "count")}

    def _slots_trace(self, name: str, a: dict) -> dict:
        n = {"target": self._tgt(a)}
        if name == "traceroute":
            n["mode"] = str(a.get("mode") or "icmp").lower()
            if n["mode"] not in ("udp", "icmp", "tcp"):
                raise CheckError("mode must be udp, icmp or tcp")
            if n["mode"] == "tcp":
                n["port"] = self._ports(a.get("port") or 443, 1)[0]
        return n

    def _site(self, a: dict) -> str:
        site = str(a.get("site") or "").strip().lower()
        keys = [x["key"] for x in self.a.sites.remote()] if getattr(self.a, "sites", None) else []
        if site not in keys:
            raise CheckError(f"site must be one of: {', '.join(keys) or 'none'}")
        return site

    def _slots_site(self, name: str, a: dict) -> dict:
        return {"site": self._site(a)}

    def _slots_link(self, name: str, a: dict) -> dict:
        link = str(a.get("link") or "both").lower()
        if not self._link_test_ok():
            raise CheckError("no backup internet link with per-link probes is configured (wan.path)")
        if link not in ("main", "backup", "both"):
            raise CheckError("link must be main, backup or both")
        return {"link": link}

    def _slots_dns(self, name: str, a: dict) -> dict:
        return {"name": self._name(a.get("name") or a.get("target")), "type": self._dtype(a.get("type"))}

    def _slots_web(self, name: str, a: dict) -> dict:
        n = {"target": self._tgt(a)}
        mode = str(a.get("mode") or "https").lower() if name == "http_timing" else "https"
        if mode not in ("https", "http"):
            raise CheckError("mode must be https or http")
        if name == "http_timing":
            n["mode"] = mode
        n["port"] = self._ports(a.get("port") or (443 if mode == "https" else 80), 1)[0]
        dev = self.a.inv.get(n["target"])
        if dev is not None and dev.group == "security":
            raise CheckError(f"{name} is not allowed on {dev.name} ({dev.group})")
        return n

    def _slots_whois(self, name: str, a: dict) -> dict:
        ip = str(a.get("target") or a.get("ip") or "").strip()
        try:
            ok = ipaddress.ip_address(ip).is_global
        except ValueError:
            ok = False
        if not ok:
            raise CheckError("whois needs a public IP address")
        return {"target": ip}

    def _slots_subnet(self, name: str, a: dict) -> dict:
        n = {"subnet": self._subnet(a.get("subnet") or (self.lan_nets[0] if self.lan_nets else ""))}
        if name == "router_ip_scan":
            n["seconds"] = self._int(a.get("seconds"), 6, 2, 10, "seconds")
        return n

    def _slots_scan(self, name: str, a: dict) -> dict:
        n = {"device": self._device(self._addr(a), name)}
        most = {"port_check": 20, "nmap_services": 10, "nmap_tls": 5}.get(name)
        if most:
            n["ports"] = self._ports(a.get("ports") or a.get("port"), most)
        return n

    def _slots_iface(self, name: str, a: dict) -> dict:
        n = {"iface": self._iface(a.get("iface"))}
        if name == "router_torch":
            n["seconds"] = self._int(a.get("seconds"), 5, 2, 10, "seconds")
        return n

    def _slots_arp(self, name: str, a: dict) -> dict:
        ip = str(self._addr(a) or "").strip()
        if not _IPV4.match(ip) or not self._in_lan(ip, main=True):
            raise CheckError(f"{name} needs an address on the main LAN (ARP does not cross the router)")
        return {"device": ip, **({"count": self._int(a.get("count"), 3, 1, 10, "count")} if name == "arping" else {})}

    def _slots_host(self, name: str, a: dict) -> dict:
        if name != "unit_status":
            return {"host": self._host(a.get("host") or a.get("target") or a.get("ip"))}
        n = {"host": self._host(a.get("host") or a.get("ip")), "unit": str(a.get("unit") or "").strip()}
        if not _UNIT.match(n["unit"]):
            raise CheckError(f"unit must be a systemd unit name, not {n['unit']!r}")
        return n

    def _slots_capture(self, name: str, a: dict) -> dict:
        n = {"iface": self._iface(a.get("iface") or self.vps_iface)} if name == "vps_capture" else {}
        # the address to filter on is `target`: `host` means which machine a check runs on
        if a.get("target"):
            n["filter"] = str(a["target"]).strip()
            if not _IPV4.match(n["filter"]):
                raise CheckError(f"target (for {name}) must be an IPv4 address")
        if a.get("port") not in (None, ""):
            n["port"] = self._ports(a.get("port"), 1)[0]
        if a.get("proto"):
            n["proto"] = str(a["proto"]).lower()
            allowed = ("tcp", "udp", "icmp") + (("arp",) if name == "capture" else ())
            if n["proto"] not in allowed:
                raise CheckError(f"proto must be {', '.join(allowed)}")
        n["count"] = self._int(a.get("count"), 50, 1, 100, "count")
        n["seconds"] = self._int(a.get("seconds"), 10, 2, 20, "seconds")
        return n

    def _label(self, name: str, where: str, n: dict) -> str:
        what = n.get("target") or n.get("name") or n.get("subnet") or n.get("iface") or \
            n.get("unit") or n.get("link") or ""
        if n.get("device"):
            what = self._who(n["device"])
        elif what and _IPV4.match(str(what)):
            what = self._who(what)
        if n.get("ports"):
            what += " port " + ",".join(map(str, n["ports"]))
        return f"{name} {what}".strip() + f" · {self.where_words.get(where, '')}"

    # --- the commands ------------------------------------------------------------
    def _ping_argv(self, t: str, count: int) -> list:
        return ["ping", "-n", "-c", str(count), "-i", "0.3", "-W", "2", t]

    def _mtr_argv(self, t: str, count: int) -> list:
        return ["mtr", "--report", "--report-wide", "--no-dns", "--report-cycles", str(count), t]

    @staticmethod
    def _tr_argv(t: str, mode: str = "udp", port: int = 443) -> list:
        argv = ["traceroute", "-n", "-q", "1", "-w", "2", "-m", "20"]
        if mode == "icmp":
            argv.append("-I")
        elif mode == "tcp":
            argv += ["-T", "-p", str(port)]
        return argv + [t]

    @staticmethod
    def _nmap_argv(name: str, n: dict) -> list:
        ip = n["device"]
        if name == "nmap_ports":
            return ["nmap", "-sT", "-Pn", "--top-ports", "100", "-T4", ip, "-oX", "-"]
        if name == "nmap_services":
            return ["nmap", "-sT", "-sV", "-Pn", "-p", ",".join(map(str, n["ports"])), ip, "-oX", "-"]
        if name == "nmap_all_ports":
            return ["nmap", "-sT", "-Pn", "-p-", "-T4", "--max-retries", "1", ip, "-oX", "-"]
        return ["nmap", "-sT", "-Pn", "-p", ",".join(map(str, n["ports"])),
                "--script", "ssl-cert,ssl-enum-ciphers", ip]

    @staticmethod
    def _arping_argv(n: dict) -> list:
        return ["arping", "-c", str(n["count"]), "-w", str(n["count"] + 2), "-I", lan_iface(),
                n["device"]]

    @staticmethod
    def _capture_argv(n: dict) -> list:
        # -p: no promiscuous mode — this host's own traffic and broadcasts, which is what a
        # bridged VM sees anyway. -q: headers, no payload (lanowl's MQTT is plaintext).
        return ["timeout", str(n["seconds"]), "tcpdump", "-nn", "-q", "-l", "-p",
                "-c", str(n["count"]), "-i", lan_iface()] + ([_bpf(n)] if _bpf(n) else [])

    def _dig_argv(self, server: Optional[str], name: str, t: str) -> list:
        return (["dig"] + ([f"@{server}"] if server else []) +
                [name, t, "+time=2", "+tries=1", "+noall", "+answer", "+comments", "+stats"])

    def _remote(self, name: str, n: dict) -> str:
        """The command line for a check that runs over ssh. Every slot is already restricted
        to characters no shell cares about, and quoted anyway."""
        q = shlex.quote
        if name in ("lan_ping", "outside_ping"):
            return " ".join(map(q, self._ping_argv(n["target"], n["count"])))
        if name in ("lan_mtr", "outside_mtr"):
            return " ".join(map(q, self._mtr_argv(n["target"], n["count"])))
        if name == "lan_traceroute":
            return " ".join(map(q, self._tr_argv(n["target"])))      # pi: UDP, no raw socket
        if name == "outside_traceroute":
            # the VPS has GNU inetutils traceroute: no -n (it does not resolve unless asked)
            return " ".join(map(q, ["traceroute", "-q", "1", "-w", "2", "-m", "20", "-I", n["target"]]))
        if name == "lan_dns":
            return (" ".join(map(q, self._dig_argv(None, n["name"], n["type"]))) + "; echo '---'; "
                    + " ".join(map(q, self._dig_argv(self.router_dns, n["name"], n["type"]))))
        if name == "lan_neighbors":
            return "ip -4 neigh show"
        if name == "host_health":
            return ("uptime; echo '---'; free -m; echo '---'; df -hT -x tmpfs -x devtmpfs -x squashfs "
                    "-x overlay -x efivarfs 2>/dev/null; echo '---'; systemctl --failed --no-legend "
                    "--no-pager; echo '---'; ps -eo pid,pcpu,pmem,etime,comm --sort=-pcpu | head -8")
        if name == "unit_status":
            return f"SYSTEMD_COLORS=0 systemctl status --no-pager --lines=15 {q(n['unit'])}; true"
        if name == "host_net":
            return ("ip -br addr; echo '---'; ip route; echo '---'; ss -Htuln | head -40; "
                    "echo '---'; ss -s")
        if name == "nic_stats":
            return "ip -s -s link"
        if name == "wg_status":
            return "wg show all"
        if name == "vps_capture":
            return (f"timeout {n['seconds']} tcpdump -nn -q -l -c {n['count']} -i {q(n['iface'])} "
                    f"{q(_bpf(n))} 2>&1; true")
        raise CheckError(f"{name} does not run remotely")

    def _command(self, name: str, n: dict) -> str:
        """What the owner reads on the session card: the program as it will run."""
        where = CATALOG[name]["where"]
        if where in ("lan", "vps", "host"):
            host = n.get("host") or (self.home_server if where == "lan" else self.vps)
            return f"ssh {host} {self._remote(name, n)}"
        if where == "router":
            return f"router {name.removeprefix('router_')} {json.dumps(n, sort_keys=True)}"
        if where == "site":
            return f"{n['site']}'s router: {name.removeprefix('site_')}" + (
                f" {n['target']} ×{n['count']}" if name == "site_ping" else "")
        if name in ("ping",):
            return shlex.join(self._ping_argv(n["target"], n["count"]))
        if name == "mtr":
            return shlex.join(self._mtr_argv(n["target"], n["count"]))
        if name == "traceroute":
            return shlex.join(self._tr_argv(n["target"], n["mode"], n.get("port", 443)))
        if name == "link_test":
            mp, bp = self.links["main_probe"], self.links["backup_probe"]
            return "ping -c 10 " + {"main": mp, "backup": bp}.get(n["link"], f"{mp} + {bp}")
        if name == "dns_compare":
            return f"dig {n['name']} {n['type']} @{self.router_dns} @9.9.9.9 @1.1.1.1 @8.8.8.8"
        if name == "dns_trace":
            return f"dig +trace {n['name']} {n['type']}"
        if name == "http_timing":
            return f"curl -o /dev/null {self._url(n)}"
        if name == "tls_cert":
            return f"openssl s_client -connect {n['target']}:{n['port']}"
        if name == "port_check":
            return f"tcp connect {n['device']} {','.join(map(str, n['ports']))}"
        if name == "whois":
            return f"whois {n['target']}"
        if name == "public_ip":
            return "curl https://ipinfo.io/json"
        if name == "speed_test":
            return (f"curl ×{SPEED_STREAMS} {SPEED_DOWN}; curl ×{SPEED_STREAMS} "
                    f"{SPEED_UP_BYTES // 1_000_000} MB to {SPEED_UP}; ping {SPEED_PING}")
        if name == "ping_sweep":
            return f"fping -a -g {n['subnet']}"
        if name == "arping":
            return shlex.join(self._arping_argv(n))
        if name == "capture":
            return shlex.join(self._capture_argv(n))
        if name.startswith("nmap_"):
            return shlex.join([x for x in self._nmap_argv(name, n) if x not in ("-oX", "-")])
        return name

    @staticmethod
    def _url(n: dict) -> str:
        t = n["target"]
        dflt = 443 if n["mode"] == "https" else 80
        return f"{n['mode']}://{t}" + (f":{n['port']}" if n["port"] != dflt else "") + "/"

    # --- running -----------------------------------------------------------------
    async def run(self, plan: dict) -> dict:
        """{"ok", "summary", "output"}. Never raises: a check that failed says why, and a check
        that could not see says UNKNOWN rather than reading as 'nothing there'."""
        name, n = plan["check"], plan["args"]
        t0 = time.time()
        try:
            res = await asyncio.wait_for(self._run(name, plan["where"], n),
                                         timeout=CATALOG[name]["t"] + 15)
        except asyncio.TimeoutError:
            res = unknown(f"no result within {CATALOG[name]['t']}s")
        except Exception as e:
            log.exception("checks: %s failed", name)
            res = unknown(f"the check itself failed ({type(e).__name__})", str(e)[:300])
        res["secs"] = round(time.time() - t0, 1)
        res["output"] = clip(res.get("output") or "")
        return res

    async def _ssh(self, host: str, remote: str, timeout_s: float) -> tuple:
        hl = getattr(self.a, "hostlog", None)
        h = next((x for x in (getattr(hl, "hosts", None) or []) if x.ip == host), None)
        if h is None:
            return None, "", f"{host} is not a host lanowl logs in to"
        rc, out, err = await _exec(hl._ssh_argv(h, remote), timeout_s)
        return rc, out, self.a.access.heard(host, rc, err, "hostlog")

    async def _rest(self, method: str, path: str, body: Optional[dict], timeout_s: float = 25):
        """A router call in REST's terms (GET `interface`, POST `ping` {…}): the rows, or
        {"error"} — never an exception. Over the kept API connection when it is up
        (routeros.py), else REST."""
        from . import routeros
        return await routeros.shared(self.cfg).request(method, path, body, timeout_s)

    async def _run(self, name: str, where: str, n: dict) -> dict:
        T = CATALOG[name]["t"]
        if where in ("lan", "vps"):
            host = n.get("host") or (self.home_server if where == "lan" else self.vps)
            rc, out, err = await self._ssh(host, self._remote(name, n), T)
            if rc is None or rc == 255 and not out.strip():      # 255: ssh itself did not get in
                return unknown(f"could not run it on {self._who(host)}: {_last(err) or 'no answer'}")
            text = out + (("\n" + err) if err.strip() else "")
            return self._summarise(name, n, rc, text)
        if where == "router":
            return await self._run_router(name, n)
        if where == "site":
            return await self.a.sites.run_check(name, n, T)
        return await self._run_here(name, n, T)

    async def _speed_test(self) -> dict:
        """speed_test: the ping idle, then the downloads and the uploads, each with a ping
        beside it. Each direction is told on its own: one that failed is UNKNOWN, the other
        still counts."""
        async def streams(argv: list, stdin: Optional[bytes] = None) -> list:
            return await asyncio.gather(*[_exec(argv, SPEED_MAX_S + 5, stdin=stdin)
                                          for _ in range(SPEED_STREAMS)])

        curl = ["curl", "-sSf", "-o", "/dev/null", "--max-time", str(SPEED_MAX_S)]
        busy = _PING + ["-w", str(SPEED_MAX_S + 10), SPEED_PING]
        _, out, _ = await _exec(_PING + ["-c", "10", SPEED_PING], 15)
        idle, idle_line = _ping_words(out, "idle")
        (_, dping, _), downs = await _exec_while(busy, streams(curl + [
            "-w", "%{time_starttransfer} %{time_total} %{size_download} %{remote_ip}", SPEED_DOWN]))
        (_, uping, _), ups = await _exec_while(busy, streams(curl + [
            "-H", "Content-Type: application/octet-stream", "--data-binary", "@-",
            "-w", "%{time_pretransfer} %{time_total} %{size_upload} %{remote_ip}", SPEED_UP],
            bytes(SPEED_UP_BYTES)))
        down, down_line = _speed_of(downs, "download")
        up, up_line = _speed_of(ups, "upload")
        dl, dl_line = _ping_words(dping, "while downloading")
        ul, ul_line = _ping_words(uping, "while uploading")
        output = "\n".join([down_line, up_line, idle_line, dl_line, ul_line])
        if down is None and up is None:
            return {"ok": False, "summary": "UNKNOWN — " + down_line.split("UNKNOWN — ", 1)[-1],
                    "output": output}
        pings = [f"{v:.0f} ms {w}" for v, w in ((idle, "idle"), (dl, "while downloading"),
                                                 (ul, "while uploading")) if v is not None]
        summary = (f"{down:.0f} Mbit/s down" if down is not None else "download UNKNOWN") + ", " \
            + (f"{up:.0f} Mbit/s up" if up is not None else "upload UNKNOWN") \
            + ("; ping " + ", ".join(pings) if pings else "")
        on_backup = self._on_backup() if self.links.get("failover") else None
        if on_backup is not None:
            summary += f" — over the {self.links['backup' if on_backup else 'main']}"
        return {"ok": down is not None and up is not None, "summary": summary, "output": output}

    # --- from here ---------------------------------------------------------------
    # The checks that are one program and one reading of its output: name -> its argument list.
    # The others have a method of their own, _here_<name>.
    def _here_argv(self, name: str, n: dict) -> Optional[list]:
        if name == "ping":
            return self._ping_argv(n["target"], n["count"])
        if name == "mtr":
            return self._mtr_argv(n["target"], n["count"])
        if name == "traceroute":
            return self._tr_argv(n["target"], n["mode"], n.get("port", 443))
        if name == "arping":
            return self._arping_argv(n)
        if name == "capture":
            return self._capture_argv(n)
        if name == "dns_trace":
            return ["dig", "+trace", "+time=2", "+tries=1", n["name"], n["type"]]
        if name == "http_timing":
            return ["curl", "-sS", "-o", "/dev/null", "--max-time", "15", "-w",
                    "code=%{http_code} ip=%{remote_ip} dns=%{time_namelookup} connect=%{time_connect} "
                    "tls=%{time_appconnect} first_byte=%{time_starttransfer} total=%{time_total} "
                    "size=%{size_download}\n", self._url(n)]
        return None

    async def _run_here(self, name: str, n: dict, T: int) -> dict:
        argv = self._here_argv(name, n)
        if argv is not None:
            rc, out, err = await _exec(argv, T)
            return self._summarise(name, {**n, "iface": lan_iface()} if name == "capture" else n, rc, out + err)
        if name == "speed_test":
            return await self._speed_test()
        if name.startswith("nmap_"):
            return await self._here_nmap(name, n, T)
        run = getattr(self, "_here_" + name, None)
        return await run(n, T) if run is not None else unknown(f"{name} has no runner here")

    async def _here_link_test(self, n: dict, T: int) -> dict:
        L, ob = self.links, self._on_backup()
        links = [x for x in (("main", L["main_probe"]), ("backup", L["backup_probe"])) if n["link"] in (x[0], "both")]
        res = await asyncio.gather(*[_exec(self._ping_argv(ip, 10), T) for _, ip in links])
        parts, outs, ok = [], [], True
        for (ln, ip), (rc, out, err) in zip(links, res):
            outs.append(f"== {L[ln]} via {ip}\n{(out + err).strip()}")
            s = _ping_stats(out)
            if rc is None or s is None:
                parts.append(f"{ln}: UNKNOWN ({err or 'no ping output'})")
                ok = False
                continue
            bit = f"{L[ln]} ({ip}): {s['loss']:g}% loss" + (
                f", avg {s['avg']:.0f} ms" if s.get("avg") is not None else "")
            if ln == "backup" and s["loss"] >= 100 and self._standby():
                bit += f" ({self._standby()})"
            elif ln == "main" and ob and s["loss"] >= 100:
                bit += f" (the network is on the {L['backup']}: this is the outage the failover covers)"
            parts.append(bit)
        head = {True: f"on the {L['backup'].upper()} now — ", False: f"on the {L['main']} now — "}.get(ob, "")
        return {"ok": ok, "summary": head + " · ".join(parts), "output": "\n".join(outs)}

    def _resolver(self, who: str, ip: str) -> str:
        """A public resolver's name with the link it is asked over: one the router sends over one
        link only says which link that is."""
        L = self.links
        if ip == L["main_probe"]:
            return f"{who} via the {L['main']}"
        if ip == L["backup_probe"]:
            quiet = self._standby() and self._on_backup() is False
            return f"{who} via the {L['backup']}" + (" (standby: no answer expected)" if quiet else "")
        return f"{who} via the active link" if L["failover"] else who

    async def _here_dns_compare(self, n: dict, T: int) -> dict:
        servers = [("router", self.router_dns)] + [(self._resolver(who, ip), ip) for who, ip in (
            ("Quad9", "9.9.9.9"), ("Cloudflare", "1.1.1.1"), ("Google", "8.8.8.8"))]
        res = await asyncio.gather(*[_exec(self._dig_argv(ip, n["name"], n["type"]), T) for _, ip in servers])
        parts, outs, got = [], [], {}
        for (who, ip), (rc, out, err) in zip(servers, res):
            outs.append(f"== {who} @{ip}\n{(out + err).strip()}")
            d = _dig_parse(out) if rc is not None else None
            if d is None:
                parts.append(f"{who}: UNKNOWN ({_last(err or out, 60) or 'no answer'})")
                continue
            got[who] = d
            srt = sorted(d["answers"])      # round-robin order would look like a difference
            ans = (", ".join(srt[:2]) + (f" +{len(srt) - 2} more" if len(srt) > 2 else "")) or d["status"]
            parts.append(f"{who}: {ans}" + _took(d))
        return {"ok": bool(got), "summary": _dns_verdict(got) + " — " + " · ".join(parts), "output": "\n".join(outs)}

    async def _here_tls_cert(self, n: dict, T: int) -> dict:
        host, port = n["target"], n["port"]
        argv = ["openssl", "s_client", "-connect", f"{host}:{port}"]
        if not _IPV4.match(host):
            argv += ["-servername", host]
        rc, out, err = await _exec(argv, T)
        m = re.search(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", out, re.S)
        if not m:
            return {"ok": False, "summary": f"no certificate from {host}:{port} ({_last(err, 120) or 'no TLS'})",
                    "output": err[-800:]}
        rc2, x, _ = await _exec(["openssl", "x509", "-noout", "-subject", "-issuer", "-dates",
                                 "-ext", "subjectAltName"], 10, stdin=m.group(0).encode())
        v = re.search(r"Verify return code: (\d+) \(([^)]*)\)", out)
        return self._summarise("tls_cert", n, rc2, x + (f"\nverify: {v.group(1)} ({v.group(2)})" if v else ""))

    async def _here_port_check(self, n: dict, T: int) -> dict:
        async def one(port):
            t0 = time.time()
            try:
                _, w = await asyncio.wait_for(asyncio.open_connection(n["device"], port), 2.5)
            except asyncio.TimeoutError:
                return port, "filtered (no answer)", None
            except ConnectionRefusedError:
                return port, "closed", None
            except OSError as e:
                return port, f"error: {e.strerror or e}", None
            ms = round((time.time() - t0) * 1000)
            w.close()
            with contextlib.suppress(Exception):
                await w.wait_closed()
            return port, "open", ms
        res = await asyncio.gather(*[one(p) for p in n["ports"]])
        text = "\n".join(f"{p}/tcp {st}" + (f" ({ms} ms)" if ms is not None else "") for p, st, ms in res)
        if all(st.startswith("error") for _, st, _ in res):
            return unknown(f"no port could be tried ({res[0][1]})", text)
        opened = [str(p) for p, st, _ in res if st == "open"]
        return {"ok": True, "summary": (f"open: {', '.join(opened)}" if opened else "none open")
                + f" of {len(res)}", "output": text}

    async def _here_whois(self, n: dict, T: int) -> dict:
        rc, out, err = await _exec(["whois", n["target"]], T)
        uniq = list(dict.fromkeys(x.strip() for x in out.splitlines() if _WHOIS.match(x)))
        if rc is None or not uniq:
            return unknown("whois gave nothing usable" + (f" ({err.strip()[:80]})" if err.strip() else ""), out[-1500:])
        f = {k.lower(): v.strip() for k, v in (x.split(":", 1) for x in uniq)}
        org = f.get("orgname") or f.get("org-name") or f.get("descr") or f.get("netname") or "?"
        return {"ok": True, "summary": f"{org} ({f.get('country') or '?'})", "output": "\n".join(uniq[:30])}

    async def _here_public_ip(self, n: dict, T: int) -> dict:
        rc, out, err = await _exec(["curl", "-sS", "--max-time", "8", "https://ipinfo.io/json"], T)
        try:
            js = json.loads(out)
        except ValueError:
            js = None
        if not isinstance(js, dict) or not js.get("ip"):         # a rate limit answers JSON too
            return unknown((err or out).strip()[:100] or "no answer", out[:500])
        return {"ok": True, "summary": f"{js['ip']} — {js.get('org', '?')}, "
                f"{js.get('city', '?')} {js.get('country', '')}".strip(),
                "output": json.dumps({k: js.get(k) for k in ("ip", "hostname", "org", "city", "region", "country")})}

    async def _here_ping_sweep(self, n: dict, T: int) -> dict:
        rc, out, err = await _exec(["fping", "-a", "-q", "-r", "1", "-t", "400", "-g", n["subnet"]], T)
        if rc not in (0, 1, 2):             # 1, 2: some did not answer; 3, 4: it could not ask
            return unknown(_last(err) or f"fping failed (rc {rc})")
        alive = [x for x in out.split() if _IPV4.match(x)]
        net = ipaddress.ip_network(n["subnet"])
        strangers = [ip for ip in alive if not self.a.inv.get(ip)]
        silent = [d for d in self.a.inv.devices if _IPV4.match(d.ip)
                  and ipaddress.ip_address(d.ip) in net and d.ip not in alive]
        lines = [f"answer ({len(alive)}): " + ", ".join(self._who(ip) for ip in alive),
                 "not in the inventory: " + (", ".join(strangers) or "none"),
                 "inventory devices that did not answer: "
                 + (", ".join(label(d.name, d.ip) for d in silent) or "none")]
        return {"ok": True, "summary": f"{len(alive)} answer: {len(alive) - len(strangers)} known, "
                f"{len(strangers)} not in the inventory, {len(silent)} inventory devices silent",
                "output": "\n".join(lines)}

    async def _here_nmap(self, name: str, n: dict, T: int) -> dict:
        rc, out, err = await _exec(self._nmap_argv(name, n), T)
        if rc is None:
            return unknown(err)
        if name == "nmap_tls":
            return self._summarise(name, n, rc, out + err)
        ports = parse_nmap_xml(out)
        if rc != 0 or ports is None:
            return {"ok": False, "summary": f"nmap failed (rc {rc}): {_last(err) or '?'}", "output": err[-800:]}
        shown = ports if name == "nmap_services" else [x for x in ports if x["state"] == "open"]
        lines = [f"{x['port']}/{x['proto']} {x['state']} {x['service']}"
                 + (f" — {x['version']}" if x["version"] else "") for x in shown[:60]]
        what = {"nmap_ports": "of the top 100", "nmap_all_ports": "of 65535"}.get(name, "")
        if name == "nmap_services":
            summ = "; ".join(lines[:6]) or "nmap reported nothing"
        elif shown:
            summ = f"{len(shown)} open {what}: " + ", ".join(f"{x['port']} {x['service']}".strip() for x in shown[:12])
        else:
            summ = f"no open port {what}"
        return {"ok": True, "summary": summ, "output": "\n".join(lines)}

    # --- on the router -------------------------------------------------------------
    async def _run_router(self, name: str, n: dict) -> dict:
        run = getattr(self, "_" + name, None)
        return await run(n) if run is not None else unknown(f"{name} has no runner")

    async def _router_port(self, n: dict) -> dict:
        ifs = await self._rest("GET", "interface", None)
        if isinstance(ifs, dict):
            return unknown(ifs.get("error"))
        row = next((x for x in ifs if x.get("name") == n["iface"]), None)
        if row is None:
            names = ", ".join(x.get("name", "") for x in ifs
                              if x.get("type") in ("ether", "bridge", "vlan", "wg", "pppoe-out", "lte"))
            return {"ok": False, "summary": f"no interface {n['iface']!r} on the router; there are: {names}", "output": ""}

        def some(r: dict, keys: tuple) -> dict:
            return {k: r.get(k) for k in keys if r.get(k) not in (None, "")}

        async def once(path: str, body: dict) -> dict:
            got = await self._rest("POST", path, {**body, "once": ""})
            return got[0] if isinstance(got, list) and got else {}
        i = some(row, ("name", "type", "running", "disabled", "link-downs", "last-link-down-time",
                       "last-link-up-time", "rx-byte", "tx-byte", "rx-error", "tx-error", "rx-drop",
                       "tx-drop", "tx-queue-drop", "fp-rx-byte", "fp-tx-byte", "comment"))
        e = some(await once("interface/ethernet/monitor", {"numbers": n["iface"]}),
                 ("status", "rate", "full-duplex", "auto-negotiation", "link-partner-advertising",
                  "sfp-rx-power")) if row.get("type") == "ether" else {}
        t = some(await once("interface/monitor-traffic", {"interface": n["iface"]}),
                 ("rx-bits-per-second", "tx-bits-per-second", "rx-packets-per-second", "tx-packets-per-second",
                  "rx-drops-per-second", "tx-drops-per-second", "rx-errors-per-second", "tx-errors-per-second"))
        duplex = {"true": " full-duplex", "false": " HALF-duplex"}.get(str(e.get("full-duplex")), "")   # none: no link
        mb = lambda k: f"{_whole(t.get(k)) / 1e6:.1f}"                                # noqa: E731
        summ = (f"{n['iface']}: {'running' if i.get('running') == 'true' else 'NOT running'}"
                + (f", {' '.join(x for x in (e.get('status'), e.get('rate')) if x)}{duplex}" if e else "")
                + (f" · {mb('rx-bits-per-second')} Mbit/s in, {mb('tx-bits-per-second')} out" if t else "")
                + f" · {i.get('link-downs', '?')} link-downs"
                + (f" (last {i['last-link-down-time']})" if i.get("last-link-down-time") else "")
                + f" · errors rx {i.get('rx-error', 0)} tx {i.get('tx-error', 0)}")
        return {"ok": True, "summary": summ,
                "output": json.dumps({"interface": i, **({"ethernet": e} if e else {}), **({"traffic": t} if t else {})},
                                     indent=1)}

    async def _router_ping(self, n: dict) -> dict:
        return _router_rows(await self._rest("POST", "ping", {"address": n["target"], "count": str(n["count"])}),
                            _router_ping_summary)

    async def _router_arp_ping(self, n: dict) -> dict:
        rows = await self._rest("POST", "ping", {"address": n["device"], "arp-ping": "yes",
                                                 "interface": self.bridge, "count": "3"})
        return _router_rows(rows, lambda r: _router_ping_summary(r) + (
            f" — answered as MAC {r[-1].get('host')}" if r and ":" in str(r[-1].get("host")) else ""))

    async def _router_traceroute(self, n: dict) -> dict:
        def words(r):
            if not r:
                return "no hops reported"
            last = r[-1]
            addr = last.get("address") or "*"
            where = (f"reached {addr}" if addr == n["target"] else
                     f"last answer from {addr}" if addr not in ("", "*") else "the last hops did not answer")
            return f"{len(r)} hops, {where} ({last.get('loss', '?')}% loss, avg {last.get('avg') or '?'} ms)"
        rows = await self._rest("POST", "tool/traceroute", {"address": n["target"], "count": "1",
                                                             "max-hops": "20"}, timeout_s=55)
        return _router_rows(rows, words, last_section=True)

    async def _router_torch(self, n: dict) -> dict:
        rows = await self._rest("POST", "tool/torch", {
            "interface": n["iface"], "duration": f"{n['seconds']}s",
            "src-address": "0.0.0.0/0", "dst-address": "0.0.0.0/0", "ip-protocol": "any",
            "port": "any"}, timeout_s=n["seconds"] + 15)
        if isinstance(rows, dict):
            return _router_rows(rows, None)
        rows = _last_section([r for r in rows or [] if isinstance(r, dict)])     # one pass per second
        rx, tx = lambda r: _whole(r.get("rx")), lambda r: _whole(r.get("tx"))
        rows.sort(key=lambda r: tx(r) + rx(r), reverse=True)

        def end(r: dict, side: str) -> str:
            return self._who(r.get(side + "-address") or "?")
        lines = []
        for r in rows[:15]:
            sp, dp = r.get("src-port"), r.get("dst-port")
            lines.append(f"{end(r, 'src')}{':' + sp if sp else ''} ↔ {end(r, 'dst')}{':' + dp if dp else ''} "
                         f"{r.get('ip-protocol', '')} — rx {_bps(rx(r))}, tx {_bps(tx(r))}")
        summ = f"{n['iface']}: rx {_bps(sum(map(rx, rows)))}, tx {_bps(sum(map(tx, rows)))} across {len(rows)} flows"
        if rows:
            summ += f"; busiest {end(rows[0], 'src')} ↔ {end(rows[0], 'dst')} ({_bps(rx(rows[0]) + tx(rows[0]))})"
        return {"ok": True, "summary": summ, "output": "\n".join(lines)}

    async def _router_ip_scan(self, n: dict) -> dict:
        rows = await self._rest("POST", "tool/ip-scan", {
            "address-range": n["subnet"], "interface": self.bridge,
            "duration": f"{n['seconds']}s"}, timeout_s=n["seconds"] + 15)
        if isinstance(rows, dict):
            return _router_rows(rows, None)
        seen = {r["address"]: r for r in rows or []          # progressive sections repeat addresses
                if isinstance(r, dict) and _IPV4.match(str(r.get("address") or ""))}
        known = [ip for ip in seen if self.a.inv.get(ip)]
        lines = [f"{self._who(ip)} {r.get('mac-address', '')} {r.get('dns', '')}".strip()
                 for ip, r in sorted(seen.items(), key=lambda kv: ipaddress.ip_address(kv[0]))]
        return {"ok": True, "summary": f"{len(seen)} answer: {len(known)} known, "
                f"{len(seen) - len(known)} not in the inventory", "output": "\n".join(lines)}

    # --- reading outputs -------------------------------------------------------
    def _summarise(self, name: str, n: dict, rc, text: str) -> dict:
        """One line for the owner and the model, from a program's own output (_read_*, below)."""
        text = text or ""
        if rc is None:
            return unknown(text.strip()[:160] or "did not run", text)
        read = _READERS.get(name)
        if read is None:                     # the output is the answer
            first = next((ln for ln in text.splitlines() if ln.strip()), "")
            return {"ok": rc == 0, "summary": first[:140] or "(no output)", "output": text}
        got = read(n, rc, text, self._who)
        if isinstance(got, str):
            return {"ok": True, "summary": got, "output": text}
        return {**got, "output": got.get("output") or text}


# --- parsers -----------------------------------------------------------------------------
def _bpf(n: dict) -> str:
    """A capture's filter from validated slots. Our own ssh is left out unless asked for: on
    the VPS it is the session running the capture, here the host-log polling — either would
    drown what was asked."""
    f = [n["proto"]] if n.get("proto") else []
    if n.get("filter"):
        f.append(f"host {n['filter']}")
    if n.get("port"):
        f.append(f"port {n['port']}")
    if n.get("port") != 22 and n.get("proto") != "arp":
        f.append("not tcp port 22")
    return " and ".join(f)


def lan_iface(route_file: str = "/proc/net/route") -> str:
    """The interface of the default route — this host's LAN side ('ens192' on the VM). Read
    from /proc: the image has no iproute2, and with host networking /proc/net is the VM's."""
    try:
        with open(route_file) as fh:
            for line in fh.readlines()[1:]:
                f = line.split()
                if len(f) > 2 and f[1] == "00000000":
                    return f[0]
    except OSError:
        pass
    return "eth0"


def _ping_stats(text: str) -> Optional[dict]:
    m = re.search(r"(\d+) packets transmitted, (\d+) (?:packets )?received.*?([\d.]+)% packet loss", text)
    if not m:
        return None
    out = {"tx": int(m.group(1)), "rx": int(m.group(2)), "loss": float(m.group(3))}
    r = re.search(r"= ([\d.]+)/([\d.]+)/([\d.]+)", text)
    if r:
        out.update(min=float(r.group(1)), avg=float(r.group(2)), max=float(r.group(3)))
    return out


def _private(addr: str) -> bool:
    try:
        a = ipaddress.ip_address(addr.strip())
    except ValueError:
        return False                   # a CNAME, an MX host…
    return a.is_private or a.is_loopback or a.is_unspecified


def _mtr_loss(hop: list) -> float:
    try:
        return float(hop[2].rstrip("%"))
    except (IndexError, ValueError):
        return 0.0


def _dig_parse(text: str) -> Optional[dict]:
    st = re.search(r"status: (\w+)", text)
    if not st:
        return None
    ms = re.search(r"Query time: (\d+) msec", text)
    answers = []
    for ln in text.splitlines():
        if ln.startswith(";") or not ln.strip():
            continue
        parts = ln.split()
        if len(parts) >= 5 and parts[2] == "IN":
            answers.append(" ".join(parts[4:]))
    return {"status": st.group(1), "ms": int(ms.group(1)) if ms else None, "answers": answers}


def _bps(v: int) -> str:
    """Torch's rates are bits per second."""
    if v >= 1e6:
        return f"{v / 1e6:.1f} Mbit/s"
    if v >= 1e3:
        return f"{v / 1e3:.0f} kbit/s"
    return f"{v} bit/s"


def _ros_ms(v) -> Optional[float]:
    """A RouterOS duration ('28ms539us', '392us', '1s20ms') in milliseconds."""
    total, found = 0.0, False
    for num, unit in re.findall(r"([\d.]+)(ms|us|s)", str(v or "")):
        total += float(num) * {"s": 1000, "ms": 1, "us": 0.001}[unit]
        found = True
    return total if found else None


def _router_ping_summary(rows: list) -> str:
    last = rows[-1] if rows else {}
    sent, rec = last.get("sent"), last.get("received")
    if sent is None:
        return f"{len(rows)} replies"
    avg = _ros_ms(last.get("avg-rtt"))
    return (f"{rec}/{sent} answered, {last.get('packet-loss', '?')}% loss"
            + (f", avg {avg:.1f} ms" if avg is not None else ""))


def _router_rows(rows, summary, last_section: bool = False) -> dict:
    if isinstance(rows, dict):
        return unknown(rows.get("error", "no answer"))
    rows = [r for r in (rows or []) if isinstance(r, dict)]
    if last_section:
        rows = _last_section(rows)
    rows = [{k: v for k, v in r.items() if not k.startswith(".")} for r in rows]
    return {"ok": True, "summary": summary(rows),
            "output": "\n".join(json.dumps(r, separators=(",", ":")) for r in rows[:40])}


def _whole(v) -> int:
    try:
        return int(float(v or 0))
    except (TypeError, ValueError, OverflowError):
        return 0


def _last_section(rows: list) -> list:
    """RouterOS repeats its rows once per pass (".section"); the last pass is the answer."""
    return [r for r in rows if r.get(".section") == rows[-1].get(".section")]


def _took(d: dict) -> str:
    return f" ({d['ms']} ms)" if d["ms"] is not None else ""


def _dns_verdict(got: dict) -> str:
    """What several resolvers' answers say together ({who: _dig_parse}). A CDN name gets different
    addresses from different resolvers, and that is normal. What is not: one says
    NXDOMAIN/SERVFAIL or nothing while others resolve, or one hands out a private address
    (blocked, or hijacked)."""
    if not got:
        return "UNKNOWN — no server answered"
    if len({(d["status"], bool(d["answers"])) for d in got.values()}) > 1:
        return "the servers DISAGREE"
    private = [w for w, d in got.items() if any(_private(x) for x in d["answers"])]
    if private:
        return f"{', '.join(private)} returns a PRIVATE address (blocked or redirected)"
    if len({tuple(sorted(d["answers"])) for d in got.values()}) == 1:
        return "all servers agree"
    return "all resolve it, to different addresses (normal for a CDN, odd for a small site)"


_WHOIS = re.compile(r"^\s*(NetName|OrgName|org-name|Organization|descr|Country|CIDR|inetnum|NetRange|route|"
                    r"origin|OriginAS|OrgAbuseEmail|abuse-mailbox|role|person)\s*:", re.I)


# --- one program's output -> one line -----------------------------------------------------
# Each is given the check's slots, the exit code, the output and `who` (an address -> "Name
# (address)"): the summary, or a result that is not simply ok.
def _read_ping(n, rc, text, who):
    s = _ping_stats(text)
    if s is None:
        return unknown(_last(text, 120) or "no output")
    return (f"{s['rx']}/{s['tx']} answered, {s['loss']:g}% loss"
            + (f", avg {s['avg']:.1f} ms (max {s['max']:.0f})" if s.get("avg") is not None else ""))


def _read_mtr(n, rc, text, who):
    hops = [ln.split() for ln in text.splitlines() if re.match(r"^\s*\d+\.\|--", ln)]
    if not hops:
        return unknown(text.strip()[:140] or "no mtr output")
    last, t = hops[-1], n["target"]
    if _IPV4.match(t) and last[1] != t:
        # mtr stops listing where the answers stop: the path ends before the target
        return f"did NOT reach {t} — the path ends at {last[1]} (hop {len(hops)}, {last[2]} loss there)"
    lossy = [h[1] for h in hops[:-1] if _mtr_loss(h) >= 20]
    return (f"{len(hops)} hops; last {last[1]}: {last[2]} loss, avg {last[5]} ms"
            + (f"; loss starts at {lossy[0]}" if lossy and _mtr_loss(last) >= 20 else ""))


def _read_traceroute(n, rc, text, who):
    hops = [ln.split() for ln in text.splitlines() if re.match(r"^\s*\d+\s+\S", ln)]
    if not hops:
        return unknown(text.strip()[:140] or "no output")
    last = hops[-1][1]
    return f"{len(hops)} hops, " + (f"reached {last}" if last == n["target"] else
                                    f"last answer from {last}" if last != "*" else "the last hops did not answer")


def _read_dns_trace(n, rc, text, who):
    ok = rc == 0 and re.search(r"\sIN\s+" + n["type"] + r"\s", text) is not None
    return {"ok": ok, "summary": "resolved from the root down" if ok else
            "resolution did not complete — see where it stops"}


def _read_lan_dns(n, rc, text, who):
    parts = []
    for name, chunk in zip(("own resolver", "router"), text.split("---")):
        d = _dig_parse(chunk)
        parts.append(f"{name}: " + ("UNKNOWN" if d is None else (", ".join(d["answers"][:4]) or d["status"]) + _took(d)))
    return " · ".join(parts)


def _read_http_timing(n, rc, text, who):
    m = dict(re.findall(r"(\w+)=(\S+)", text))
    if "code" not in m:
        return {"ok": False, "summary": f"no answer: {text.strip()[:140]}"}
    f = lambda k: f"{float(m.get(k, 0)) * 1000:.0f}"                              # noqa: E731
    return {"ok": m["code"] != "000", "summary": (
        f"HTTP {m['code']} from {m.get('ip', '?')} in {f('total')} ms (DNS {f('dns')}, "
        f"connect {f('connect')}, TLS {f('tls')}, first byte {f('first_byte')})")}


def _read_tls_cert(n, rc, text, who):
    end = re.search(r"notAfter=(.+)", text)
    days = ""
    if end:
        with contextlib.suppress(ValueError):
            t = calendar.timegm(time.strptime(" ".join(end.group(1).split()), "%b %d %H:%M:%S %Y GMT"))
            left = t - time.time()
            days = f" ({int(left // 86400)} days left)" if left > 0 else " (EXPIRED)"
    iss = re.search(r"issuer=\s*(.+)", text)
    ver = re.search(r"verify: (\d+) \(([^)]*)\)", text)
    return {"ok": rc == 0, "summary": (f"expires {end.group(1).strip() if end else '?'}{days}"
                                       f" · issuer {(iss.group(1).strip() if iss else '?')[:60]}"
                                       f" · verify: {ver.group(2) if ver else '?'}")}


def _read_neighbors(n, rc, text, who):
    rows, by = [ln.split() for ln in text.splitlines() if ln.strip()], {}
    for r in rows:
        by.setdefault(r[-1], []).append(r[0])
    failed = by.get("FAILED", []) + by.get("INCOMPLETE", [])
    return {"ok": True, "summary": ", ".join(f"{len(v)} {k}" for k, v in sorted(by.items()))
            + (f" — not answering ARP: {', '.join(who(x) for x in failed[:8])}" if failed else ""),
            "output": "\n".join(f"{who(r[0])} {' '.join(r[1:])}" for r in rows)}


def _read_host_health(n, rc, text, who):
    load = re.search(r"load average: ([\d.]+), ([\d.]+), ([\d.]+)", text)
    mem = re.search(r"Mem:\s+(\d+)\s+(\d+)\s+\d+\s+\d+\s+\d+\s+(\d+)", text)
    disks = [(int(m.group(1)), m.group(2)) for m in re.finditer(r"\s(\d+)%\s+(/\S*)", text)]
    if not load and not mem and not disks:
        return unknown(_last(text) or "no output")
    out = [f"load {'/'.join(load.groups())}" if load else "load ?"]
    if mem:
        out.append(f"memory {int(mem.group(2)) * 100 // max(1, int(mem.group(1)))}% used ({mem.group(3)} MB available)")
    if disks:
        full, where = max(disks)
        out.append(f"fullest disk {where} {full}%")
    parts = text.split("---")
    if len(parts) < 4:
        out.append("failed units UNKNOWN")
    else:
        failed = [ln.replace("●", " ").split()[0] for ln in parts[3].splitlines() if ln.replace("●", " ").strip()]
        out.append(f"{len(failed)} failed unit{'s' if len(failed) != 1 else ''}"
                   + (f": {', '.join(failed[:4])}" if failed else ""))
    return " · ".join(out)


def _read_unit(n, rc, text, who):
    act = re.search(r"Active:\s*(.+)", text)
    return {"ok": bool(act), "summary": f"{n['unit']}: " + (
        act.group(1).strip() if act else (text.strip().splitlines() or ["no status"])[0])[:120]}


def _read_nic(n, rc, text, who):
    bad, cur, lines = [], None, text.splitlines()
    for ln, vals in zip(lines, lines[1:] + [""]):
        m = re.match(r"^\d+:\s+([^:@]+)", ln)
        if m:
            cur = m.group(1)
        m = re.match(r"^\s+(RX|TX):\s+(.*errors.*)", ln)         # not "RX errors:", the same ones in detail
        if m:
            kv = dict(zip(m.group(2).split(), vals.split()))
            bad += [f"{cur} {m.group(1)} {k} {kv[k]}" for k in ("errors", "dropped", "missed", "carrier", "collsns")
                    if kv.get(k, "0") != "0"]
    if cur is None:
        return unknown(_last(text) or "no output")
    return "counters not at zero: " + "; ".join(bad[:6]) if bad else "no errors or drops on any interface"


def _read_wg(n, rc, text, who):
    out, peers, recent = [], 0, 0
    for ln in text.splitlines():
        if re.search(r"private key|preshared key", ln):
            continue                     # shown as (hidden) anyway; never pass them on
        ln = re.sub(r"([A-Za-z0-9+/]{8})[A-Za-z0-9+/]{35}=", r"\1…", ln)
        peers += ln.startswith("peer:")
        m = re.search(r"latest handshake: (.+)", ln)
        recent += bool(m) and not re.search(r"hour|day|week|([3-9]|\d\d) minutes", m.group(1))
        out.append(ln)
    shown = "\n".join(out).strip() or "(nothing to show)"      # never the raw text: see above
    if rc != 0 and not peers:
        return unknown(_last("\n".join(out)) or f"wg failed (rc {rc})", shown)
    return {"ok": peers > 0, "summary": f"{peers} peers, {recent} with a handshake in the last "
            "~3 minutes (a quiet peer re-handshakes only when it has traffic)", "output": shown}


def _read_arping(n, rc, text, who):
    macs = sorted(set(re.findall(r"\[([0-9A-Fa-f:]{17})\]", text)))
    got, name = len(re.findall(r"reply from", text, re.I)), who(n["device"])
    if got:
        return (f"{name} answers ARP: {got}/{n['count']} replies"
                + (f" from {', '.join(macs)}" if macs else "")
                + (" — MORE THAN ONE MAC: an address conflict" if len(macs) > 1 else ""))
    if not re.search(r"\b(?:sent|received|transmitted)\b", text, re.I):      # its own count: it did ask
        return unknown(_last(text) or f"arping failed (rc {rc})")
    return (f"{name}: no ARP reply to {n['count']} requests — not on "
            "the wire (off, asleep deeper than ARP, or on another segment)")


def _read_capture(n, rc, text, who):
    pk = [ln for ln in text.splitlines() if re.match(r"^\d\d:\d\d:\d\d", ln)]
    got = re.search(r"(\d+) packets? captured", text)
    if not pk and not got:
        # tcpdump always counts what it saw: without the count it refused (no permission, no such
        # interface) — that is not "quiet"
        return unknown(f"tcpdump did not run: {_last(text) or f'exit {rc}'}")
    return f"{got.group(1) if got else len(pk)} packets captured on {n['iface']} in ≤{n['seconds']}s"


def _read_nmap_tls(n, rc, text, who):
    bits = [f"{p} {st}" for p, st in re.findall(r"^(\d+)/tcp\s+(\S+)", text, re.M)]
    for rx, words, cut in ((r"Subject: ([^\n]+)", "certificate", 60), (r"Not valid after:\s*(\S+)", "valid until", 10),
                           (r"least strength: (\S+)", "weakest cipher grade", 20)):
        m = re.search(rx, text)
        if m:
            bits.append(f"{words} {m.group(1).strip()[:cut]}")
    return {"ok": rc == 0, "summary": " · ".join(bits) or "nmap reported nothing"}


def _read_host_net(n, rc, text, who):
    sec = [[ln.split() for ln in x.splitlines() if ln.strip()] for x in text.split("---")]
    up = [f"{x[0]} {x[2].split('/')[0]}" for x in sec[0] if len(x) > 2 and x[0] != "lo"]
    est = re.search(r"TCP:\s+\d+ \(estab (\d+)", text)
    return {"ok": bool(sec[0]), "summary": ("addresses: " + ", ".join(up[:6]) if up else "no addresses")
            + f" · {len(sec[2]) if len(sec) > 2 else '?'} listening sockets"
            + (f" · {est.group(1)} TCP connections established" if est else "")}


_READERS = {
    **dict.fromkeys(("ping", "lan_ping", "outside_ping"), _read_ping),
    **dict.fromkeys(("mtr", "lan_mtr", "outside_mtr"), _read_mtr),
    **dict.fromkeys(("traceroute", "lan_traceroute", "outside_traceroute"), _read_traceroute),
    **dict.fromkeys(("capture", "vps_capture"), _read_capture),
    "dns_trace": _read_dns_trace, "lan_dns": _read_lan_dns, "http_timing": _read_http_timing,
    "tls_cert": _read_tls_cert, "lan_neighbors": _read_neighbors, "host_health": _read_host_health,
    "unit_status": _read_unit, "nic_stats": _read_nic, "wg_status": _read_wg, "arping": _read_arping,
    "nmap_tls": _read_nmap_tls, "host_net": _read_host_net,
}
