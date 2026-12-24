"""The networks lanowl looks after, as SITES: the main one, a VPN hub, remote ones.

A device list that is one flat list counts a remote office's router with the main site's
lamps. So `sites.list` in config.yaml names each network, and:

  - a device's site is where its address falls (`nets`: the most specific network holding
    it, so a site can sit inside the main one's); the main site ("home") is the default;
  - a remote site with a router lanowl can log into (OpenWrt or MikroTik, through the VPN
    hub's tunnels; its login in secrets.yaml) has its DHCP read every `dhcp_every_min`: what
    is on that network, named — shown on the dashboard, and the owner picks what to WATCH (by
    default only the remote routers themselves are watched). A watched device is probed with
    ping from then on, behind its site's router (`depends_on`), at the site's criticality;
    it follows its MAC when DHCP moves it;
  - the SAME for every site, the main one included: its DHCP devices that nobody watches are
    listed under it with two buttons — Watch (ping it from now on) and Known (it belongs
    there: no longer counted as unknown). The main site's leases come from the router's API
    (discovery.py); Known replaces editing `discovery.ignore_macs` by hand, which still works;
  - checks FROM a site's router (checks.py): a ping, its DHCP, a speed test of its
    internet — the last only when the owner asks, it is their bandwidth. A 10 MB file over
    plain HTTP (an old OpenWrt/LEDE may have no TLS); timed on the router itself, to 10 ms
    on OpenWrt, to the second on RouterOS 6 (all its /tool fetch reports).

And the devices with a FIXED address, that no DHCP lists:
  - continuously, for free: each router's ARP table — a MAC on one of the site's networks
    that holds no lease — read with the DHCP (the main site every 5 minutes, the others
    every `dhcp_every_min`);
  - monthly, the silent ones: each network asked "who is there" from its own router —
    RouterOS's ip-scan, or on OpenWrt a ping sweep then its ARP table — never a port. On
    `scan.day` at `scan.at`, and "Scan now".
They are listed with the DHCP ones, marked "fixed address", with the same Known and Watch.
Every device ever seen is remembered per site, for good (`seen` in the state store): new means
never seen there before; what was already there the first time a site (or a way of looking)
is read is "-before", not new.

Nothing here writes to a router: `cat`, `print`, `ping`, `ip-scan`, and a download to nowhere
(`wget -O /dev/null`, `/tool fetch keep-result=no`).
"""
from __future__ import annotations

import asyncio
import ipaddress
import logging
import re
import shlex
import time
from typing import Optional

from .discovery import guest_nets, held, ignored_in_config, in_nets
from .model import Device, best_site, on_main_side, router_lan
from .netfacts import pairs, split_head
from .oui import vendor
from .reviews import hhmm, month_day, today_at

log = logging.getLogger("lanowl.sites")

RECORD = "sites"
HOUSE = "home"
SPEED_URL = "http://speedtest.tele2.net/10MB.zip"      # plain HTTP: an old OpenWrt/LEDE may have no TLS
SPEED_BYTES = 10 * 1024 * 1024
_MAC = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")
_PAIR = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5})\b")
_NOMAC = "00:00:00:00:00:00"
HERE_S = 600            # heard from in the last this many seconds: "here now"
ROS_LIVE = ("reachable", "delay", "probe")     # a RouterOS ARP entry the router just heard from


def _fields(line: str) -> dict:
    """A line of a RouterOS lease or ARP list (`print terse`) as {key: value}. Two of its texts can
    hold anything, "address=…" included: the comment, which comes first and ends at the real
    " address=", and the name the device gave itself, which comes last. So neither is read as a
    field, and of a key written twice the first one counts."""
    head = split_head(line)
    rest = head[2] if head else line
    out = {}
    if rest.startswith("comment="):
        said, _, rest = rest[8:].partition(" address=")
        out["comment"], rest = said.strip(), "address=" + rest
    rest, _, name = (" " + rest).partition(" host-name=")
    for k, v in pairs(rest) + pairs("host-name=" + name)[:1]:
        out.setdefault(k, v.strip('"'))
    return out


def ros_secs(text) -> Optional[float]:
    """A RouterOS duration ("2h24m49s", "1w2d", "00:05:10") in seconds; None: none ("never")."""
    t = str(text or "").strip()
    m = re.fullmatch(r"(?:(\d+)w)?(?:(\d+)d)?(?:(\d+)h)?(?:(\d+)m(?!s))?(?:(\d+)s)?(?:(\d+)ms)?", t)
    if t and m and any(m.groups()):
        w, d, h, mi, s, ms = (int(x or 0) for x in m.groups())
        return w * 604800 + d * 86400 + h * 3600 + mi * 60 + s + ms / 1000
    m = re.fullmatch(r"(?:(\d+)d)?\s*(\d+):(\d\d):(\d\d)", t)
    if m:
        return int(m.group(1) or 0) * 86400 + int(m.group(2)) * 3600 + int(m.group(3)) * 60 + int(m.group(4))
    return None


def parse_openwrt_leases(text: str) -> list:
    """/tmp/dhcp.leases: 'expiry mac ip name clientid' per line ('*' = no name)."""
    out = []
    for ln in (text or "").splitlines():
        p = ln.split()
        if len(p) >= 4 and _MAC.match(p[1].lower()):
            out.append({"mac": p[1].lower(), "ip": p[2], "name": "" if p[3] == "*" else p[3],
                        "expires": int(p[0]) if p[0].isdigit() else None})
    return out


def parse_proc_arp(text: str) -> list:
    """/proc/net/arp (OpenWrt): 'IP HW-type Flags HW-address Mask Device'; flags 0x0 =
    incomplete."""
    out = []
    for ln in (text or "").splitlines():
        p = ln.split()
        if len(p) >= 6 and _MAC.match(p[3].lower()) and p[3] != _NOMAC and p[2] != "0x0":
            out.append({"ip": p[0], "mac": p[3].lower(), "iface": p[5]})
    return out


def parse_ip_neigh(text: str) -> list:
    """`ip -s neigh show` (OpenWrt): 'IP dev IFACE lladdr MAC [router] [used A/B/C probes N]
    STATE'; no MAC = gone. B is how many seconds ago the router last heard from it — its
    `ago`; without it, REACHABLE/DELAY/PROBE are now. `stale`: not heard from in HERE_S, or
    STALE with no time (/proc/net/arp shows that the same as a device answering now). A STALE
    entry heard 30 s ago is not stale: the kernel marks it so after ~30 s of quiet."""
    out = []
    for ln in (text or "").splitlines():
        p = ln.split()
        if not (len(p) >= 6 and p[1] == "dev" and p[3] == "lladdr" and "." in p[0] and _MAC.match(p[4].lower())
                and p[4].lower() != _NOMAC and p[-1] not in ("FAILED", "INCOMPLETE")):
            continue
        used = re.search(r"\bused \d+/(\d+)/\d+", ln)
        ago = float(used.group(1)) if used else 0.0 if p[-1] in ("REACHABLE", "DELAY", "PROBE") else None
        stale = ago > HERE_S if ago is not None else p[-1] == "STALE"
        out.append({"ip": p[0], "mac": p[4].lower(), "iface": p[2],
                    **({"ago": ago} if ago is not None else {}), **({"stale": True} if stale else {})})
    return out


def parse_routeros_arp(text: str) -> list:
    """`/ip arp print terse`: key=value per line. A failed entry is gone, MAC or not (RouterOS
    7 keeps the MAC of a device that stopped answering); `status=stale`: not heard from lately."""
    out = []
    for ln in (text or "").splitlines():
        f = _fields(ln)
        mac, ip, st = f.get("mac-address", "").lower(), f.get("address", ""), f.get("status", "")
        if mac and ip and _MAC.match(mac) and mac != _NOMAC and st not in ("failed", "incomplete"):
            out.append({"ip": ip, "mac": mac, "iface": f.get("interface", ""),
                        **({"ago": 0.0} if st in ROS_LIVE else {}), **({"stale": True} if st == "stale" else {})})
    return out


def read_own_arp() -> Optional[list]:
    """This machine's own ARP table (lanowl's host: host networking shows the host's), or None
    where there is none to read (not Linux)."""
    try:
        with open("/proc/net/arp", encoding="ascii") as f:
            return parse_proc_arp(f.read())
    except OSError:
        return None


def parse_pairs(text: str) -> list:
    """Address and MAC side by side, however a RouterOS tool lays its table out (ip-scan)."""
    out = []
    for ip, mac in _PAIR.findall(text or ""):
        if mac.lower() != _NOMAC:
            out.append({"ip": ip, "mac": mac.lower()})
    return out


def heard_map(now: float, *tables) -> dict:
    """{mac (lower): when the router last heard from it}, from the rows that say (`ago`)."""
    out: dict = {}
    for rows in tables:
        for r in rows or []:
            if r.get("ago") is not None:
                m = str(r.get("mac") or "").lower()
                out[m] = max(out.get(m, 0.0), now - float(r["ago"]))
    return out


def here_now(heard, now: float) -> bool:
    return bool(heard) and now - heard <= HERE_S


def _in(ip: str, nets: list) -> bool:
    try:
        a = ipaddress.ip_address(str(ip))
    except ValueError:
        return False
    return any(a in n for n in nets)


def parse_routeros_leases(text: str) -> list:
    """`/ip dhcp-server lease print terse`: one lease per line, key=value; `last-seen`: how
    long ago the DHCP server last heard from it (its `ago`)."""
    out = []
    for ln in (text or "").splitlines():
        f = _fields(ln)
        ip, mac = held(f)
        mac = mac.lower()
        if not (mac and ip and _MAC.match(mac)):
            continue
        ago = ros_secs(f.get("last-seen"))
        out.append({"mac": mac, "ip": ip, "name": f.get("host-name") or f.get("comment", ""),
                    "status": f.get("status", ""), **({"ago": ago} if ago is not None else {})})
    return out


def ip_in_watch(rec: dict, ip: str) -> bool:
    return str(ip) in (rec.get("watch") or {})


class Sites:
    def __init__(self, lanowl):
        self.a = lanowl
        c = lanowl.cfg.get("sites") or {}
        self.every_s = float(c.get("dhcp_every_min", 30)) * 60
        self.sites = []
        for s in c.get("list") or []:
            if not isinstance(s, dict) or not s.get("key"):
                log.warning("sites: an entry without a key — left out")
                continue
            nets = s.get("nets") or []
            try:
                nets = [ipaddress.ip_network(str(n), strict=False)
                        for n in (nets if isinstance(nets, (list, tuple)) else [nets])]
            except ValueError:
                log.warning("sites: bad network in %s — left out", s.get("key"))
                continue
            router = str(s.get("router") or "")
            dev = lanowl.inv.get(router) if router else None
            # the router's kind, from the inventory unless the site names it (kinds.py)
            kind = str(s.get("kind") or "") or {"mikrotik": "routeros", "openwrt": "openwrt"}.get(
                str(dev.attrs.get("kind") or "") if dev is not None else "", "")
            self.sites.append({"key": str(s["key"]), "name": str(s.get("name") or s["key"]),
                               "nets": nets, "router": router,
                               "kind": kind,
                               "criticality": str(s.get("criticality")
                                                  or ("low" if s["key"] == HOUSE else "info"))})
        if not any(s["key"] == HOUSE for s in self.sites):
            self.sites.insert(0, {"key": HOUSE, "name": "Home", "nets": [], "router": "",
                                  "kind": "", "criticality": "low"})
        self._task: Optional[asyncio.Task] = None
        # the monthly scan: the same day as the vulnerability scan (updates.py)
        sc = c.get("scan") or {}
        self.scan_on = bool(sc.get("enabled", True))
        self.scan_day = int(sc.get("day") or ((lanowl.cfg.get("updates") or {}).get("scan") or {}).get("day") or 1)
        self.scan_at = hhmm(sc.get("at"), "05:00")
        self.scan_secs = int(sc.get("seconds") or 30)
        self._scan_task: Optional[asyncio.Task] = None
        self.new_window_s = float((lanowl.cfg.get("discovery") or {}).get("new_window_h", 24)) * 3600
        try:
            self.rec = lanowl.state.load_record(RECORD) or {}
        except Exception:
            log.warning("sites: record unreadable, starting empty", exc_info=True)
            self.rec = {}
        # guests: the devices only ever seen on a guest network; crossed: when one came off it
        # heard_from: since when each site's rows say when they were heard (sites.heard)
        for k in ("leases", "watch", "known", "scan", "baselines", "heard_from", "guests", "crossed"):
            self.rec.setdefault(k, {})
        self.restore()

    def _save(self):
        if not self.a._persist_alerts:
            return
        try:
            self.a.state.save_record(RECORD, self.rec)
        except Exception as e:
            log.warning("sites: record not saved: %s", e)

    # --- where is it -------------------------------------------------------------------------
    def of(self, ip: str) -> str:
        """The most specific network holding the address wins (model.best_site)."""
        try:
            a = ipaddress.ip_address(str(ip))
        except ValueError:
            return HOUSE
        return best_site(a, ((s["key"], n) for s in self.sites for n in s["nets"]), HOUSE)

    def offer(self, ip: str) -> bool:
        """A router of the inventory (mikrotik, openwrt) that could be a site of its own: not
        on the main network (model.on_main_side), not a site's router already. The device page offers "Make it a site"."""
        dev = self.a.inv.get(ip) if ip else None
        if dev is None or str(dev.attrs.get("kind") or "") not in ("mikrotik", "openwrt"):
            return False
        return not on_main_side(self.a.cfg, ip) and not any(s["router"] == ip for s in self.sites)

    def get(self, key: str) -> Optional[dict]:
        return next((s for s in self.sites if s["key"] == key), None)

    def _device_at(self, site: str, ip: str) -> Optional[Device]:
        """The device of the inventory a row of this site's stands for. An address on a network that is
        not routed here may be another device's at home."""
        s = self.get(site)
        return None if s is not None and s["nets"] and not self.routed(s, ip) and site != HOUSE else self.a.inv.get(ip)

    @staticmethod
    def routed(s: dict, ip: str) -> bool:
        """Is `ip` on one of the site's networks as configured — the ones routed here?"""
        try:
            a = ipaddress.ip_address(str(ip))
        except ValueError:
            return False
        return any(a in n for n in s["nets"])

    # --- a device's MAC, for its settings ------------------------------------------------------
    async def find_mac(self, ip: str, ping=None, own_arp=None) -> dict:
        """The MAC the network gives `ip` now, for the device form's MAC field: {mac, from}, or
        {said}: where it was looked for. In order: lanowl's own machine — one ping, then its own
        ARP table: any router, for a device on lanowl's own network (a routed address is never
        in it, so nothing else is taken for it); then the router of the address's site — the
        main router (MikroTik, over its API), or a site's router lanowl logs into (MikroTik,
        OpenWrt: ssh) — its ARP table, then its DHCP list."""
        from . import discovery, probes
        try:
            await (ping or probes.ping)(ip, timeout_ms=1000, count=1)
        except Exception:
            pass
        own = (own_arp or read_own_arp)()
        hit = next((r for r in own or [] if r["ip"] == ip), None)
        if hit:
            return {"mac": hit["mac"].upper(), "from": "lanowl's own network"}
        said = ["lanowl's machine has no ARP table to read" if own is None
                else "not on lanowl's own network, or it did not answer a ping"]
        key = self.of(ip)
        s = self.get(key)
        if key == HOUSE:
            arp = await discovery.fetch_arp(self.a.cfg)
            if arp is None:
                said.append("the router could not be read (lanowl reads a MikroTik's lists, with its login)")
            else:
                for x in arp:
                    mac = str(x.get("mac-address") or "").lower()
                    if (str(x.get("address") or "") == ip and _MAC.match(mac) and mac != _NOMAC
                            and str(x.get("status") or "") not in ("failed", "incomplete")):
                        return {"mac": mac.upper(), "from": "the router's ARP table"}
                for x in await discovery.fetch_leases(self.a.cfg) or []:
                    if ip in (held(x)[0], str(x.get("address") or "")):
                        mac = held(x)[1].lower()
                        if _MAC.match(mac):
                            return {"mac": mac.upper(), "from": "the router's DHCP list"}
                said.append("the router's lists do not have it")
        elif s is not None and s in self.remote():
            for r in await self.arp(s) or []:
                if r["ip"] == ip:
                    return {"mac": r["mac"].upper(), "from": f"{s['name']}'s router (its ARP table)"}
            leases, err = await self.leases(s)
            for r in leases or []:
                if r["ip"] == ip:
                    return {"mac": r["mac"].upper(), "from": f"{s['name']}'s router (its DHCP list)"}
            said.append(f"{s['name']}'s router does not have it" + (f" ({err})" if err else ""))
        else:
            said.append(f"{(s or {}).get('name') or 'its site'} has no router lanowl reads")
        return {"said": "; ".join(said)}

    def remote(self) -> list:
        """The sites with a router lanowl logs into (their DHCP, their checks)."""
        return [s for s in self.sites if s["router"] and s["kind"] in ("openwrt", "routeros")]

    def nets(self) -> list:
        return [n for s in self.sites for n in s["nets"]]

    # --- every device ever seen, per site ---------------------------------------------------
    def remember(self, site: str, rows: list, how: str, now: float, scope: str = "") -> list:
        """Into the site's record of every device ever seen; the ones never seen there before.
        The first time a site is looked at a way (its DHCP, its ARP table, the scan) finds what
        was already there: kept as "<how>-before", and not new — the first fixed-address read
        of the main site must not call its switches new. `scope`: what was looked at (the
        networks an ARP read keeps): looking at other networks is a first look again."""
        key = f"{site}:{how}" + (f"@{scope}" if scope else "")
        before = self.first_look(site, how, scope)
        new = self.a.state.mark_seen([{**r, "how": how + ("-before" if before else "")} for r in rows],
                                     now, site)
        if before:
            self.rec["baselines"][key] = now
            self._save()
            return []
        return new + self._from_guest(site, rows, new, now)

    def _from_guest(self, site: str, rows: list, new: list, now: float) -> list:
        """The rows now on the site's main network of devices only ever seen on its guest one: a
        guest's arrival is not told (new_to_tell), so the day it comes off the guest network is."""
        only, key = self.rec["guests"], lambda r: f"{site}:{str(r['mac']).upper()}"
        joined = {key(r): now for r in new if self.is_guest(site, str(r.get("ip") or ""))}
        off = {key(r): r for r in rows if r.get("mac") and key(r) in only and r.get("ip")
               and not self.is_guest(site, str(r["ip"]))}
        if not joined and not off:
            return []
        only.update(joined)
        for k in off:
            only.pop(k)
        told = {k: r for k, r in off.items() if str(r["mac"]).lower() not in self.rec["known"]}
        self.rec["crossed"] = {**{k: t for k, t in self.rec["crossed"].items() if now - t <= self.new_window_s},
                               **dict.fromkeys(told, now)}
        self._save()
        return list(told.values())

    def first_look(self, site: str, how: str, scope: str = "") -> bool:
        """Has this site never been looked at this way? (Its DHCP counts as looked at when the
        record already holds devices from it.)"""
        if f"{site}:{how}" + (f"@{scope}" if scope else "") in self.rec["baselines"]:
            return False
        return not (how == "dhcp" and self.a.state.seen_count(site) > 0)

    def info(self, site: str, macs) -> dict:
        """{mac (lower): {first_seen, new}} from the site's record."""
        now = time.time()
        out = {}
        rows = {r["mac"]: r for r in self.a.state.seen_all(site)} if macs else {}
        for m in macs:
            r = rows.get(str(m).upper())
            if r:
                before = str(r.get("how") or "").endswith("-before")
                # off the guest network for the first time: new to the main one from then
                moved = self.rec["crossed"].get(f"{site}:{str(m).upper()}") or 0
                if now - moved <= self.new_window_s:
                    r, before = {**r, "first_seen": moved}, False
                out[str(m).lower()] = {"first_seen": r["first_seen"], "before": before, "heard": r.get("heard"),
                                       "new": now - r["first_seen"] <= self.new_window_s and not before}
        return out

    def is_guest(self, key: str, ip: str) -> bool:
        """Is `ip` on a guest network of that site? One list for every site (`discovery.guest_nets`);
        a remote site that lists the same range among its own `nets` uses it for its own devices."""
        if not in_nets(ip, guest_nets(self.a.cfg)):
            return False
        s = self.get(key)
        return key == HOUSE or s is None or not self.routed(s, ip)

    def new_to_tell(self, findings: Optional[list] = None) -> list:
        """The new devices the audit is told of: not a guest network's (a visitor's phone is what it
        is for), unless a log check calls something a problem and names the device."""
        said = " ".join(f"{f.get('summary') or ''} {f.get('detail') or ''}" for f in findings or [] if f.get("problem")).lower()

        def named(x: dict) -> bool:
            ip, mac = str(x.get("ip") or ""), str(x.get("mac") or "").lower()
            return bool(ip and re.search(rf"(?<![\d.]){re.escape(ip)}(?!\d|\.\d)", said)
                        or mac and re.search(rf"(?<![0-9a-f]){re.escape(mac)}(?![0-9a-f]|:[0-9a-f]{{2}})", said))
        return [x for x in self.recent_new() if not x.get("guest") or named(x)]

    def recent_new(self) -> list:
        """Every site's devices never seen there before, first seen in the last day — for the
        audit (NEW_DEVICES) and its one message. Newest first."""
        out = [{**x, "site": HOUSE, "site_name": self.get(HOUSE)["name"]}
               for x in (getattr(self.a, "_discovery", None) or {}).get("recent_new") or []]
        for s in self.remote():
            for r in self.rows(s["key"])[0]:
                if r.get("new") and not r.get("known"):
                    out.append({"ip": r["ip"], "mac": r["mac"].upper(), "host": r.get("name") or "",
                                "vendor": r.get("vendor") or "", "first_seen": r.get("first_seen"),
                                **({"guest": True} if r.get("guest") else {}),
                                **({"heard": r["heard"]} if r.get("heard") else {}),
                                "how": r.get("how") or "dhcp", "site": s["key"], "site_name": s["name"],
                                **({"stale": True} if r.get("stale") else {}),
                                **({"not_routed_here": True} if s["nets"] and not self.routed(s, r["ip"]) else {})})
        return sorted(out, key=lambda x: -(x.get("first_seen") or 0))

    # --- their DHCP --------------------------------------------------------------------------
    def tick(self, now: Optional[float] = None):
        """From the sweep: read the remote sites' DHCP when due; the monthly scan when due.
        Never awaited."""
        now = now or time.time()
        if self.scan_due(now):
            self.start_scan("monthly")
        if not self.remote() or (self._task is not None and not self._task.done()):
            return
        if now - float(self.rec.get("read") or 0) < self.every_s:
            return
        self.rec["read"] = now
        self._task = asyncio.ensure_future(self.read_all())

    async def read_all(self):
        for s in self.remote():
            try:
                leases, err = await self.leases(s)
            except Exception as e:
                leases, err = None, f"{type(e).__name__}: {e}"
            try:
                arp = await self.arp(s)
            except Exception as e:
                log.info("sites: %s's ARP table not read: %s", s["name"], e)
                arp = None
            prev = self.rec["leases"].get(s["key"]) or {}
            rows = leases if leases is not None else prev.get("rows") or []
            leased = {r["mac"] for r in rows}
            now = time.time()
            heard = heard_map(now, arp, leases)      # when the router last heard from each
            static = ([{"ip": x["ip"], "mac": x["mac"], "how": "arp", **({"stale": True} if x.get("stale") else {}),
                        **({"heard": heard[x["mac"]]} if x["mac"] in heard else {})}
                       for x in arp if x["mac"] not in leased and _in(x["ip"], self._lan(s))]
                      if arp is not None else prev.get("static") or [])
            self.rec["leases"][s["key"]] = {"ts": now, "error": err, "rows": rows, "static": static}
            if leases is not None or arp is not None:
                self.listening(s["key"], now)
            if leases:
                self._follow(s, leases)
                new = self.remember(s["key"], [{"ip": r["ip"], "mac": r["mac"], "host": r.get("name") or "",
                                                **({"heard": heard[r["mac"]]} if r["mac"] in heard else {})}
                                               for r in leases if r.get("status") in (None, "", "bound")],
                                    "dhcp", now)
                if any(not self.is_guest(s["key"], r["ip"]) for r in new):
                    getattr(self.a, "new_device_seen", lambda t: None)(now)   # the owl looks in minutes, as on the main site
            if arp is not None:
                if any(not self.is_guest(s["key"], r["ip"]) for r in self.remember(s["key"], static, "arp", now)):
                    getattr(self.a, "new_device_seen", lambda t: None)(now)
        self._save()

    def listening(self, key: str, now: float):
        """The first read whose rows say when each device was heard: before it, "not heard
        from" means nothing."""
        self.rec["heard_from"].setdefault(key, now)

    def _lan(self, s: dict) -> list:
        """The site's own networks, where ARP means something: not a tunnel's /32. The main
        site with none of its own (a new install): its router's /24, so the fixed addresses
        there are found from the first read, not only once Settings → Sites names it."""
        own = [n for n in s["nets"] if n.prefixlen < 32]
        if own or s["key"] != HOUSE:
            return own
        return router_lan(self.a.cfg)

    async def arp(self, s: dict) -> Optional[list]:
        if s["kind"] == "openwrt":
            # `ip -s neigh` says when the router last heard from each; /proc/net/arp where
            # there is no `ip`
            rc, out, err = await self.a.access.ssh(s["router"], "ip -s neigh show 2>/dev/null || cat /proc/net/arp",
                                                   timeout_s=25)
            return (parse_ip_neigh(out) or parse_proc_arp(out)) if rc == 0 else None
        rc, out, err = await self.a.access.ssh(s["router"], "/ip arp print terse without-paging",
                                               user_suffix="+ct", timeout_s=30)
        return parse_routeros_arp(out) if rc == 0 else None

    # --- the monthly scan: who is there, fixed addresses included --------------------------------
    @property
    def scanning(self) -> bool:
        return self._scan_task is not None and not self._scan_task.done()

    def scan_due(self, now: float) -> bool:
        if not self.scan_on or self.scanning or not month_day(self.scan_day, now):
            return False
        at = today_at(self.scan_at, now)
        return now >= at and float(self.rec["scan"].get("last") or 0) < at

    def start_scan(self, why: str) -> dict:
        if self.scanning:
            return {"ok": False, "error": "a scan is already running"}
        self.rec["scan"]["last"] = time.time()
        self._save()
        self._scan_task = asyncio.ensure_future(self._scan_all(why))
        return {"ok": True}

    async def _scan_all(self, why: str):
        t0 = time.time()
        for s in [self.get(HOUSE)] + self.remote():
            try:
                found, errs = await (self._scan_house(s) if s["key"] == HOUSE else self._scan_remote(s))
            except Exception as e:
                log.warning("sites: scan of %s failed", s["name"], exc_info=True)
                found, errs = None, [f"{type(e).__name__}: {e}"]
            prev = self.rec["scan"].get(s["key"]) or {}
            now = time.time()
            self.rec["scan"][s["key"]] = {"ts": now, "why": why, "error": "; ".join(errs),
                                          "rows": found if found is not None else prev.get("rows") or []}
            if found:
                # not a sighting: the table read after the pings still holds entries that
                # did not answer them
                self.remember(s["key"], [{**r, "host": ""} for r in found], "scan", now)
            log.info("sites: scan of %s (%s): %s device(s)%s", s["name"], why,
                     len(found) if found is not None else "no", f" — {'; '.join(errs)}" if errs else "")
        self._save()
        log.info("sites: scan done in %.0fs", time.time() - t0)

    async def _scan_house(self, s: dict) -> tuple:
        """RouterOS ip-scan on each of the main site's networks, on the interface it sits on."""
        from . import routeros
        r = routeros.shared(self.a.cfg)
        addrs = await r.request("GET", "ip/address", None, 20)
        if isinstance(addrs, dict):
            return None, [f"the router's addresses: {addrs.get('error')}"]
        on = {}
        for x in addrs or []:
            try:
                on[ipaddress.ip_network(str(x.get("address")), strict=False)] = x.get("interface")
            except ValueError:
                pass
        found, errs = [], []
        for n in self._lan(s):
            iface = on.get(n)
            if not iface:
                errs.append(f"{n}: not on the router's own interfaces")
                continue
            rows = await r.request("POST", "tool/ip-scan", {"address-range": str(n), "interface": iface,
                                                           "duration": f"{self.scan_secs}s"},
                                   self.scan_secs + 20)
            if isinstance(rows, dict):
                errs.append(f"{n}: {rows.get('error')}")
                continue
            got = {}
            for x in rows or []:               # progressive sections repeat addresses
                if isinstance(x, dict) and x.get("address") and x.get("mac-address"):
                    got[x["address"]] = {"ip": x["address"], "mac": str(x["mac-address"]).lower()}
            found += [g for g in got.values() if _in(g["ip"], [n]) and g["mac"] != _NOMAC]
        # ip-scan misses what ignores ping (a device that is in the ARP table but never in the
        # scan); its ARP requests refresh the table — read it too
        arp = await r.request("GET", "ip/arp", None, 20)
        if isinstance(arp, list):
            have = {g["mac"] for g in found}
            for x in arp:
                mac, ip = str(x.get("mac-address") or "").lower(), str(x.get("address") or "")
                if (mac and mac != _NOMAC.lower() and mac not in have and _in(ip, self._lan(s))
                        and str(x.get("status") or "") not in ("failed", "incomplete")):
                    have.add(mac)
                    found.append({"ip": ip, "mac": mac})
        return (found if found or not errs else None), errs      # None: nobody answered lanowl, not "nobody there"

    async def _scan_remote(self, s: dict) -> tuple:
        """From the site's own router: OpenWrt pings every address (16 at a time, one second
        each) and reads its ARP table; RouterOS runs ip-scan, then its ARP table too."""
        found, errs = {}, []
        for n in self._lan(s):
            if n.num_addresses > 256:
                errs.append(f"{n}: larger than a /24, left out")
                continue
            hosts = " ".join(str(h) for h in n.hosts())
            if s["kind"] == "openwrt":
                cmd = (f"n=0; for a in {hosts}; do ping -c1 -W1 $a >/dev/null 2>&1 & n=$((n+1)); "
                       f"[ $n -ge 16 ] && {{ wait; n=0; }}; done; wait; cat /proc/net/arp")
                rc, out, err = await self.a.access.ssh(s["router"], cmd, timeout_s=120)
                rows = parse_proc_arp(out) if rc == 0 else None
            else:
                cmd = (f"/tool ip-scan address-range={n} duration={self.scan_secs}s; "
                       f"/ip arp print terse without-paging")
                rc, out, err = await self.a.access.ssh(s["router"], cmd, user_suffix="+ct",
                                                       timeout_s=self.scan_secs + 60)
                rows = (parse_pairs(out) + parse_routeros_arp(out)) if rc == 0 else None
            if rows is None:
                errs.append(f"{n}: {(err or 'no answer').strip()[-120:]}")
                continue
            for x in rows:
                if _in(x["ip"], [n]):
                    found.setdefault(x["mac"], {"ip": x["ip"], "mac": x["mac"]})
        return (list(found.values()) if found or not errs else None), errs

    async def leases(self, s: dict) -> tuple:
        if s["kind"] == "openwrt":
            rc, out, err = await self.a.access.ssh(s["router"], "cat /tmp/dhcp.leases", timeout_s=25)
            return (parse_openwrt_leases(out), "") if rc == 0 else (None, (err or "no answer").strip()[-160:])
        rc, out, err = await self.a.access.ssh(s["router"], "/ip dhcp-server lease print terse without-paging",
                                               user_suffix="+ct", timeout_s=30)
        return (parse_routeros_leases(out), "") if rc == 0 else (None, (err or "no answer").strip()[-160:])

    def rows(self, key: str) -> tuple:
        """A site's DHCP devices that nobody watches: ([{ip, mac, name, known}], read-at, error).
        The main site's from discovery (the router's API), a remote site's from its own read."""
        if key == HOUSE:
            d = getattr(self.a, "_discovery", None) or {}
            ign = {str(x.get("mac") or "").lower() for x in d.get("ignored") or []}
            new = {str(x.get("mac") or "").lower() for x in d.get("recent_new") or []}
            rows = [{"ip": x.get("ip", ""), "mac": str(x.get("mac") or "").lower(),
                     "name": x.get("host") or "", "vendor": vendor(x.get("mac") or ""),
                     # here since when, the guest Wi-Fi, never seen before (main.run_discovery)
                     "first_seen": x.get("first_seen"), "guest": bool(x.get("guest")),
                     "new": str(x.get("mac") or "").lower() in new,
                     # a fixed address: from the ARP table, or found by the monthly scan
                     "how": x.get("how") or "dhcp", **({"found": x["found"]} if x.get("found") else {}),
                     **({"stale": True} if x.get("stale") else {}),
                     # already there the first time it was looked at: "here since before …"
                     "before": bool(x.get("before")),
                     # when the router or lanowl last heard from it (StateStore.mark_seen)
                     "heard": x.get("heard"), "here": here_now(x.get("heard"), time.time())}
                    for x in (d.get("unknown") or []) + (d.get("ignored") or [])
                    if self.a.inv.get(x.get("ip", "")) is None]      # watched since the last read
            for r in rows:
                r["known_by"] = "you" if r["mac"] in self.rec["known"] else "config" if r["mac"] in ign else ""
                r["known"] = bool(r["known_by"])
            return sorted(rows, key=lambda r: [int(o) if o.isdigit() else 0 for o in r["ip"].split(".")]), \
                d.get("ts"), ("" if d else "not read yet")
        L = self.rec["leases"].get(key) or {}
        lease_rows = [{**r, "how": "dhcp"} for r in L.get("rows") or []]
        have = {r["mac"] for r in lease_rows}
        static = []
        for r in L.get("static") or []:
            if r["mac"] not in have:
                have.add(r["mac"])
                static.append({"ip": r["ip"], "mac": r["mac"], "name": "", "how": "arp",
                               **({"stale": True} if r.get("stale") else {})})
        sc = self.rec["scan"].get(key) or {}
        for r in sc.get("rows") or []:
            if r["mac"] not in have:
                have.add(r["mac"])
                static.append({"ip": r["ip"], "mac": r["mac"], "name": "", "how": "scan", "found": sc.get("ts")})
        seen = self.info(key, [r["mac"] for r in lease_rows + static])
        now = time.time()
        rows = [{**r, "known": r["mac"] in self.rec["known"], "vendor": vendor(r["mac"]),
                 "guest": self.is_guest(key, r["ip"]),
                 "known_by": "you" if r["mac"] in self.rec["known"] else "",
                 "first_seen": (seen.get(r["mac"]) or {}).get("first_seen"),
                 "heard": (seen.get(r["mac"]) or {}).get("heard"),
                 "here": here_now((seen.get(r["mac"]) or {}).get("heard"), now),
                 "before": bool((seen.get(r["mac"]) or {}).get("before")),
                 "new": bool((seen.get(r["mac"]) or {}).get("new"))}
                for r in lease_rows + static if self._device_at(key, r["ip"]) is None]
        return rows, L.get("ts"), L.get("error") or ""

    def seen(self) -> list:
        """Every device ever seen on every site — DHCP, fixed addresses, the scan — newest
        first, kept for good: the Logbook's New devices, and Ask. What each one is today:
        watched, known, or nobody's; and whether it is here now."""
        d = getattr(self.a, "_discovery", None) or {}
        here = {HOUSE: dict(getattr(self.a, "_mac_index", None) or {})}
        here[HOUSE].update({str(x.get("mac") or "").upper(): x.get("ip")
                            for x in (d.get("unknown") or []) + (d.get("ignored") or [])
                            if x.get("how") == "arp"})
        for s in self.remote():
            L = self.rec["leases"].get(s["key"]) or {}
            here[s["key"]] = {r["mac"].upper(): r["ip"] for r in (L.get("rows") or []) + (L.get("static") or [])}
        watched = {(w["site"], w["mac"].upper()): ip for ip, w in self.rec["watch"].items()}
        # a watched device answering lanowl now is here, whatever the router's tables say
        answering = {x.get("ip") for x in (getattr(self.a, "_last_report", None) or {}).get("devices") or []
                     if x.get("up")}
        now = time.time()
        cfg_ign, _ = ignored_in_config(self.a.cfg)
        names = {s["key"]: s["name"] for s in self.sites}
        out = []
        for r in self.a.state.seen_all():
            site, mac = r.get("site") or HOUSE, str(r.get("mac") or "").upper()
            ip_now = here.get(site, {}).get(mac)
            ip = ip_now or r.get("ip") or ""
            dev = self._device_at(site, ip_now) if ip_now else None
            if dev is None and (site, mac) in watched:
                dev = self.a.inv.get(watched[(site, mac)])
            k = self.rec["known"].get(mac.lower())
            known = (k is not None and k.get("site", HOUSE) == site) or (site == HOUSE and mac in cfg_ign)
            how = str(r.get("how") or "dhcp").replace("-before", "")
            out.append({"site": site, "site_name": names.get(site, site), "mac": mac.lower(),
                        "first_seen": r.get("first_seen"), "last_seen": r.get("last_seen"),
                        "ip": ip, "host": r.get("host") or "", "vendor": vendor(mac),
                        "guest": self.is_guest(site, ip), "heard": r.get("heard"),
                        # here: heard from lately — not merely still in a router's tables
                        "here": here_now(r.get("heard"), now) or (dev is not None and dev.ip in answering),
                        "fixed": how in ("arp", "scan"),
                        "before": str(r.get("how") or "").endswith("-before"),
                        "status": "watched" if dev is not None else "known" if known else "",
                        **({"name": dev.name} if dev is not None else
                           {"name": self.a.names.for_mac(site, mac)} if getattr(self.a, "names", None)
                           and self.a.names.for_mac(site, mac) else {})})
        return out

    def has_dhcp(self, s: dict) -> bool:
        return s["key"] == HOUSE or s in self.remote()

    def known_macs(self, key: str) -> list:
        return [m for m, k in self.rec["known"].items() if k.get("site") == key]

    def know(self, site: str, mac: str, known: bool = True) -> dict:
        """Known: it belongs on that network — listed apart, never counted as unknown."""
        mac = str(mac or "").lower()
        s = self.get(site)
        if s is None or not self.has_dhcp(s):
            return {"ok": False, "error": "not a site whose DHCP lanowl reads"}
        if not known:
            if self.rec["known"].pop(mac, None) is None:
                return {"ok": False, "error": "it was not marked known"}
        else:
            row = next((r for r in self.rows(site)[0] if r["mac"] == mac), None)
            if row is None:
                return {"ok": False, "error": "that device is not on the site's list"}
            self.rec["known"][mac] = {"site": site, "name": row.get("name") or "", "ts": time.time()}
        self._save()
        if site == HOUSE and getattr(self.a, "_discovery", None):
            d = self.a._discovery          # the main site's count, now — not at the next DHCP read
            move = [x for x in d.get("unknown") or [] if str(x.get("mac")).lower() == mac] if known else \
                   [x for x in d.get("ignored") or [] if str(x.get("mac")).lower() == mac
                    and not self._config_ignored(x)]
            src, dst = ("unknown", "ignored") if known else ("ignored", "unknown")
            for x in move:
                d[src].remove(x)
                d[dst].append(x)
            d["unknown_count"], d["ignored_count"] = len(d.get("unknown") or []), len(d.get("ignored") or [])
        return {"ok": True}

    def _config_ignored(self, x: dict) -> bool:
        macs, ips = ignored_in_config(self.a.cfg)
        return str(x.get("mac") or "").upper() in macs or x.get("ip") in ips

    # --- the devices the owner watches --------------------------------------------------------
    def restore(self):
        for ip, w in list(self.rec["watch"].items()):
            if self.a.inv.get(ip) is None:
                self.a.inv.add(self._device(ip, w))

    def _device(self, ip: str, w: dict) -> Device:
        s = self.get(w["site"]) or {}
        return Device(ip=ip, name=w["name"], group="remote" if w["site"] != HOUSE else "watched",
                      criticality=s.get("criticality", "info" if w["site"] != HOUSE else "low"),
                      checks=[{"type": "icmp"}],
                      note=f"on {s.get('name', w['site'])}'s network, watched from its DHCP "
                           f"(MAC {w['mac']}) since {time.strftime('%d/%m', time.localtime(w['ts']))}",
                      attrs={**({"depends_on": s["router"]} if s.get("router") else {}), "mac": w["mac"],
                             "site": w["site"], "watched": True, "debounce_fails": 5})

    def watch(self, site: str, mac: str, name: str = "") -> dict:
        s = self.get(site)
        if s is None or not self.has_dhcp(s):
            return {"ok": False, "error": "not a site whose DHCP lanowl reads"}
        mac = str(mac or "").lower()
        row = next((r for r in self.rows(site)[0] if r["mac"] == mac), None)
        if row is None:
            return {"ok": False, "error": "that device is not on the site's list"}
        ip = row["ip"]
        if s["nets"] and not self.routed(s, ip):
            # a remote DHCP may hand out a network the tunnels do not carry — and the main
            # site may use the same addresses itself: a ping to it would reach a local guest,
            # not the remote device
            return {"ok": False, "error": f"{ip} is on a network of {s['name']}'s that is not routed "
                                          "here — it cannot be pinged from the main site"}
        if self.a.inv.get(ip) is not None:
            return {"ok": False, "error": f"{ip} is already watched"}
        w = {"site": site, "mac": mac, "ts": time.time(),
             "name": " ".join(str(name or row.get("name") or f"{s['name']} {ip}").split())[:60]}
        self.rec["watch"][ip] = w
        self.a.inv.add(self._device(ip, w))
        self._save()
        log.info("sites: watching %s (%s) on %s", w["name"], ip, s["name"])
        return {"ok": True, "ip": ip, "name": w["name"]}

    def unwatch(self, ip: str) -> dict:
        w = self.rec["watch"].pop(str(ip), None)
        if w is None:
            return {"ok": False, "error": "it was not watched from a site's DHCP"}
        self.a.inv.remove(str(ip))
        self._save()
        log.info("sites: no longer watching %s (%s)", w["name"], ip)
        refresh = getattr(self.a, "refresh_report", None)
        if callable(refresh):
            refresh()                      # off the device list at once, not at the next sweep
        return {"ok": True}

    def _follow(self, s: dict, leases: list):
        """A watched device DHCP moved: its MAC says where it went — a lease it holds, on a network
        routed here (as `watch`: elsewhere, the ping would reach another device)."""
        by_mac = {r["mac"]: r["ip"] for r in leases if r.get("status") in (None, "", "bound")
                  and (not s["nets"] or self.routed(s, r["ip"]))}
        for ip, w in list(self.rec["watch"].items()):
            new = by_mac.get(w["mac"])
            if w["site"] == s["key"] and new and new != ip and self.a.inv.get(new) is None:
                dev = self.a.inv.get(ip)
                if dev is not None:
                    self.a.inv.rebind(dev, new)
                self.rec["watch"][new] = self.rec["watch"].pop(ip)
                log.info("sites: %s moved %s -> %s", w["name"], ip, new)
        # ...and a device of this site's in inventory.yaml (`site:` and `mac:`), the same way
        for dev in list(self.a.inv.devices):
            at = dev.attrs or {}
            if str(at.get("site") or "") != s["key"] or not at.get("mac") or ip_in_watch(self.rec, dev.ip):
                continue
            new = by_mac.get(str(at["mac"]).lower())
            if new and new != dev.ip and self.a.inv.get(new) is None:
                old = dev.ip
                self.a.inv.rebind(dev, new)
                log.info("sites: %s moved %s -> %s", dev.name, old, new)

    # --- checks from a site's router (checks.py) -----------------------------------------
    async def run_check(self, name: str, n: dict, timeout_s: float) -> dict:
        s = self.get(n["site"])
        if s is None or s not in self.remote():
            return {"ok": False, "summary": f"UNKNOWN — {n['site']} is not a site lanowl logs into",
                    "output": ""}
        ros = s["kind"] == "routeros"

        async def sh(cmd: str) -> tuple:
            return await self.a.access.ssh(s["router"], cmd, user_suffix="+ct" if ros else "",
                                           timeout_s=timeout_s)
        where = f"from {s['name']}'s router"
        if name == "site_dhcp":
            leases, err = await self.leases(s)
            if leases is None:
                return {"ok": False, "summary": f"UNKNOWN — could not read it: {err}", "output": ""}
            self.rec["leases"][s["key"]] = {**(self.rec["leases"].get(s["key"]) or {}),
                                            "ts": time.time(), "error": "", "rows": leases}
            return {"ok": True, "summary": f"{len(leases)} device(s) on {s['name']}'s DHCP",
                    "output": "\n".join(f"{r['ip']:15} {r['mac']}  {r.get('name') or '(no name)'}"
                                        for r in leases)}
        if name == "site_ping":
            t, c = n["target"], n["count"]
            rc, out, err = await sh(f"/ping address={t} count={c}" if ros else
                                    f"ping -c {c} -W 2 {shlex.quote(t)}")
            if rc is None:
                return {"ok": False, "summary": f"UNKNOWN — could not log into {s['name']}'s router: {err}",
                        "output": ""}
            text = out + err
            if ros:
                m = re.search(r"sent=(\d+) received=(\d+) packet-loss=(\d+)%(?:.*?avg-rtt=(\S+))?", text)
                sent, got, loss, avg = (m.group(1), m.group(2), m.group(3), m.group(4)) if m else (None,) * 4
            else:
                m = re.search(r"(\d+) packets transmitted, (\d+) (?:packets )?received,.*?([\d.]+)% packet loss", text)
                a = re.search(r"= [\d.]+/([\d.]+)/", text)
                sent, got, loss = (m.group(1), m.group(2), f"{float(m.group(3)):.0f}") if m else (None,) * 3
                avg = f"{float(a.group(1)):.0f}ms" if a else None
            if sent is None:
                return {"ok": False, "summary": "UNKNOWN — the router printed nothing usable", "output": text}
            return {"ok": got != "0", "output": text,
                    "summary": f"{t} {where}: {got}/{sent} answered, {loss}% loss"
                               + (f", avg {avg}" if avg else "")}
        if name == "site_speed_test":
            if ros:
                rc, out, err = await sh(f'/tool fetch url="{SPEED_URL}" keep-result=no')
                d = [x for x in map(ros_secs, re.findall(r"duration:\s*(\S+)", out or "")) if x is not None]
                done = "status: finished" in (out or "")
                if rc is None or not done or not d:
                    return {"ok": False, "output": (out or "") + (err or ""),
                            "summary": f"UNKNOWN — the download did not finish {where}"}
                secs = max(1, int(d[-1]))
                mbit = SPEED_BYTES * 8 / secs / 1e6
                return {"ok": True, "output": out,
                        "summary": f"{s['name']}'s internet: about {mbit:.0f} Mbit/s down "
                                   f"(10 MB in {secs} s — RouterOS times it to the second only)"}
            rc, out, err = await sh(f"a=$(cut -d' ' -f1 /proc/uptime); wget -q -O /dev/null {SPEED_URL}; "
                                    f"r=$?; b=$(cut -d' ' -f1 /proc/uptime); echo RC=$r START=$a END=$b")
            m = re.search(r"RC=(\d+) START=([\d.]+) END=([\d.]+)", out or "")
            if rc is None or not m or m.group(1) != "0":
                return {"ok": False, "output": (out or "") + (err or ""),
                        "summary": f"UNKNOWN — the download did not finish {where}"}
            secs = max(0.01, float(m.group(3)) - float(m.group(2)))
            return {"ok": True, "output": out,
                    "summary": f"{s['name']}'s internet: {SPEED_BYTES * 8 / secs / 1e6:.1f} Mbit/s down "
                               f"(10 MB in {secs:.2f} s)"}
        return {"ok": False, "summary": f"UNKNOWN — {name} is not a site check", "output": ""}

    # --- the dashboard ----------------------------------------------------------------------------
    def _dhcp_view(self, s: dict) -> dict:
        if not self.has_dhcp(s):
            return {}
        rows, read, err = self.rows(s["key"])
        nm = getattr(self.a, "names", None)
        # the owner's name for a row (names.py), over the one DHCP gives
        rows = [{**r, "routed": not s["nets"] or self.routed(s, r["ip"]),
                 **({"name": nm.for_mac(s["key"], r["mac"]), "renamed": True}
                    if nm is not None and nm.for_mac(s["key"], r["mac"]) else {})} for r in rows]
        sc = self.rec["scan"].get(s["key"]) or {}
        return {"dhcp": {"read": read, "error": err, "rows": rows,
                         "heard_from": self.rec["heard_from"].get(s["key"]),
                         "unknown": sum(1 for r in rows if not r["known"] and r["routed"]),
                         # the monthly scan of this site's networks
                         "scan": {"ts": sc.get("ts"), "error": sc.get("error") or "",
                                  "found": len(sc.get("rows") or []), "running": self.scanning,
                                  "day": self.scan_day, "at": self.scan_at}}}

    def view(self, report: Optional[dict] = None) -> dict:
        devs = (report or {}).get("devices") or []
        watched = self.rec["watch"]
        out = []
        for s in self.sites:
            mine = [d for d in devs if self.of(d.get("ip")) == s["key"]]
            out.append({"key": s["key"], "name": s["name"],
                        "nets": [str(n) for n in s["nets"]], "router": s["router"],
                        "remote": s in self.remote(),
                        # what the owner watches here, whether or not DHCP still lists it
                        "watched": [{"ip": ip, "name": w["name"], "mac": w["mac"]}
                                    for ip, w in watched.items() if w["site"] == s["key"]],
                        # answering, paused ones apart: the same count as the headline and the digest
                        "up": sum(1 for d in mine if d.get("up") and not d.get("paused")), "total": len(mine),
                        "down": [d.get("name") for d in mine
                                 if not d.get("up") and not d.get("asleep") and not d.get("paused")],
                        **self._dhcp_view(s)})
        return {"sites": out}
