"""Updates, pending reboots and known vulnerabilities — read-only, once a day and once a month.

Does anything need an update, a restart, or carry a known vulnerability?

  - which machines: those listed in `updates.hosts` — Linux servers (apt), an ESXi host (its
    build against Broadcom's table of builds, and whether the releases in between fixed a
    vulnerability; updated by hand: lanowl may run on it), MikroTiks (installed against
    MikroTik's latest, and whether the versions in between were security releases), OpenWrt and UniFi gear (read only), and Home Assistant — whose own
    update list also covers its add-ons and the camera and Shelly firmware it knows; a Reolink
    camera or NVR (its firmware against Reolink's download list for its exact hardware; updated
    by hand); and on
    each Linux machine that runs Docker, its containers (containers.py: the app's version, a
    newer pinned tag, an advisory — a rebuild with the same version only in the weekly review);
  - how often: every day in the early morning (`updates.at`), plus a line in the weekly review;
  - what pages (one message per run, only for findings not announced before — never the same
    thing every day): a reboot pending more than 3 days, a security update still not installed
    after 2 days, a security release or a high/critical CVE for something installed, a newly
    opened insecure service (telnet, ftp); a Reolink firmware whose notes name a security fix;
    an ESXi host that runs another build (an update
    applied: the build, and the VMs running again — ten minutes after lanowl's own start when
    the host had just booted, since lanowl may be one of its VMs); and what is worth a word about a container — a new
    app version, a newer pinned tag, an advisory (a critical one in a message of its own).
    Everything else is on the dashboard only;
  - once a month, a vulnerability scan: nmap -sV with the `vulners` script over every site's
    devices (a remote site's through its tunnel, the VPS at its own address), CVSS 7 and up —
    each device as its `scan` says (chosen at setup), else by its group (model.scan_state).

How it gets in: the host-log watcher's key where it has one, everything else with the owner's
logins (access.py). It only reads: `apt list --upgradable`, the reboot flag,
`vmware -vl` and the ESXi's VMs and autostart (`vim-cmd … get…`, `esxcli … list`),
`/system package update print`, a Reolink's `GetDevInfo`, Home Assistant's `update.*` entities, `docker
inspect` (one fixed command), and a TCP connect to 21 and 23. Applying an update or a reboot
is an action with a button (actions.py), never done from the check itself. The same for a
container: lanowl tells you, and with your approval (`container_update`) it pulls, recreates,
health-checks it and rolls it back by itself if it does not come back (container_run below).
"""
from __future__ import annotations

import asyncio
import calendar
import csv
import html
import io
import json
import logging
import re
import secrets
import time
import urllib.parse
import xml.etree.ElementTree as ET
from typing import Optional

from . import apppkgs as ap, containers as ct, kinds, netfacts as nf, probes
from .checks import _exec
from .gone import drop_rows, managed, say
from .model import on_own_network, scan_deny, scan_state
from .reboot import fmt_s, proc_uptime, routeros_field, routeros_uptime
from .report import _html, blabel, label, plural

log = logging.getLogger("lanowl.updates")

try:
    import aiohttp  # type: ignore
except Exception:  # pragma: no cover
    aiohttp = None

RECORD = "updates"
MIKROTIK = "https://upgrade.mikrotik.com/routeros"
INSECURE = {21: "ftp", 23: "telnet"}
ROS_DOWNLOAD_S = 240               # a RouterOS package, downloaded before any reboot
ROS_BACK_S = 480                   # ...and the boot that installs it
ROS_POLL_S = 5
BOOT_WAIT_S = 600                  # after lanowl's own start: the other VMs' time to come up
BOOT_RECENT_S = 1800               # ...when its ESXi host had booted at most this long before
ROS_START_S = 30                   # a download asked and not begun this long after never will
ROS_IDLE = re.compile(r"new version is available", re.I)   # the status before any download
# a device's log lines about a failed download: its errors, its packages, its updates
ROS_LOG_WHY = re.compile(r"error|critical|fail|download|package|upgrade|update|disk|space", re.I)
REBOOT_PAGE_S = 3 * 86400          # a reboot pending longer than this pages
SECURITY_PAGE_S = 2 * 86400        # ...and a security update not installed after this
LISTS_STALE_S = 7 * 86400          # apt's lists older than this: "no updates" means nothing
CVSS_PAGE = 7.0
SECURITY_WORDS = re.compile(r"security|CVE-\d|vulnerab", re.I)
# a finding's key names its machine: err:<ip>, port:<ip>:<port>, ros:<ip>:<version>, esxi:<ip>:<build>,
# ctr:<ip>:<container>:<kind>:<what>, ... (a Home Assistant update's, ha:<entity>, names none)
KEY_IP = re.compile(r"^(?:err|reboot|secupd|lists|upd|ros|fw|port|cve|ctr|esxi|rlk):([^:]+)")
# Reolink's download centre: its list of models and hardware versions, then one hardware's firmware
REOLINK_HW = "https://reolink.com/wp-json/reo-v2/download/hardware-version/selection-list"
REOLINK_FW = "https://reolink.com/wp-json/reo-v2/download/firmware/?dlProductId={p}&hardwareVersion={h}&lang=en"
REOLINK_CAP = 2 << 20
REOLINK_HW_S = 7 * 86400           # the hardware list, read at most once a week
REOLINK_FW_S = 6 * 3600            # one hardware's firmware list
REOLINK_ROWS_MAX = 5000
# a fix named in Reolink's notes — not "security" alone: "password recovery via security email"
# is a feature
REOLINK_SEC = re.compile(r"CVE-\d{4}-\d{3,}|vulnerab|security (?:fix|patch|issue|flaw|hole|risk|bug|update|"
                         r"vulnerab|enhancement|improvement)|(?:fix|patch|resolv|address|improv|enhanc|strength)"
                         r"\w* [^.\n]{0,40}\bsecurity\b(?! (?:email|question|code|mode|camera|system|light))", re.I)
REOLINK_URL = re.compile(r"https://(?:home-cdn\.reolink\.us|(?:[a-z0-9-]+\.)?reolink\.com)/[A-Za-z0-9/._~%+-]{1,400}")
REOLINK_VERSION = re.compile(r"v?\d{1,4}(?:\.\d{1,6}){1,5}(?:_\d{1,10})?")
ROS_FW_SETTLE_S = 10               # /system routerboard upgrade writes it now; the reboot runs it
APT_WATCH_S = 30                   # a running apt upgrade's latest line, read this often (the page)
# vulners matches the version a service announces. Two ways that is known to be wrong,
# both common (checked by hand on a real scan, none of its CVSS>=7 hits was real):
#   - Debian/Ubuntu backport security fixes WITHOUT changing the upstream version, so
#     "OpenSSH 9.2p1 Debian 2+deb12u7" matched regreSSHion, fixed in that very build;
#   - a version known only by its major line ("Samba smbd 4", gSOAP's generic "2.8") matches
#     every CVE that line ever had.
DISTRO_BUILD = re.compile(r"debian|ubuntu|\+deb\d|deb\d+u\d+", re.I)
GENERIC_PRODUCTS = ("gsoap",)      # nmap names every gSOAP 2.8.x "2.8"
RANK_V = {"applies": 0, "unclear": 1, "not_applicable": 2, "not_affected": 3, "fixed": 4, "ref": 5}

LINUX = ("export LC_ALL=C; . /etc/os-release 2>/dev/null; echo \"OS=$PRETTY_NAME\"; "
         "echo \"KERNEL=$(uname -r)\"; echo \"UPTIME=$(cut -d' ' -f1 /proc/uptime)\"; "
         "if [ -f /var/run/reboot-required ]; then "
         "echo \"REBOOT=$(stat -c %Y /var/run/reboot-required)\"; "
         "sed 's/^/RPKG=/' /var/run/reboot-required.pkgs 2>/dev/null; fi; "
         "echo \"LISTS=$(stat -c %Y /var/lib/apt/lists 2>/dev/null)\"; "
         "apt list --upgradable 2>/dev/null | grep -F '[upgradable' | sed 's/^/UPG=/'; "
         # Ubuntu rolls some updates out gradually and apt holds them back ("deferred due
         # to phasing") until this machine's turn: no button can install them sooner
         "apt-get -s -o Debug::NoLocking=1 upgrade 2>/dev/null "
         "| sed -n '/deferred due to phasing/,/^[^ ]/{/^ /p}' | sed 's/^/PHASED=/'")


def parse_linux(out: str) -> dict:
    """The facts LINUX prints -> {os, kernel, uptime, reboot_since, reboot_pkgs, updates}."""
    f = {"updates": [], "reboot_pkgs": []}
    phased = set()
    for line in (out or "").splitlines():
        k, _, v = line.partition("=")
        if k == "OS":
            f["os"] = v
        elif k == "KERNEL":
            f["kernel"] = v
        elif k == "UPTIME":
            f["uptime"] = proc_uptime(v)
        elif k == "REBOOT":
            f["reboot_since"] = float(v) if v.strip().isdigit() else time.time()
        elif k == "RPKG" and v.strip():
            f["reboot_pkgs"].append(v.strip())
        elif k == "LISTS" and v.strip().isdigit():
            f["lists_ts"] = float(v)
        elif k == "PHASED":
            phased.update(v.split())
        elif k == "UPG":
            # "openssl/noble-updates,noble-security 3.0.13-0ubuntu3.6 amd64 [upgradable from: …]"
            m = re.match(r"([^/\s]+)/(\S+)\s+(\S+)", v)
            if m:
                was = re.search(r"\[upgradable from: ([^\]\s]+)\]", v)
                f["updates"].append({"pkg": m.group(1), "version": m.group(3),
                                     "security": "-security" in m.group(2),
                                     **({"from": was.group(1)} if was else {})})
    for u in f["updates"]:
        u["phased"] = u["pkg"] in phased
    return f


def parse_routeros(out: str) -> dict:
    """/system package update print; /system routerboard print -> {channel, installed, fw…}."""
    def field(name):
        m = re.search(rf"^\s*{re.escape(name)}:\s*(.+?)\s*$", out or "", re.M)
        return m.group(1).strip('"') if m else ""
    return {"channel": field("channel"), "installed": field("installed-version"),
            "board": field("model") or field("board-name"),
            "fw": field("current-firmware"), "fw_new": field("upgrade-firmware")}


_NB_KEY = re.compile(r"(?:(?<=\s)|^)([a-z][a-z0-9-]*)=")


def parse_neighbors(out: str) -> list:
    """`/ip neighbor print terse without-paging` -> [{key: value}] (a value may hold spaces:
    `version=7.16.1 (stable)` runs to the next key). The FIRST of a key counts: a neighbour's own
    text (its identity) cannot redefine the address or MAC printed before it."""
    rows = []
    for line in (out or "").splitlines():
        keys = list(_NB_KEY.finditer(line))
        row: dict = {}
        for i, m in enumerate(keys):
            row.setdefault(m.group(1), line[m.end():keys[i + 1].start() if i + 1 < len(keys) else len(line)].strip())
        if row:
            rows.append(row)
    return rows


def neighbour_version(rows, ip: str, mac: str, max_up_s: float) -> str:
    """The RouterOS version a MikroTik announced to its router (MNDP), if the announcement was
    made less than `max_up_s` after it booted — i.e. by the system that runs now. "" = not known."""
    mac = (mac or "").lower()
    for r in rows if isinstance(rows, list) else []:
        if not isinstance(r, dict):
            continue
        if ip not in (str(r.get("address") or ""), str(r.get("address4") or "")) and \
                not (mac and str(r.get("mac-address") or "").lower() == mac):
            continue
        up = routeros_uptime(f"uptime: {r.get('uptime') or ''}")
        m = re.match(r"(\d+(?:\.\d+){1,2}(?:beta\d+|rc\d+)?)\b", str(r.get("version") or ""))
        if m and up is not None and up <= max_up_s:
            return m.group(1)
    return ""


OPENWRT = ("grep -E '^DISTRIB_DESCRIPTION' /etc/openwrt_release; echo \"MODEL=$(cat /tmp/sysinfo/model 2>/dev/null)\"; "
           "echo \"UPTIME=$(cut -d' ' -f1 /proc/uptime)\"; "
           "for i in $(iwinfo 2>/dev/null | awk '/ESSID/ {print $1}'); do "
           "echo \"WIFI=$i $(iwinfo $i assoclist 2>/dev/null | grep -c dBm)\"; done")


def parse_openwrt(out: str) -> dict:
    """OPENWRT's lines -> {os, uptime, clients, radios}."""
    m = re.search(r"DISTRIB_DESCRIPTION='?([^'\n]+)", out or "")
    model = next((ln[6:].strip() for ln in (out or "").splitlines() if ln.startswith("MODEL=")), "")
    up = next((ln[7:].strip() for ln in (out or "").splitlines() if ln.startswith("UPTIME=")), "")
    radios = [ln[5:].split() for ln in (out or "").splitlines() if ln.startswith("WIFI=")]
    clients = sum(int(r[1]) for r in radios if len(r) == 2 and r[1].isdigit())
    return {"os": (m.group(1).strip() if m else "OpenWrt") + (f" ({model})" if model else ""),
            "uptime": proc_uptime(up), "clients": clients if radios else None,
            "radios": len(radios)}


UNIFI = ("mca-cli-op info 2>/dev/null; echo \"ETCVERSION=$(cat /etc/version 2>/dev/null)\"; "
         "echo \"BOARD=$(grep -m1 '^board.name=' /etc/board.info 2>/dev/null | cut -d= -f2)\"; "
         "echo \"UPTIME=$(cut -d' ' -f1 /proc/uptime)\"")


def parse_unifi(out: str) -> dict:
    """mca-cli-op info on a UniFi AP (else its /etc/version and board) -> {os, uptime}."""
    def f(k):
        m = re.search(rf"^\s*{k}:\s*(.+?)\s*$", out or "", re.M)
        return m.group(1) if m else ""

    def kv(k):
        m = re.search(rf"^{k}=(.*)$", out or "", re.M)
        return m.group(1).strip() if m else ""
    model, ver = f("Model") or kv("BOARD"), f("Version") or kv("ETCVERSION")
    up = f("Uptime") or kv("UPTIME")
    secs = re.match(r"([\d.]+)", up)
    return {"os": f"UniFi {model} {ver}".strip() if ver else "",
            "uptime": float(secs.group(1)) if secs else None}


# An ESXi host: its build, and what an update's reboot would do to it — which VMs run, which
# start by themselves (autostart), and whether its ssh starts with it (else lanowl cannot
# confirm anything afterwards). All of it read only. Each section starts with "== <tag> name",
# the tag new for every reading: a VM's annotation (getallvms prints it, line by line, and anyone
# who imports a VM writes it) cannot start a section of its own. The VMs come last.
def esxi_read(tag: str) -> str:
    return (f"vmware -vl; echo '== {tag} uptime'; esxcli system stats uptime get; "
            f"echo '== {tag} running'; esxcli --formatter=csv vm process list; "
            f"echo '== {tag} autostart'; vim-cmd hostsvc/autostartmanager/get_defaults; "
            "vim-cmd hostsvc/autostartmanager/get_autostartseq; "
            f"echo '== {tag} ssh at boot'; chkconfig --list 2>/dev/null | grep -i '^ssh '; "
            f"echo '== {tag} vms'; vim-cmd vmsvc/getallvms")


def _sections(out: str, tag: str) -> dict:
    """"== <tag> name" sections -> {name: text}; what comes before the first one is under "".
    A line that only looks like a mark (without this reading's tag) is text."""
    secs, cur, mark = {"": []}, "", f"== {tag} "
    for ln in (out or "").splitlines():
        if tag and ln.startswith(mark) and cur != "vms":
            cur = ln[len(mark):].strip()
            secs[cur] = []
        else:
            secs[cur].append(ln)
    return {k: "\n".join(v) for k, v in secs.items()}


def parse_esxi(out: str, tag: str) -> dict:
    """esxi_read(tag)'s output -> {os, release, version, build, uptime, vms, running, autostart,
    ssh_boot, datastore}. `vms` is {id: name}; `running` the names of the VMs on, None when not read;
    `autostart` {"on": the host's switch, "start": the names it powers on}, None when not read."""
    s = _sections(out, tag)
    head = [x.strip() for x in s.get("", "").splitlines() if x.strip()]
    os_ = next((x for x in head if x.startswith("VMware")), "")
    m = re.search(r"\b(\d+\.\d+\.\d+)\s+build-(\d+)", os_)
    f = {"os": os_, "release": next((x for x in head if x.startswith("VMware") and x != os_), ""),
         "version": m.group(1) if m else "", "build": m.group(2) if m else "",
         "uptime": next((float(x) / 1e6 for x in s.get("uptime", "").split() if x.isdigit()), None)}
    # "7      web proxy   [ssd1] web proxy/web proxy.vmx   debian12_64Guest   vmx-21   <annotation>":
    # a name may hold spaces, an annotation lines of its own (left out: not a VM's line, and
    # never in place of one already read)
    vms, ds = {}, ""
    for ln in s.get("vms", "").splitlines():
        v = re.match(r"^(\d+)\s+(.+?)\s+\[([^\]]+)\]\s+\S.*?\.vmx(?:\s|$)", ln[:400])
        if v and v.group(1) not in vms:
            vms[v.group(1)] = v.group(2).strip()[:80]
            ds = ds or v.group(3).strip()[:60]
    f["vms"], f["datastore"] = vms, ds
    f["running"] = None
    if "running" in s:
        rows = list(csv.reader(io.StringIO(s["running"].strip())))
        if rows and "DisplayName" in rows[0]:
            i = rows[0].index("DisplayName")
            f["running"] = [r[i].strip()[:80] for r in rows[1:] if len(r) > i and r[i].strip()]
    f["autostart"] = None
    a = s.get("autostart", "")
    on = re.search(r"\benabled\s*=\s*(true|false)", a)
    if "AutoStartManager" in a:
        start = []
        for e in re.finditer(r"key\s*=\s*'vim\.VirtualMachine:(\d+)'(.*?)\}", a, re.S):
            if re.search(r'startAction\s*=\s*"powerOn"', e.group(2), re.I) and e.group(1) in vms:
                start.append(vms[e.group(1)])
        # the switch is not printed by every ESXi: then the list is what it would do
        f["autostart"] = {"on": (on.group(1) == "true") if on else True, "start": start}
    ssh = re.search(r"^ssh\s+(on|off)\b", s.get("ssh at boot", ""), re.I | re.M)
    f["ssh_boot"] = (ssh.group(1).lower() == "on") if ssh else None
    return f


# Broadcom's table of every ESXi build (VMware's knowledge base article 316595): the only place
# that lists them all, a plain page. Each release's notes name its security advisories.
ESXI_BUILDS = "https://knowledge.broadcom.com/external/article/316595/build-numbers-and-versions-of-vmware-esx.html"
ESXI_NOTES = re.compile(r"https://techdocs\.broadcom\.com/[A-Za-z0-9/._~%-]{1,300}")
ESXI_TABLE_CAP = 2 << 20           # the table is ~100 KB
ESXI_ROWS_MAX = 3000               # rows kept (~300 today)
ESXI_ROW_LEN = 4000                # a row's characters looked at (~600 today)
ESXI_NOTES_CAP = 8 << 20           # a release's notes, up to ~1.3 MB
ESXI_NOTES_MAX = 15                # release notes read in one check at most, the newest first
ESXI_TABLE_S = 6 * 3600
ESXI_NAME = re.compile(r"[A-Za-z0-9 .()/&+-]{1,60}")
ESXI_DS = re.compile(r"[A-Za-z0-9._() -]{1,42}")
MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")


def _cell(c: str) -> str:
    return re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^<>]{0,300}>", " ", c))).strip()


def _parts(text: str, tag: str) -> list:
    """The pieces after each <tag …> of `text`, each cut at its </tag> — in one pass, never
    a pattern that runs to the end of the page from every opening (a page of unclosed rows)."""
    out = []
    for piece in re.split(rf"(?i)<{tag}\b", text)[1:]:
        piece = piece[:ESXI_ROW_LEN]
        piece = piece[piece.find(">") + 1:] if ">" in piece else ""
        end = piece.lower().find(f"</{tag}>")
        out.append(piece[:end] if end >= 0 else piece)
    return out


def parse_esxi_builds(page: str) -> list:
    """Broadcom's build table -> [{line, name, date, build, notes}], one per build, newest first.
    `line` is the version's numbers ("8.0.3", "6.7"); only plain fields are taken from the page —
    a name of letters and digits, a date, digits, and a release-notes link on techdocs.broadcom.com."""
    out, seen = [], set()
    for row in _parts(page or "", "tr"):
        if len(out) >= ESXI_ROWS_MAX:
            break
        cells = _parts(row, "td")
        if len(cells) < 4:
            continue
        t = [_cell(c) for c in cells]
        v = re.match(r"ESXi?(?:/ESX)? (\d+\.\d+(?:\.\d+)?)", t[0])
        b = re.match(r"(\d{5,10})\b", t[3])
        if not v or not b or b.group(1) in seen:
            continue
        seen.add(b.group(1))
        d = re.fullmatch(r"(\d{4})/(\d{2})/(\d{2})", t[2])
        href = re.search(r'href="([^"<>]{1,400})"', cells[1])
        notes = ESXI_NOTES.fullmatch(html.unescape(href.group(1)).split("#")[0]) if href else None
        out.append({"line": v.group(1),
                    "name": next((x for x in (t[1], t[0]) if ESXI_NAME.fullmatch(x)), f"ESXi {v.group(1)}"),
                    "date": "-".join(d.groups()) if d else "", "build": b.group(1),
                    "notes": notes.group(0) if notes else ""})
    out.sort(key=lambda r: -int(r["build"]))
    return out


def esxi_newer(version: str, build: str, rows: list) -> list:
    """The releases after the installed build, newest first: in its own major and minor (8.0),
    a higher build of its own update line or of a later one (8.0.2 → 8.0.3) — never one of an
    older line released later (8.0.2's patches, for an 8.0.3)."""
    v = vkey(version)
    if len(v) < 2 or not str(build).isdigit():
        return []
    out = []
    for r in rows:
        k = vkey(r["line"])
        if k[:2] != v[:2] or int(r["build"]) <= int(build):
            continue
        if len(k) > 2 and len(v) > 2 and k[2] < v[2]:
            continue
        out.append(r)
    return out


def esxi_ids(page: str) -> dict:
    """The advisories a release's notes name: {"vmsa": [...], "cve": [...]}."""
    return {"vmsa": sorted(set(re.findall(r"\bVMSA-\d{4}-\d{4}\b", page or "")))[:6],
            "cve": sorted(set(re.findall(r"\bCVE-\d{4}-\d{4,7}\b", page or "")))[:12]}


def esxi_short(name: str) -> str:
    """"ESXi 8.0 Update 3m" -> "8.0 U3m": the dashboard's word."""
    return re.sub(r"^ESXi?\s+", "", name or "").replace("Update ", "U")


def esxi_date(d: str) -> str:
    """"2026-11-19" -> "19 Nov 2026"."""
    m = re.fullmatch(r"(\d{4})-(\d{2})-(\d{2})", d or "")
    return f"{int(m.group(3))} {MONTHS[int(m.group(2)) - 1]} {m.group(1)}" if m and 1 <= int(m.group(2)) <= 12 else ""


def esxi_security(behind: list) -> list:
    """The releases missed whose notes name an advisory."""
    return [r for r in behind if r.get("security")]


def esxi_installed(h: dict) -> str:
    """"ESXi 8.0 Update 3c (build 24414501)" when the table names the build, else "ESXi 8.0.3
    build 24414503" (an installer image's own build, say)."""
    if h.get("esxi_name"):
        return f"{h['esxi_name']} (build {h.get('build')})"
    return f"ESXi {h.get('version')} build {h.get('build')}"


def esxi_words(h: dict) -> str:
    """The finding: installed → newest, how far behind, and the security releases among them."""
    lat, beh = h["esxi_latest"], h.get("esxi_behind") or []
    when = esxi_date(lat.get("date", ""))
    sec = esxi_security(beh)
    unread = sum(1 for r in beh if r.get("security") is None)
    return (f"{esxi_installed(h)} → {lat['name']} (build {lat['build']}{', ' + when if when else ''})"
            + (f", {plural(len(beh), 'release')} behind" if len(beh) > 1 else "")
            + (f" — {len(sec)} {'was a security release' if len(sec) == 1 else 'were security releases'}: "
               + ", ".join(f"{esxi_bare(r['name'])} ({', '.join(r['security'][:2])})" for r in sec[:6])
               if sec else "")
            + (f" (the notes of {plural(unread, 'release')} could not be read)" if unread else ""))


def esxi_bare(name: str) -> str:
    """"ESXi 8.0 Update 3f" -> "8.0 Update 3f": in a list after the host's name."""
    return re.sub(r"^ESXi?\s+", "", name or "")


def esxi_steps(h: dict, backup_ts: Optional[float] = None) -> list:
    """How to install the newest build by hand, on a host without vCenter: [{text, cmd?}], with
    what this host's own reading says about the reboot (autostart, ssh). lanowl runs none of it:
    it may run on this host, and would switch itself off halfway."""
    lat = h.get("esxi_latest") or {}
    # the datastore's name goes into commands pasted into the host's root shell: only a plain
    # one (letters, digits, . _ ( ) - and spaces — no quote, $, `, ;), else a placeholder; with a
    # space or a parenthesis the path is double-quoted, which nothing in that set can close
    name = str(h.get("datastore") or "")
    ds = f"/vmfs/volumes/{name if ESXI_DS.fullmatch(name) else '<datastore>'}"
    zp = f'"{ds}/<bundle.zip>"' if re.search(r"[ ()]", ds) else f"{ds}/<bundle.zip>"
    run, auto = h.get("running"), h.get("autostart")
    steps = [{"text": "Back up the host's configuration first"
                      + (f" — lanowl's last backup of it is from {_when(backup_ts)}" if backup_ts else "")},
             {"text": f"Download the offline bundle (a …-depot.zip) of {lat.get('name', 'the release')} from "
                      f"Broadcom's support portal, and copy it to a datastore, {ds}/"},
             {"text": "Shut down the VMs" + (f" that are running — {', '.join(run)}" if run else "")
                      + "; lanowl's own last (while it is off, it tells you nothing)"},
             {"text": "Turn on maintenance mode", "cmd": "esxcli system maintenanceMode set --enable true"},
             {"text": "Find the name of the bundle's image profile (the one ending in -standard)",
              "cmd": f"esxcli software sources profile list -d {zp}"},
             {"text": "Try the update, then run it again without --dry-run — an update, not an install: "
                      "it keeps the drivers your hardware's vendor added",
              "cmd": f"esxcli software profile update -d {zp} -p <profile> --dry-run"},
             {"text": "Turn maintenance mode off, then reboot: a host that boots in maintenance mode starts no VM",
              "cmd": "esxcli system maintenanceMode set --enable false && reboot"}]
    # what the host's own reading says about the reboot: notes, not steps
    notes = []
    if auto is not None and not auto.get("on"):
        notes.append("Autostart is off on this host: after the reboot no VM starts by itself — "
                     "lanowl's own neither, so nothing is confirmed until you start them")
    elif auto is not None and run is not None:
        manual = [v for v in run if v not in auto.get("start", [])]
        extra = [v for v in auto.get("start", []) if v not in run]
        if manual:
            notes.append("Not started by the host after the reboot (they are not in its autostart): "
                         f"{', '.join(manual)} — start them yourself")
        if extra:
            notes.append(f"Off now, but the host starts them after the reboot (autostart): {', '.join(extra)}")
    if h.get("ssh_boot") is False:
        notes.append("SSH does not start with this host: after the reboot lanowl cannot read it until "
                     "you turn SSH on again (Host Client → Manage → Services → TSM-SSH)")
    notes.append("Then lanowl confirms it: ten minutes after it is back, it reads the host and tells "
                 "you the build it runs and which VMs are running again")
    return steps + [{"note": True, "text": n} for n in notes]


def _when(ts: float) -> str:
    lt = time.localtime(ts)
    return f"{lt.tm_mday} {MONTHS[lt.tm_mon - 1]} {lt.tm_hour:02d}:{lt.tm_min:02d}"


def esxi_changed(name: str, ip: str, prev: dict, now: dict) -> str:
    """The message once an ESXi host runs another build (an update applied): the build now and
    before, and the VMs that ran at the last reading — running again, or not. "" when the build
    is the same, or one of the two readings has none."""
    a, b = str(prev.get("build") or ""), str(now.get("build") or "")
    if not (a.isdigit() and b.isdigit()) or a == b:
        return ""
    lines = [f"{blabel(name, ip)}: now on {_html(esxi_installed(now))} — it was {_html(esxi_installed(prev))}"
             + ("" if int(b) > int(a) else " (an older build than before)")]
    ran, runs = prev.get("running"), now.get("running")
    at = f"at the last check ({_when(prev['ts'])})" if prev.get("ts") else "at the last check"
    if ran is None or runs is None:
        lines.append("Which VMs are running could not be read")
    elif not ran:
        lines.append(f"No VM was running {at}")
    else:
        back = [v for v in ran if v in runs]
        gone = [v for v in ran if v not in runs]
        if not gone:
            lines.append(f"The {plural(len(ran), 'VM')} running {at} "
                         f"{'is' if len(ran) == 1 else 'are'} running again: {_html(', '.join(ran))}")
        else:
            if back:
                lines.append(f"Running again: {_html(', '.join(back))}")
            lines.append(f"Not running: {_html(', '.join(gone))} — "
                         f"{'it was' if len(gone) == 1 else 'they were'} running {at}")
    return (f"🛡 <b>{'ESXi updated' if int(b) > int(a) else 'ESXi build changed'}</b>\n\n" + "\n".join(lines))


def reolink_norm(s: str) -> str:
    """A Reolink model or hardware name as their list and a device's own GetDevInfo both match
    it: without what is in brackets, without spaces, lower case ("RLN16-410 (NVR)" = "RLN16-410")."""
    s = re.sub(r"[(（][^)）]{0,60}[)）]", "", str(s or ""))
    return s.replace(" ", "").lower()


def parse_reolink_hw(js) -> list:
    """Reolink's hardware list as [{"hid", "pid", "model", "hw"}]; [] when it is not one."""
    rows = (js or {}).get("data") if isinstance(js, dict) else None
    out = []
    for d in rows if isinstance(rows, list) else []:
        if not isinstance(d, dict) or not isinstance(d.get("dlProduct"), dict):
            continue
        hid, pid = d.get("id"), d["dlProduct"].get("id")
        if not isinstance(hid, int) or not isinstance(pid, int):
            continue
        out.append({"hid": hid, "pid": pid, "model": str(d["dlProduct"].get("title") or "")[:80],
                    "hw": str(d.get("title") or "")[:80]})
        if len(out) >= REOLINK_ROWS_MAX:
            break
    return out


def reolink_match(rows: list, model: str, hw: str) -> Optional[tuple]:
    """(product id, hardware id) of a device's model and hardware in Reolink's list."""
    m, h = reolink_norm(model), reolink_norm(hw)
    if not m or not h:
        return None
    hit = next((r for r in rows if reolink_norm(r["model"]) == m and reolink_norm(r["hw"]) == h), None)
    return (hit["pid"], hit["hid"]) if hit else None


def rlk_key(v: str) -> tuple:
    """A Reolink version, compared number by number, its build date last
    ("v3.2.0.300_24060601" → (3, 2, 0, 300, 24060601))."""
    return tuple(int(x) for x in re.findall(r"\d+", v or "")[:7])


def _notes_text(s: str) -> str:
    s = re.sub(r"<[^<>]{0,300}>", "\n", html.unescape(str(s or "")[:60000]))
    s = "\n".join(" ".join(ln.split()) for ln in s.splitlines())
    return re.sub(r"\n{2,}", "\n", s).strip()[:2000]


def parse_reolink_fw(js, hw: str) -> list:
    """One hardware's firmware in Reolink's list, newest first: [{"version", "date", "url",
    "notes"}]. Only what is for that hardware, with a version lanowl can read."""
    data = (js or {}).get("data") if isinstance(js, dict) else None
    out = []
    for blk in data if isinstance(data, list) else []:
        for f in (blk.get("firmwares") if isinstance(blk, dict) else None) or []:
            if not isinstance(f, dict):
                continue
            v = str(f.get("version") or "").strip()
            if not REOLINK_VERSION.fullmatch(v):
                continue
            hv = f.get("hardwareVersion")
            hv = hv[0] if isinstance(hv, list) and hv else hv
            if isinstance(hv, dict) and reolink_norm(hv.get("title")) != reolink_norm(hw):
                continue
            ts = f.get("updated_at")
            date = (time.strftime("%Y-%m-%d", time.gmtime(ts / 1000))
                    if isinstance(ts, (int, float)) and 0 < ts < 4e12 else "")
            url = str(f.get("url") or "")
            out.append({"version": v, "date": date,
                        "url": url if REOLINK_URL.fullmatch(url) else "",
                        "notes": _notes_text(f.get("new") or f.get("note") or "")})
    return sorted(out, key=lambda x: rlk_key(x["version"]), reverse=True)


def reolink_words(h: dict) -> str:
    """"firmware v3.1.0.200_24010101 → v3.2.0.300_24060601 (6 Jun 2024)", and whether its notes
    name a security fix."""
    lat = h.get("rlk_latest") or {}
    return (f"firmware {h.get('firmware')} → {lat.get('version')}"
            + (f" ({esxi_date(lat['date'])})" if lat.get("date") else "")
            + (" — its notes name a security fix" if lat.get("security") else ""))


def reolink_steps(h: dict, ip: str) -> list:
    """How to update a Reolink by hand, for its sheet. lanowl never installs firmware."""
    lat = h.get("rlk_latest") or {}
    nvr = str(h.get("channels") or "") not in ("", "0", "1", "None")
    out = []
    if lat.get("url"):
        out.append({"text": f"Download {lat.get('version')} for the {h.get('model')} (hardware "
                            f"{h.get('hardware')}) from Reolink and unzip it: inside is the .pak file.",
                    "link": lat["url"]})
    else:
        out.append({"text": f"Download {lat.get('version')} for the {h.get('model')} (hardware "
                            f"{h.get('hardware')}) from Reolink's download centre and unzip it: inside is the .pak file."})
    out.append({"text": f"Open its web page (http://{ip}) or the Reolink app, find the firmware upgrade "
                        "in its system settings, choose the .pak file and start it."})
    out.append({"text": "Leave it powered while it upgrades: it restarts by itself when done."
                        + (" Its cameras stop recording for those minutes." if nvr else "")})
    out.append({"text": "Then lanowl reads its new version at the next morning check, or at Check now.",
                "note": True})
    return out


def merge_models(fs: list) -> list:
    """Reolink findings for the same model, hardware and firmware as ONE item: several cameras
    on the same version are one thing to do, said once."""
    out, by = [], {}
    for f in fs:
        g = f.get("group")
        if not g:
            out.append(f)
            continue
        if g in by:
            by[g]["names"].append(f["_name"])
            continue
        by[g] = {**f, "names": [f["_name"]]}
        out.append(by[g])
    for f in out:
        if f.get("group") and len(f["names"]) > 1:
            n = f["names"]
            f["text"] = (f"Reolink {f['model']}, {len(n)} devices ({', '.join(n[:6])}"
                         + (f" and {len(n) - 6} more" if len(n) > 6 else "") + f"): {f['words']}")
            f["ip"] = ""
    return [{k: v for k, v in f.items() if k not in ("names",)} for f in out]


def vkey(v: str) -> tuple:
    return tuple(int(x) for x in re.findall(r"\d+", v or "")[:4])


def between(installed: str, latest: str) -> list:
    """The RouterOS versions after `installed` up to `latest` in the same major.minor line —
    the ones whose changelogs say whether a security fix is being missed. Across a minor
    (7.23.x -> 7.24.y) only the latest line's own releases are listed."""
    a, b = vkey(installed), vkey(latest)
    if len(b) < 2 or not a or b <= a:
        return []
    lo = a[2] + 1 if a[:2] == b[:2] and len(a) > 2 else (1 if a[:2] == b[:2] else 0)
    top = b[2] if len(b) > 2 else 0
    out = []
    for z in range(lo, top + 1):
        out.append(f"{b[0]}.{b[1]}" + (f".{z}" if z else ""))
    return out[-15:]


def parse_vulners(xml_text: str, min_cvss: float = CVSS_PAGE) -> dict:
    """nmap -oX with --script vulners -> {ip: [{port, product, id, cvss, exploit}]}."""
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return {}
    out: dict = {}
    for host in root.iter("host"):
        addr = next((a.get("addr") for a in host.iter("address") if a.get("addrtype") == "ipv4"), "")
        for port in host.iter("port"):
            sv = port.find("service")
            product = " ".join(x for x in ((sv.get("product") or "") if sv is not None else "",
                                           (sv.get("version") or "") if sv is not None else "") if x)
            for sc in port.iter("script"):
                if sc.get("id") != "vulners":
                    continue
                for t in sc.iter("table"):
                    e = {x.get("key"): (x.text or "") for x in t.findall("elem")}
                    if "id" not in e or "cvss" not in e:
                        continue
                    try:
                        cvss = float(e["cvss"])
                    except ValueError:
                        continue
                    if cvss >= min_cvss:
                        out.setdefault(addr, []).append({
                            "port": int(port.get("portid") or 0), "product": product,
                            "version": (sv.get("version") or "") if sv is not None else "",
                            "id": e["id"], "cvss": cvss, "exploit": e.get("is_exploit") == "true"})
    for v in out.values():
        v.sort(key=lambda x: -x["cvss"])
    return out


class Updates:
    def __init__(self, lanowl):
        self.a = lanowl
        c = lanowl.cfg.get("updates") or {}
        self.enabled = bool(c.get("enabled", False))
        self.at = str(c.get("at", "06:30"))
        self.hosts = [dict(h) for h in (c.get("hosts") or []) if h.get("ip") and h.get("via")]
        s = c.get("scan") or {}
        self.scan_enabled = bool(s.get("enabled", True))
        self.scan_day = int(s.get("day", 1))
        self.scan_at = str(s.get("at", "04:00"))
        self.scan_top = int(s.get("top_ports", 100))
        self.scan_deny = scan_deny(lanowl.cfg)
        self._task: Optional[asyncio.Task] = None
        self._scan_task: Optional[asyncio.Task] = None
        self._boot_task: Optional[asyncio.Task] = None
        self._boot_looked = False
        # (ip, container) -> when its row was last read and judged on its own (_judge_one: an
        # Update's pre-check or its re-read): a check that read it earlier keeps that row
        self._judged: dict = {}
        try:
            self.rec = lanowl.state.load_record(RECORD) or {}
        except Exception:
            log.warning("updates: record unreadable, starting empty", exc_info=True)
            self.rec = {}
        for k, dflt in (("hosts", {}), ("first_seen", {}), ("announced", []), ("ports", {}),
                        ("changelogs", {}), ("scan", {}), ("announced_cve", {}),
                        ("dismissed", {})):
            self.rec.setdefault(k, dflt)

    def _save(self):
        if not self.a._persist_alerts:
            return
        try:
            self.a.state.save_record(RECORD, self.rec)
        except Exception as e:
            log.warning("updates: record not saved: %s", e)

    def drop_gone(self) -> bool:
        """A machine this no longer reads (taken out of the inventory, or its `updates` switched
        off) takes its rows with it: what it read, when each update was first seen, the owner's
        dismissals, what was announced, an ESXi's last reading. The open ports, the scan's matches and the CVE
        announcements go with an address that is neither a device of the inventory (a site's
        watched ones included) nor a machine read here (gone.py)."""
        hosts = {h["ip"] for h in self.hosts} | managed(self.a.inv, "updates")
        known = hosts | {d.ip for d in self.a.inv.devices}
        r = self.rec
        gone = set(drop_rows(r["hosts"], hosts)) | set(drop_rows(r["first_seen"], hosts))
        gone |= set(drop_rows(r.setdefault("esxi_last", {}), hosts))
        gone |= set(drop_rows(r["ports"], known)) | set(drop_rows(r["announced_cve"], known))
        gone |= set(drop_rows(r["scan"].get("found") or {}, known))
        keys = list(r["dismissed"]) + list(r["announced"])
        lost = [k for k in keys if not self._watching(k, hosts, known)]
        for k in lost:
            r["dismissed"].pop(k, None)
        r["announced"] = [k for k in r["announced"] if k not in lost]
        gone |= {m.group(1) for k in lost if (m := KEY_IP.match(k))}
        if gone:
            say(log, "updates", gone)
            self._save()
        return bool(gone)

    def _watching(self, key: str, hosts: set, known: set) -> bool:
        """Does a dismissal or an announced key still belong to a machine here? A port's and a
        CVE's go with the inventory, the rest with the machines read."""
        if key.startswith("ha:"):
            return any(h.get("kind") == "homeassistant" for h in self.rec["hosts"].values())
        m = KEY_IP.match(key)
        return m is None or m.group(1) in (known if key.startswith(("port:", "cve:")) else hosts)

    # --- when -------------------------------------------------------------------
    @staticmethod
    def _today_at(hhmm: str, now: float) -> float:
        h, _, m = hhmm.partition(":")
        lt = time.localtime(now)
        return time.mktime((lt.tm_year, lt.tm_mon, lt.tm_mday, int(h or 0), int(m or 0), 0,
                            0, 0, -1))

    def due(self, now: float) -> bool:
        if not self.enabled or (self._task is not None and not self._task.done()):
            return False
        at = self._today_at(self.at, now)
        return now >= at and float(self.rec.get("last") or 0) < at

    def scan_due(self, now: float) -> bool:
        if not (self.enabled and self.scan_enabled) or \
                (self._scan_task is not None and not self._scan_task.done()):
            return False
        if time.localtime(now).tm_mday != self.scan_day:
            return False
        at = self._today_at(self.scan_at, now)
        return now >= at and float(self.rec["scan"].get("ts") or 0) < at

    def start(self, reason: str) -> bool:
        if self._task is not None and not self._task.done():
            return False
        self.rec["last"] = time.time()        # claimed now: a slow run must not start twice
        if reason == "dashboard":
            # the owner's own Check now: the page clears an Update's ✓/✗ with it
            self.rec["last_manual"] = self.rec["last"]
        self._task = asyncio.ensure_future(self._guarded(self.run(reason), "check"))
        return True

    def start_scan(self, reason: str) -> bool:
        if self._scan_task is not None and not self._scan_task.done():
            return False
        self.rec["scan"]["ts"] = time.time()
        self._scan_task = asyncio.ensure_future(self._guarded(self.scan(reason), "scan"))
        return True

    def boot_due(self, now: float, started: float) -> bool:
        """Ten minutes after lanowl's start, once: an ESXi host to look at. lanowl may run on it,
        and come back with it from an update's reboot."""
        return (self.enabled and not self._boot_looked and now - started >= BOOT_WAIT_S
                and any(h["via"] == "esxi" for h in self.hosts))

    def start_boot_look(self, started: float):
        self._boot_looked = True
        self._boot_task = asyncio.ensure_future(self._guarded(self._boot_look(started), "look after a start"))

    async def _boot_look(self, started: float):
        """An ESXi host that booted at most 30 minutes before lanowl did (an update's reboot, a
        power cut): the whole check now, which tells a new build and the VMs that are back."""
        for h in [x for x in self.hosts if x["via"] == "esxi"]:
            rc, out, _ = await self.a.access.ssh(h["ip"], "esxcli system stats uptime get", timeout_s=30)
            up = next((float(x) / 1e6 for x in (out or "").split() if x.isdigit()), None)
            if rc == 0 and up is not None and time.time() - up >= started - BOOT_RECENT_S:
                log.info("updates: %s booted %s ago — checking now", h["ip"], fmt_s(up))
                self.start("after its ESXi host booted")
                return

    @property
    def running(self) -> dict:
        return {"check": self._task is not None and not self._task.done(),
                "scan": self._scan_task is not None and not self._scan_task.done()}

    async def _guarded(self, coro, what: str):
        try:
            await coro
        except asyncio.CancelledError:
            raise
        except Exception:
            log.exception("updates: the %s failed", what)

    # --- the daily check -----------------------------------------------------------
    async def run(self, reason: str = "scheduled") -> list:
        """Read every host, work out the findings, page the new ones. Returns the findings."""
        t0 = time.time()
        log.info("updates: checking %d host(s) (%s)", len(self.hosts), reason)
        results = await asyncio.gather(*(self._host(h) for h in self.hosts),
                                       return_exceptions=True)
        docker, told = {}, []
        before = {ip: (h.get("containers") or []) for ip, h in self.rec["hosts"].items()}
        for h, r in zip(self.hosts, results):
            if isinstance(r, Exception):
                r = {"error": f"{type(r).__name__}: {r}"[:200]}
            docker[h["ip"]] = r.pop("docker_raw", None)         # judged below, not kept as read
            if docker[h["ip"]]:
                # the last judged containers stay on the row until _containers below judges them
                # again (registries and OSV: seconds): an Update approved meanwhile, or the
                # dashboard read meanwhile, must not find them gone
                old = self.rec["hosts"].get(h["ip"]) or {}
                r.update({k: old[k] for k in ("containers", "docker") if k in old})
            r.update(ts=time.time(), via=h["via"], name=self._name(h["ip"]))
            if r.get("kind") == "esxi":
                # an ESXi's last good reading, kept through a day it could not be read: what a
                # change of build is told against
                last = self.rec.setdefault("esxi_last", {})
                told.append(esxi_changed(self._name(h["ip"]), h["ip"], last.get(h["ip"]) or {}, r))
                last[h["ip"]] = {k: r.get(k) for k in ("build", "version", "esxi_name", "running", "ts")}
            self.rec["hosts"][h["ip"]] = r
        # release notes no host needs any more are forgotten
        keep = {x.get("notes") for r in self.rec["hosts"].values() for x in r.get("esxi_behind") or []}
        self.rec["esxi_notes"] = {u: v for u, v in (self.rec.get("esxi_notes") or {}).items() if u in keep}
        # a hardware's firmware list no Reolink here needs any more is forgotten
        used = {f"{m[0]}:{m[1]}" for r in self.rec["hosts"].values() if r.get("kind") == "reolink"
                for m in [reolink_match((self.rec.get("reolink_hw") or {}).get("rows") or [],
                                        r.get("model", ""), r.get("hardware", ""))] if m}
        self.rec["reolink_fw"] = {k: v for k, v in (self.rec.get("reolink_fw") or {}).items() if k in used}
        for text in (x for x in told if x):
            self.a._emit_telegram("digest", text, event={"category": "maintenance"})
        await self._containers(docker, before, since=t0)
        self._track_first_seen()
        self.rec["ports"] = await self._insecure_ports()
        self.drop_gone()
        findings = self.findings()
        self._prune_dismissed(findings)
        await self._announce(findings)
        self.rec["last"] = t0
        self.rec["last_done"] = time.time()
        self._save()
        log.info("updates: done in %.0fs — %d finding(s), %d paging", time.time() - t0,
                 len(findings), sum(1 for f in findings if f["page"]))
        # one Check now, not three: the owner's check goes on into the model's
        # security review, as the morning's does by itself (Exposure.due)
        x = getattr(self.a, "exposure", None)
        if reason == "dashboard" and x is not None and x.enabled:
            x.start("check now")
        return findings

    def _name(self, ip: str) -> str:
        dev = self.a.inv.get(ip)
        if dev is not None:
            return dev.name
        return next((str(h["name"]) for h in self.hosts if h["ip"] == ip and h.get("name")), ip)

    async def _host(self, h: dict) -> dict:
        ip, via = h["ip"], h["via"]
        if via in ("key", "password"):
            rc, out, err = await self._shell(ip, LINUX, 60, via)
            if rc is None or "OS=" not in (out or ""):
                return {"error": f"cannot read it over ssh: {_last(err) or 'no answer'}"}
            d = await self._docker(ip, via)
            if d["state"] == "ok":
                d["apps_raw"] = await self._apps_read(ip, d, via)
            return {"kind": "linux", **parse_linux(out), "docker_raw": d}
        if via == "esxi":
            tag = secrets.token_hex(6)
            rc, out, err = await self.a.access.ssh(ip, esxi_read(tag), timeout_s=60)
            if rc is None or "VMware" not in (out or ""):
                return {"error": f"cannot read it over ssh: {_last(err) or 'no answer'}"}
            f = parse_esxi(out, tag)
            return {"kind": "esxi", **f, **(await self._esxi_level(f["version"], f["build"]))}
        if via == "reolink":
            # a Reolink camera or NVR: its model, hardware and firmware from its own API, against
            # Reolink's download list for that exact hardware; updated by hand (reolink_steps)
            r = await self.a.actions.reboot._reolink(ip, [{"cmd": "GetDevInfo", "action": 0, "param": {}}])
            if r.get("error"):
                return {"error": f"cannot read it: {r['error']}"}
            it = (r.get("value") or [{}])[0]
            it = it if isinstance(it, dict) else {}
            val = it.get("value") if isinstance(it.get("value"), dict) else {}
            info = val.get("DevInfo") if isinstance(val.get("DevInfo"), dict) else {}
            fw = str(info.get("firmVer") or "").strip()
            if it.get("code") != 0:
                e = it.get("error") if isinstance(it.get("error"), dict) else {}
                detail = re.sub(r"[^A-Za-z0-9 ._:-]", "", str(e.get("detail") or ""))[:100].strip()
                code = re.sub(r"[^0-9-]", "", str(e.get("rspCode", it.get("code"))))[:6]
                return {"error": f"its API answered: {detail or 'an error'} (code {code})"}
            if not REOLINK_VERSION.fullmatch(fw):
                return {"error": f"its API gave a firmware version lanowl cannot read: {re.sub(r'[^A-Za-z0-9 ._-]', '', fw)[:40]!r}"}
            # the device's own words go into the review's prompt and the owner's messages: plain
            # characters only, one line
            model, hw = nf.safe(info.get("model"), 60), nf.safe(info.get("hardVer"), 60)
            return {"kind": "reolink", "os": f"{model} firmware {fw}", "model": model, "hardware": hw,
                    "firmware": fw, "channels": info.get("channelNum") if isinstance(info.get("channelNum"), int) else None,
                    **(await self._reolink_level(model, hw, fw))}
        if via == "openwrt":
            # an OpenWrt / LEDE router: its release, board, uptime and
            # Wi-Fi clients. There is no feed of the latest release for a given board: the
            # security review judges the age (exposure.py)
            rc, out, err = await self.a.access.ssh(ip, OPENWRT, timeout_s=30)
            if rc is None or "DISTRIB" not in (out or ""):
                return {"error": f"cannot read it over ssh: {_last(err) or 'no answer'}"}
            return {"kind": "openwrt", **parse_openwrt(out)}
        if via == "unifi":
            # a UniFi AP: updated from the owner's UniFi app — read here, never updated
            # `info` is the interactive shell's alias of mca-cli-op info: not there over ssh -c
            rc, out, err = await self.a.access.ssh(ip, UNIFI, timeout_s=30)
            f = parse_unifi(out) if rc == 0 else {}
            if not f.get("os"):
                return {"error": f"cannot read it over ssh: {_last(err) or 'no answer'}"}
            return {"kind": "unifi", **f}
        if via == "routeros":
            rc, out, err = await self.a.access.ssh(
                ip, "/system package update print; /system routerboard print",
                user_suffix="+ct", timeout_s=30)
            f = parse_routeros(out) if rc == 0 else {}
            if not f.get("installed"):
                return {"error": f"cannot read it over ssh: {_last(err) or 'no answer'}"}
            latest = await self._mikrotik_latest(f["installed"], f["channel"])
            sec = []
            if latest and vkey(latest) > vkey(f["installed"]):
                sec = [v for v in between(f["installed"], latest) if await self._security_release(v)]
            return {"kind": "routeros", **f, "latest": latest, "security_releases": sec}
        if via == "homeassistant":
            st, j = await self.a.actions.reboot._ha("GET", "/api/states", timeout_s=20)
            if st != 200 or not isinstance(j, list):
                return {"error": f"Home Assistant's API did not answer (HTTP {st})"}
            ups = [{"entity": e["entity_id"],
                    "title": (e.get("attributes") or {}).get("title")
                             or (e.get("attributes") or {}).get("friendly_name") or e["entity_id"],
                    "installed": (e.get("attributes") or {}).get("installed_version"),
                    "latest": (e.get("attributes") or {}).get("latest_version")}
                   for e in j if str(e.get("entity_id", "")).startswith("update.")
                   and e.get("state") == "on"]
            st, c = await self.a.actions.reboot._ha("GET", "/api/config")
            return {"kind": "homeassistant", "os": f"Home Assistant {(c or {}).get('version', '?')}",
                    "ha_updates": ups}
        if via == "profile":
            # a kind of the owner's own (kinds.py): its version and its waiting updates, as
            # its profile reads them; reported, never paged
            K, out = self.a.kinds, {}
            prof = K.profile_of(ip)
            if prof is not None and "version" in prof.ops:
                ok, v = await K.run(self.a, ip, "version")
                if not ok:
                    return {"error": f"cannot read it: {v}"}
                out.update(kinds.version_fields(v))
            ok, v = await K.run(self.a, ip, "updates")
            if not ok:
                return {"error": f"cannot read its updates: {v}"}
            return {"kind": prof.kind if prof else "profile", "profile": True, **out,
                    "updates": kinds.update_items(v)}
        return {"error": f"unknown way to read it: {via}"}

    async def _shell(self, ip: str, cmd: str, timeout_s: float, via: str = "") -> tuple:
        """(rc, out, err) of one command on a Linux machine of this check, by the login that reads
        it: lanowl's key, else the password of secrets.yaml. rc None: no answer."""
        via = via or next((h["via"] for h in self.hosts if h["ip"] == ip), "") \
            or self.upgradable().get(ip, {}).get("via", "")
        if via == "key":
            return await self.a.actions._ssh_run(ip, cmd, timeout_s)
        return await self.a.access.ssh(ip, cmd, timeout_s=timeout_s)

    async def _docker(self, ip: str, via: str = "") -> dict:
        """The machine's running containers, as one fixed read-only command prints them
        (containers.DOCKER). A machine without Docker, or whose login may not use it, is a short
        reason in the record — never an error, never a page."""
        try:
            rc, out, err = await self._shell(ip, ct.DOCKER, 40, via)
        except Exception as e:
            log.info("updates: docker on %s: %s", ip, e)
            rc, out = None, ""
        if rc is None:
            return {"state": "error", "reason": "no answer", "containers": []}
        return ct.parse_docker(out)

    async def _apps_read(self, ip: str, d: dict, via: str = "") -> Optional[dict]:
        """What npm and pip installed in the machine's Node.js and Python containers, by one fixed
        read-only command (apppkgs.read_command: hex ids only). None when there are none; a
        container that could not be read is said so on its row."""
        targets = [(c["id"], c["runtime"]) for c in d["containers"]
                   if c.get("runtime") and c.get("state") == "running" and not ct._own(c)]
        if not targets:
            return None
        nonce = secrets.token_hex(8)
        try:
            rc, out, err = await self._shell(ip, ap.read_command(targets, nonce), 240, via)
            got = ap.parse_read(out or "", nonce) if rc is not None else {}
        except Exception as e:
            # what the containers print cannot fail the machine's morning read
            log.info("updates: packages on %s: %s: %s", ip, type(e).__name__, e)
            rc, out, err, got = None, "", type(e).__name__, {}
        for cid, rt in targets:
            got.setdefault(cid, {"runtime": rt, "projects": [], "pkgs": [], "nr": [], "ports": None,
                                 "done": False, "said": [_last(err) or "no answer"], "cut": False})
        return got

    async def _apps(self, raws: dict, before: dict, kept: frozenset = frozenset()):
        """The packages read in the containers, against OSV (apppkgs.Audit), onto each container's
        row. Which of them the internet can reach comes from the security review's last facts.
        Never raises: a failure keeps yesterday's result, marked."""
        reads = {ip: d["apps_raw"] for ip, d in raws.items() if d and d.get("apps_raw")}
        if not reads:
            return
        rows = {ip: (self.rec["hosts"].get(ip) or {}).get("containers") or [] for ip in self.rec["hosts"]}
        x = getattr(self.a, "exposure", None)
        facts = {ip: f.get("text") or "" for ip, f in ((x.rec.get("facts") or {}) if x is not None else {}).items()
                 if isinstance(f, dict) and f.get("ok")}
        try:
            res = await ap.Audit(self._http, self.rec.setdefault("apps_osv", {})).run(reads, rows, facts)
        except Exception:
            log.exception("updates: the package audit failed")
            res = {ip: {c["name"]: {"state": "error", "why": "the check failed (see lanowl's log)"}
                        for c in rows.get(ip) or [] if c["id"] in per} for ip, per in reads.items()}
        for ip, per in res.items():
            old = {c.get("name"): c for c in (before or {}).get(ip) or []}
            for c in rows.get(ip) or []:
                if c["name"] in per and (ip, c["name"]) not in kept:   # kept: read before its Update
                    o = old.get(c["name"]) or {}
                    c["apps"] = ap.carry(per[c["name"]], o.get("apps") if o.get("image_id") == c["image_id"] else None)

    async def _containers(self, raws: dict, before: Optional[dict] = None, since: float = 0.0):
        """Judge every machine's containers against their registries and OSV, one lookup per
        image for the whole run, and put the result on the machine's row. Never raises: what
        cannot be asked is a quiet "could not check" on its container. A row an Update read and
        judged again after `since` (the run's start) is kept: this run read the container before."""
        raws = {ip: d for ip, d in raws.items() if d}
        if not raws:
            return
        C = ct.Containers(self._http)
        done = await asyncio.gather(*(C.check_host(d, (before or {}).get(ip)) for ip, d in raws.items()),
                                    return_exceptions=True)
        kept: set = set()
        for (ip, d), r in zip(raws.items(), done):
            h = self.rec["hosts"].get(ip)
            if h is None:
                continue
            if isinstance(r, Exception):
                log.warning("updates: containers of %s not judged: %s", ip, r)
                r = {"state": "error", "reason": "its containers could not be checked", "containers": []}
            h["docker"] = {"state": r["state"], "reason": r["reason"]}
            cur = {c.get("name"): c for c in h.get("containers") or []}
            rows = []
            for c in r["containers"]:
                n = c.get("name")
                if since and n in cur and self._judged.get((ip, n), 0) >= since:
                    rows.append(cur[n])
                    kept.add((ip, n))
                else:
                    rows.append(c)
            h["containers"] = rows
        await self._apps(raws, before or {}, kept)

    async def _http(self, method: str, url: str, headers: Optional[dict] = None, body=None,
                    cap: int = ct.CAP) -> tuple:
        """(status, headers, body) of a registry or OSV request — (None, {}, b"") when nothing
        usable came back. The answer is read to `cap` bytes at most (more is refused); a redirect
        is followed by hand, up to 3, only to a public https name, and without the Authorization
        header once the host changes (a blob's store is not the registry)."""
        if aiohttp is None:
            return None, {}, b""
        hdrs = {"User-Agent": "lanowl", **(headers or {})}
        try:
            async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=20)) as s:
                for _ in range(4):
                    async with s.request(method, url, headers=hdrs, data=body,
                                         allow_redirects=False) as r:
                        loc = r.headers.get("Location")
                        if r.status in (301, 302, 303, 307, 308) and loc:
                            nxt = urllib.parse.urljoin(url, loc)
                            if not ct.safe_url(nxt):
                                return None, {}, b""
                            if urllib.parse.urlsplit(nxt).netloc != urllib.parse.urlsplit(url).netloc:
                                hdrs = {k: v for k, v in hdrs.items() if k.lower() != "authorization"}
                            if r.status == 303:
                                method, body = "GET", None
                            url = nxt
                            continue
                        if r.content_length is not None and r.content_length > cap:
                            return None, {}, b""
                        data = b""
                        if method != "HEAD":
                            async for chunk in r.content.iter_chunked(65536):
                                data += chunk
                                if len(data) > cap:
                                    return None, {}, b""
                        return r.status, {k.lower(): v for k, v in r.headers.items()}, data
        except Exception as e:
            log.info("updates: %s %s: %s", method, url.split("?")[0], type(e).__name__)
        return None, {}, b""

    async def _fetch(self, url: str) -> Optional[str]:
        if aiohttp is None:
            return None
        try:
            async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=15)) as s:
                async with s.get(url) as r:
                    return await r.text() if r.status == 200 else None
        except Exception:
            return None

    async def _mikrotik_latest(self, installed: str, channel: str) -> str:
        major = vkey(installed)[:1]
        if not major:
            return ""
        name = (f"NEWESTa7.{channel or 'stable'}" if major[0] >= 7
                else f"NEWEST6.{channel or 'long-term'}")
        cache = self.rec.setdefault("latest", {})
        hit = cache.get(name)
        if hit and time.time() - hit["ts"] < 6 * 3600:
            return hit["v"]
        text = await self._fetch(f"{MIKROTIK}/{name}")
        v = (text or "").split()[0] if text and text.split() else ""
        if v:
            cache[name] = {"v": v, "ts": time.time()}
        return v or (hit or {}).get("v", "")

    async def _esxi_table(self) -> tuple:
        """(rows, why): Broadcom's build table, read at most every 6 hours; the last good one
        when it does not answer. `why` says why there is none at all."""
        c = self.rec.setdefault("esxi_table", {})
        if c.get("rows") and time.time() - float(c.get("ts") or 0) < ESXI_TABLE_S:
            return c["rows"], ""
        st, _, body = await self._http("GET", ESXI_BUILDS, cap=ESXI_TABLE_CAP)
        rows = parse_esxi_builds(body.decode("utf-8", "replace")) if st == 200 else []
        if rows:
            c.update(rows=rows, ts=time.time())
            return rows, ""
        if c.get("rows"):
            return c["rows"], ""
        return [], (f"Broadcom's build table did not answer (HTTP {st})" if st and st != 200
                    else "Broadcom's build table did not answer" if not st
                    else "Broadcom's build table has no build lanowl can read")

    async def _esxi_advisories(self, url: str) -> Optional[dict]:
        """What a release's notes name ({"vmsa", "cve"}), None when they could not be read
        (asked again at the next check). Kept for 30 days: published notes rarely change."""
        cache = self.rec.setdefault("esxi_notes", {})
        hit = cache.get(url)
        if hit and time.time() - float(hit.get("ts") or 0) < 30 * 86400:
            return hit
        st, _, body = await self._http("GET", url, cap=ESXI_NOTES_CAP)
        if st != 200:
            return hit
        cache[url] = {**esxi_ids(body.decode("utf-8", "replace")), "ts": time.time()}
        return cache[url]

    async def _esxi_level(self, version: str, build: str) -> dict:
        """The installed build against Broadcom's table: the newest release of its line, the
        releases since (each with the advisories its notes name; None: not read), and why it
        could not be judged."""
        if not build:
            return {"esxi_table": "its build could not be read"}
        rows, why = await self._esxi_table()
        if not rows:
            return {"esxi_table": why}
        newer = esxi_newer(version, build, rows)
        own = next((r for r in rows if r["build"] == build), None)
        if not any(vkey(r["line"])[:2] == vkey(version)[:2] for r in rows):
            return {"esxi_table": f"Broadcom's build table lists no ESXi {'.'.join(map(str, vkey(version)[:2]))}"}
        read = [r for r in newer if r["notes"]][:ESXI_NOTES_MAX]
        ids = await asyncio.gather(*(self._esxi_advisories(r["notes"]) for r in read))
        by = {r["build"]: i for r, i in zip(read, ids)}
        behind = []
        for r in newer:
            i = by.get(r["build"])
            behind.append({**{k: r[k] for k in ("name", "date", "build", "notes")},
                           "security": None if i is None else (i.get("vmsa") or i.get("cve") or [])})
        return {"esxi_table": "", "esxi_name": own["name"] if own else "",
                "esxi_latest": behind[0] if behind else None, "esxi_behind": behind}

    async def _reolink_json(self, url: str):
        st, _, body = await self._http("GET", url, cap=REOLINK_CAP)
        if st != 200:
            return st, None
        try:
            return st, json.loads(body.decode("utf-8", "replace"))
        except (ValueError, RecursionError):
            return st, None

    async def _reolink_level(self, model: str, hw: str, fw: str) -> dict:
        """A Reolink's firmware against Reolink's download list for its exact hardware:
        {"rlk_table": why it could not be judged, "rlk_latest": the newer one or None,
        "rlk_newest"}. Both lists are kept a while; the last good one when Reolink does not answer."""
        c = self.rec.setdefault("reolink_hw", {})
        if not c.get("rows") or time.time() - float(c.get("ts") or 0) > REOLINK_HW_S:
            st, js = await self._reolink_json(REOLINK_HW)
            rows = parse_reolink_hw(js)
            if rows:
                c.update(rows=rows, ts=time.time())
            elif not c.get("rows"):
                return {"rlk_table": f"Reolink's download list did not answer{f' (HTTP {st})' if st else ''}"}
        m = reolink_match(c["rows"], model, hw)
        if m is None:
            return {"rlk_table": f"Reolink's download list has no {model} with hardware {hw}"}
        fc = self.rec.setdefault("reolink_fw", {})
        k = f"{m[0]}:{m[1]}"
        hit = fc.get(k)
        if not hit or time.time() - float(hit.get("ts") or 0) > REOLINK_FW_S:
            st, js = await self._reolink_json(REOLINK_FW.format(p=m[0], h=m[1]))
            fws = parse_reolink_fw(js, hw)
            if fws:
                hit = fc[k] = {"list": fws[:5], "ts": time.time()}
            elif not hit:
                return {"rlk_table": f"Reolink lists no firmware lanowl can read for the {model} ({hw})"}
        newest = hit["list"][0]
        lat = None
        if rlk_key(newest["version"]) > rlk_key(fw):
            lat = {**newest, "security": bool(REOLINK_SEC.search(newest.get("notes") or ""))}
        return {"rlk_table": "", "rlk_newest": newest["version"], "rlk_latest": lat}

    async def _security_release(self, version: str) -> bool:
        """Does MikroTik's changelog for `version` speak of security? Cached for good: a
        published changelog does not change."""
        cl = self.rec["changelogs"]
        if version not in cl:
            text = await self._fetch(f"{MIKROTIK}/{version}/CHANGELOG")
            if text is None:
                return False            # not cached: asked again tomorrow
            cl[version] = bool(SECURITY_WORDS.search(text))
        return cl[version]

    def _track_first_seen(self):
        """When each security update was first seen pending, per host: "not installed after
        2 days" needs a start. A package that left the list starts over if it comes back."""
        now = time.time()
        fs = self.rec["first_seen"]
        for ip, h in self.rec["hosts"].items():
            if h.get("kind") != "linux":
                continue
            cur = {u["pkg"] for u in h.get("updates") or [] if u.get("security")}
            old = fs.get(ip) or {}
            fs[ip] = {p: old.get(p, now) for p in cur}

    async def _insecure_ports(self) -> dict:
        """{ip: [port, …]} of every site's devices — a remote site's through its tunnel — and of
        the hosts this check reads, answering on telnet or ftp. Two connections each, whatever
        its `scan` says: that switch is for nmap, which some devices do not survive."""
        ips = [d.ip for d in self.a.inv.devices if on_own_network(self.a.cfg, d.ip)]
        ips += [h["ip"] for h in self.hosts if h["ip"] not in ips]

        async def one(ip, port):
            return ip, port, (await probes.tcp_check(ip, port, 1200)).ok
        res = await asyncio.gather(*(one(ip, p) for ip in ips for p in INSECURE))
        out: dict = {}
        for ip, port, ok in res:
            if ok:
                out.setdefault(ip, []).append(port)
        return out

    # --- findings ---------------------------------------------------------------------
    def findings(self, now: Optional[float] = None) -> list:
        """[{key, ip, page, text}] — `page`: one of the owner's four rules."""
        now = now or time.time()
        out = []
        for ip, h in self.rec["hosts"].items():
            who = label(h.get("name") or self._name(ip), ip)
            if h.get("error"):
                out.append({"key": f"err:{ip}", "ip": ip, "page": False,
                            "text": f"{who}: not checked — {h['error']}"})
                continue
            if h.get("kind") == "linux":
                rs = h.get("reboot_since")
                if rs:
                    age = now - rs
                    pk = ", ".join(h.get("reboot_pkgs") or [])[:120]
                    out.append({"key": f"reboot:{ip}", "ip": ip, "page": age > REBOOT_PAGE_S,
                                "fp": [f"since {int(rs)}"],
                                "text": f"{who}: reboot pending for {fmt_s(age)}"
                                        + (f" ({pk})" if pk else "")})
                sec = [u["pkg"] for u in h.get("updates") or [] if u.get("security")]
                if sec:
                    oldest = min((self.rec["first_seen"].get(ip) or {}).get(p, now) for p in sec)
                    out.append({"key": f"secupd:{ip}", "ip": ip,
                                "page": now - oldest > SECURITY_PAGE_S, "fp": sorted(set(sec)),
                                "text": f"{who}: {plural(len(sec), 'security update')} not installed "
                                        f"for {fmt_s(now - oldest)} — {', '.join(sec[:6])}"
                                        + ("…" if len(sec) > 6 else "")})
                la = h.get("lists_ts")
                if la and now - la > LISTS_STALE_S:
                    # a box whose last `apt update` was months ago: its "0 updates" says
                    # nothing at all
                    out.append({"key": f"lists:{ip}", "ip": ip, "page": False,
                                "text": f"{who}: its package lists are {fmt_s(now - la)} old — "
                                        "it has not looked for updates since, so what is "
                                        "waiting is unknown"})
                rest = [u for u in h.get("updates") or [] if not u.get("security")]
                held = [u for u in rest if u.get("phased")]
                # the packages are its fingerprint, as for security updates: an accepted
                # "updates waiting" comes back when a new package joins the list
                rfp = sorted({u["pkg"] for u in rest})
                if rest:
                    out.append({"key": f"upd:{ip}", "ip": ip, "page": False, "fp": rfp,
                                "text": f"{who}: {plural(len(rest) - len(held), 'update')} waiting"
                                        + (f" + {len(held)} held back by Ubuntu's phased "
                                           f"rollout ({_by_itself(len(held), 'comes', 'come')})" if held else "")}
                               if len(rest) > len(held) else
                               {"key": f"upd:{ip}", "ip": ip, "page": False, "fp": rfp,
                                "text": f"{who}: {plural(len(held), 'update')} held back by Ubuntu's "
                                        f"phased rollout — {_by_itself(len(held), 'installs', 'install')} "
                                        "in a few days"})
                for c in h.get("containers") or []:
                    out += ct.container_findings(ip, who, c) + ap.findings(ip, who, c)
            elif h.get("kind") == "routeros":
                inst, lat = h.get("installed", ""), h.get("latest", "")
                if lat and vkey(lat) > vkey(inst):
                    sec = h.get("security_releases") or []
                    out.append({"key": f"ros:{ip}:{lat}", "ip": ip, "page": bool(sec), "fp": [lat],
                                "text": f"{who}: RouterOS {inst} → {lat}"
                                        + (f" — {', '.join(sec)} "
                                           f"{'was a security release' if len(sec) == 1 else 'were security releases'}"
                                           if sec else "")})
                if h.get("fw_new") and h.get("fw") and h["fw_new"] != h["fw"]:
                    out.append({"key": f"fw:{ip}", "ip": ip, "page": False, "fp": [h["fw_new"]],
                                "text": f"{who}: RouterBOARD firmware {h['fw']} → {h['fw_new']}"})
            elif h.get("kind") == "esxi" and h.get("esxi_latest"):
                # pages, once for each newest build, when a release it misses fixed a vulnerability
                lat, beh = h["esxi_latest"], h.get("esxi_behind") or []
                out.append({"key": f"esxi:{ip}:{lat['build']}", "ip": ip, "page": bool(esxi_security(beh)),
                            "fp": [lat["build"]], "text": f"{who}: {esxi_words(h)}"})
            elif h.get("kind") == "reolink" and h.get("rlk_latest"):
                # pages, once for each newer version, when its notes name a security fix
                lat = h["rlk_latest"]
                out.append({"key": f"rlk:{ip}:{lat['version']}", "ip": ip, "page": bool(lat.get("security")),
                            "fp": [lat["version"]], "text": f"{who}: {reolink_words(h)}",
                            # the same model, hardware and version on several devices: told as one
                            "group": f"{h.get('model')}|{h.get('hardware')}|{h.get('firmware')}|{lat['version']}",
                            "model": h.get("model"), "words": reolink_words(h),
                            "_name": h.get("name") or self._name(ip)})
            elif h.get("profile"):
                ups = h.get("updates") or []
                if ups:
                    names = ", ".join(u["pkg"] for u in ups[:6]) + ("…" if len(ups) > 6 else "")
                    out.append({"key": f"upd:{ip}", "ip": ip, "page": False,
                                "fp": sorted({u["pkg"] for u in ups}),
                                "text": f"{who}: {plural(len(ups), 'update')} waiting — {names}"})
            elif h.get("kind") == "homeassistant":
                for u in self._ha_own(h):
                    out.append({"key": f"ha:{u['entity']}", "ip": ip, "page": False,
                                "fp": [str(u.get("latest") or "")],
                                "text": f"{u['title']}: {u.get('installed')} → {u.get('latest')} "
                                        "(Home Assistant)"})
        for ip, ports in (self.rec.get("ports") or {}).items():
            for p in ports:
                out.append({"key": f"port:{ip}:{p}", "ip": ip, "page": True, "fp": [],
                            "text": f"{label(self._name(ip), ip)}: {INSECURE.get(p, p)} (port {p}) "
                                    "is open — its logins travel unencrypted"})
        for ip, vs in (self.rec["scan"].get("found") or {}).items():
            # each CVE checked against the machine's own build or NVD, then read by the model
            # (cves.py); only one that APPLIES pages
            app = self.applying(ip)
            who = label(self._name(ip), ip)
            why = ""
            if app:
                top = max(app, key=lambda x: x[0].get("cvss") or 0)
                why = str(top[1].get("why") or "")
                text = (f"{who}: {plural(len(app), 'known vulnerability', 'known vulnerabilities')} "
                        f"≥ CVSS {CVSS_PAGE:g} appl{'ies' if len(app) == 1 else 'y'} — worst "
                        f"{top[0]['id']} ({top[0]['cvss']:g}) in "
                        f"{top[0]['product'] or 'port ' + str(top[0]['port'])}: {why}")
            else:
                text = f"{who}: {self.cve_words(ip)}"
            out.append({"key": f"cve:{ip}", "ip": ip, "page": bool(app), "text": text,
                        # kept apart too, so Telegram can quote the reason under the fact
                        **({"why": why} if why else {}),
                        "fp": sorted({x["id"] for x, _ in app})})
        # the owner's dismissals: out of the list, paging nothing, while nothing new — a
        # non-urgent one as much as one that matters (the Security tab is one list, and its
        # Dismiss works on every row)
        dis = self.rec.get("dismissed") or {}
        for f in out:
            d = dis.get(f["key"])
            if d is not None and not set(f.get("fp") or []) - set(d.get("fp") or []):
                f["page"] = f["say"] = False
                f["dismissed"] = {"ts": d["ts"], "note": d.get("note") or ""}
        return out

    # --- the owner's dismissals -----------------------------------------------------------
    # Accept what is left to decide, one by one, as known. It leaves "To decide"
    # and stops paging until something NEW shows up for it: a new vulnerability or version
    # on that device at a scan, a new security package, a new pending reboot, a newer
    # RouterOS release. An insecure port (a telnet left open) stays dismissed until undone.
    def dismiss(self, key: str, note: str = "", by: str = "owner") -> dict:
        f = next((x for x in self.findings() if x["key"] == key), None)
        if f is None:
            return {"ok": False, "error": "that finding is not there any more"}
        if f.get("dismissed"):
            return {"ok": True, "already": True}
        note = " ".join(str(note or "").split())[:300]
        self.rec["dismissed"][key] = {"ts": time.time(), "by": by, "note": note,
                                      "fp": f.get("fp") or [], "text": f["text"]}
        self._save()
        log.info("updates: %s dismissed by the %s%s", key, by, f" — {note}" if note else "")
        return {"ok": True}

    def undismiss(self, key: str, by: str = "owner") -> dict:
        if self.rec["dismissed"].pop(key, None) is None:
            return {"ok": False, "error": "it is not dismissed"}
        self._save()
        log.info("updates: %s back in what matters (undone by the %s)", key, by)
        return {"ok": True}

    def _prune_dismissed(self, findings: list):
        """After a check or a scan: a dismissal whose finding brought something new is
        lifted, one whose finding went away is dropped (it would be new if it came back) —
        but a port's lasts until the owner undoes it, and a host that could not be read
        keeps its own."""
        cur = {f["key"]: f for f in findings}
        broken = {ip for ip, h in self.rec["hosts"].items() if h.get("error")}
        for key, d in list(self.rec["dismissed"].items()):
            f = cur.get(key)
            if f is not None and not f.get("dismissed"):
                new = sorted(set(f.get("fp") or []) - set(d.get("fp") or []))
                del self.rec["dismissed"][key]
                log.info("updates: %s back in what matters — something new: %s", key,
                         ", ".join(new)[:200])
            elif f is None and not key.startswith("port:") and key.split(":")[1] not in broken:
                del self.rec["dismissed"][key]
                log.info("updates: %s dismissal dropped — the finding went away", key)

    # --- what each scan match turned out to be (cves.py) ----------------------------
    CVE_WORDS = (("applies", "applies", "apply"), ("unclear", "can't be judged", "can't be judged"),
                 ("not_applicable", "doesn't apply here", "don't apply here"),
                 ("not_affected", "outside the affected versions", "outside the affected versions"),
                 ("fixed", "fixed in its build", "fixed in its build"))

    def verdict_of(self, ip: str, m: dict) -> dict:
        """{v, why, by, url?}: the check's verdict, or — before it has run on this scan — the
        version rule: a vague or backported version is unclear, the rest applies."""
        c = getattr(self.a, "cves", None)
        v = c.verdict(ip, m) if c is not None else None
        if v:
            return v
        if not str(m.get("id") or "").startswith("CVE-"):
            return {"v": "ref", "by": "code", "why": "an exploit or advisory reference with no CVE id: not judged"}
        u = self.unconfirmed(ip, m)
        return ({"v": "unclear", "by": "code", "why": u} if u else
                {"v": "applies", "by": "code", "why": "matches its version — not checked yet"})

    def matches(self, ip: str) -> list:
        """The scan's matches on one machine, once per id: Samba's CVEs come once for port 139
        and again for 445 (the ports kept together, for the page)."""
        out: dict = {}
        for x in (self.rec["scan"].get("found") or {}).get(ip) or []:
            k = str(x.get("id") or "")
            if k in out:
                out[k]["ports"] = sorted(set(out[k]["ports"]) | {x.get("port")})
            else:
                out[k] = {**x, "ports": [x.get("port")]}
        return list(out.values())

    def applying(self, ip: str) -> list:
        """[(match, verdict)] of the CVEs at CVSS 7+ that apply on this machine — what pages."""
        return [(x, v) for x in self.matches(ip)
                for v in [self.verdict_of(ip, x)]
                if v["v"] == "applies" and (x.get("cvss") or 0) >= CVSS_PAGE]

    def cve_words(self, ip: str) -> str:
        vs = self.matches(ip)
        n: dict = {}
        for x in vs:
            k = self.verdict_of(ip, x)["v"]
            n[k] = n.get(k, 0) + 1
        cves = sum(v for k, v in n.items() if k != "ref")
        parts = [f"{n[k]} {one if n[k] == 1 else many}" for k, one, many in self.CVE_WORDS if n.get(k)]
        return (f"none of its {cves} CVE match{'' if cves == 1 else 'es'} ≥ CVSS {CVSS_PAGE:g} applies"
                if not n.get("applies") else f"{cves} CVE match{'' if cves == 1 else 'es'}") + \
            (f" — {', '.join(parts)}" if parts else "") + \
            (f"; {n['ref']} exploit reference{'' if n['ref'] == 1 else 's'} without a CVE id" if n.get("ref") else "")

    def after_cves(self, reason: str):
        """The check has worked out what applies (cves.py): one message for the
        machines with a CVE that applies and was not announced before."""
        found = self.rec["scan"].get("found") or {}
        seen = self.rec.setdefault("announced_cve", {})
        conf = {ip: {x["id"] for x, _ in self.applying(ip)} for ip in found}
        dis = {f["ip"] for f in self.findings() if f["key"].startswith("cve:") and f.get("dismissed")}
        new_ips = [ip for ip, ids in conf.items() if ids - set(seen.get(ip) or []) and ip not in dis]
        # Announced stays announced while the scan still matches it on that machine: the model's
        # reading of the same facts can flip between two checks, and a flip (applies → doesn't
        # → applies) would page the same CVE twice in ten minutes.
        # A CVE the scan no longer finds there (the machine was updated) is forgotten.
        self.rec["announced_cve"] = {
            ip: sorted(ids) for ip in found
            for ids in [(set(seen.get(ip) or []) & {str(x.get("id")) for x in found[ip]}) | conf[ip]] if ids}
        self._prune_dismissed(self.findings())
        self._save()
        if not new_ips:
            return
        fs = [f for f in self.findings() if f["key"].startswith("cve:") and f["ip"] in new_ips]
        self.a._emit_telegram("digest", (
            f"🛡 <b>{'Monthly vulnerability scan' if 'scan' in reason else 'Known vulnerabilities'}</b> — "
            f"{plural(len(new_ips), 'device')} with a known vulnerability that applies (CVSS ≥ {CVSS_PAGE:g})\n\n"
            + tg_items(fs[:12])
            + "\n\n<i>Each one checked against the machine's own build or NVD, then read by the model. "
              "Every match, with why, is on the dashboard: Maintenance → Deep scan.</i>"),
            event={"category": "maintenance"})

    def unconfirmed(self, ip: str, v: dict) -> str:
        """Why a version match cannot be trusted, or "" when it can — the rule before the
        check of cves.py has run on a scan."""
        prod = str(v.get("product") or "")
        ver = str(v.get("version") or (prod.split()[-1] if prod.split() else ""))
        if DISTRO_BUILD.search(f"{prod} {ver}"):
            return "a Debian/Ubuntu build — its security fixes are backported without a new version"
        kind = (self.rec["hosts"].get(ip) or {}).get("kind")
        if kind == "linux":
            return "a Debian/Ubuntu machine — its security updates are read from apt every day instead"
        if kind == "esxi":
            # its sshd says "9.8" for VMware's 9.8p1 — the regreSSHion fix itself matched
            return "VMware's own build — patched by ESXi updates; nmap sees '9.8' for 9.8p1"
        if prod.lower().startswith(GENERIC_PRODUCTS) or len(re.findall(r"\d+", ver)) < 2:
            return "only the major version is known, which matches every CVE that line ever had"
        return ""

    async def _announce(self, findings: list):
        """One message for the daily findings that page and were not announced before. One
        that goes away is forgotten, so it pages again if it ever comes back. The scan's own
        findings are the scan's to announce (scan), once a month."""
        # `say`: told once too, though not red on the dashboard (a container's new version)
        pages = [f for f in findings if (f["page"] or f.get("say")) and not f["key"].startswith("cve:")]
        known = set(self.rec.get("announced") or [])
        new = [f for f in pages if f["key"] not in known]
        # a dismissed one counts as announced: undoing it later does not page it again
        self.rec["announced"] = sorted({f["key"] for f in pages}
                                       | {f["key"] for f in findings if f.get("dismissed")})
        # a critical advisory about a container is a message of its own, one per container
        crit = [f for f in new if f.get("critical")]
        new = [f for f in new if not f.get("critical")]
        # the packages inside the containers, the first time they are checked: one summary of all
        # of it (apppkgs.first_summary), in place of one message per package
        if not self.rec.get("apps_first") and any((c.get("apps") or {}).get("state") == "ok"
                                                  for h in self.rec["hosts"].values() for c in h.get("containers") or []):
            self.rec["apps_first"] = time.time()
            text = ap.first_summary(self.rec["hosts"], self._name)
            if text:
                self.a._emit_telegram("digest", text, event={"category": "security"})
            crit = [f for f in crit if not f.get("pkg")]
        for group in _by_container(crit):
            self.a._emit_telegram("critical", self._critical_text(group), event={"category": "security"})
        new = merge_models(new)
        if not new:
            return
        self.a._emit_telegram("digest", (
            f"🛡 <b>Updates &amp; security</b> — {len(new)} new\n\n"
            + tg_items(new[:12])
            + (f"\n…and {len(new) - 12} more" if len(new) > 12 else "")
            + "\n\n<i>Everything else is on the dashboard, under Security.</i>"), event={"category": "maintenance"})

    def _critical_text(self, group: list) -> str:
        """One container's new critical advisories, as the message of its own."""
        f0 = group[0]
        if f0.get("pkg"):
            return self._critical_pkg_text(group)
        head = (f"{blabel(self._name(f0['ip']), f0['ip'])}: container {_html(f0['container'])} runs "
                f"{_html(f0['running'])} ({_html(f0['image'])})")
        lines = []
        for f in group:
            a = f["advisory"]
            lines.append(f"• {_html(a['id'])}" + (f" (CVSS {a['score']:g})" if a.get("score") else "")
                         + (f" — {_html(a['summary'])}" if a.get("summary") else ""))
        hint = next((f["hint"] for f in group if f.get("hint")), "")
        return (f"🔴 <b>Critical advisory</b>\n\n{head}\n" + "\n".join(lines)
                + (f"\n<code>{_html(hint)}</code>" if hint else "")
                + "\n\n<i>From OSV.dev, for the version it runs. lanowl updates a container only "
                  "with your approval.</i>")

    def _critical_pkg_text(self, group: list) -> str:
        """One container's packages with a new critical advisory that has a fix, used by a flow
        the internet reaches (apppkgs.told): the message of its own."""
        f0 = group[0]
        lines = []
        for f in group:
            v = f["pkg"]
            lines.append(f"• {_html(v['name'])} {_html(v['version'])} ({ap._kind(v)}): {_html(v['id'])}"
                         + (f" (CVSS {v['score']:g})" if v.get("score") else "")
                         + (f" — {_html(v['summary'])}" if v.get("summary") else "")
                         + (f" (+{v['n'] - 1} more)" if v.get("n", 1) > 1 else "")
                         + f"\n  {_html(v['how'])}"
                         + (f"\n  in {_html(', '.join(v['modules']))}" if v.get("modules") else "")
                         + (f"; reached from the internet by {_html(', '.join(v['via']))}" if v.get("via") else ""))
        return (f"🔴 <b>Critical advisory</b>\n\n{blabel(self._name(f0['ip']), f0['ip'])}: container "
                f"{_html(f0['container'])} ({_html(f0['image'])})\n" + "\n".join(lines)
                + "\n\n<i>From OSV.dev, for the version installed. lanowl changes no package: an update "
                  "of a module can change how what uses it behaves.</i>")

    # --- the monthly scan -----------------------------------------------------------------
    async def scan(self, reason: str = "scheduled") -> dict:
        """nmap -sV --script vulners over every site's devices whose `scan` is on (model.
        scan_state); CVSS >= 7 kept. Slow on purpose (-T3, one run a month): cheap IoT has been
        known to fall over under -sV, so the owner picks which devices, and without a choice
        the security and iot groups are left out, as for nmap_service."""
        ips = [d.ip for d in self.a.inv.devices if scan_state(self.a.cfg, d)[0]]
        t0 = time.time()
        log.info("updates: vulnerability scan of %d device(s) (%s)", len(ips), reason)
        rc, out, err = await _exec(
            ["nmap", "-sT", "-sV", "-Pn", "-T3", "--top-ports", str(self.scan_top),
             "--script", "vulners", "--script-args", f"mincvss={CVSS_PAGE:g}", "-oX", "-"] + ips,
            timeout_s=3600)
        s = self.rec["scan"]
        if rc is None or rc != 0 or "<nmaprun" not in (out or ""):
            s.update(ts=t0, error=f"nmap failed: {_last(err) or f'rc {rc}'}")
            self._save()
            log.warning("updates: the scan failed: %s", s["error"])
            return s
        found = parse_vulners(out)
        s.update(ts=t0, done=time.time(), devices=len(ips), found=found)
        s.pop("error", None)
        self._prune_dismissed(self.findings())
        self._save()
        log.info("updates: scan done in %.0f min — %d device(s) with CVSS ≥ %g; checking each match",
                 (time.time() - t0) / 60, len(found), CVSS_PAGE)
        # each match checked (cves.py), which announces what applies — a version match
        # alone does not page
        c = getattr(self.a, "cves", None)
        if c is not None:
            await c.verify("after the monthly scan")
        else:
            self.after_cves("after the monthly scan")
        return s

    # --- installing them: the apt_upgrade action (actions.py) ----------------------
    def upgradable(self) -> dict:
        """ip -> {via, risk}: the hosts whose updates may be installed with a button."""
        c = (((self.a.cfg.get("actions") or {}).get("catalog") or {}).get("apt_upgrade") or {})
        return {str(ip): dict(v or {}) for ip, v in (c.get("hosts") or {}).items()
                if (v or {}).get("via") in ("key", "password")}

    async def _remote(self, ip: str, cmd: str, timeout_s: float, root_cmd: bool = False) -> tuple:
        """`via: key` logs in as root (a VPS); `via: password` with its login from secrets.yaml, and
        `root_cmd` runs it through sudo -S with the same password."""
        via = self.upgradable().get(ip, {}).get("via")
        if via == "key":
            return await self.a.actions._ssh_run(ip, cmd, timeout_s, root=root_cmd)
        if root_cmd:
            cmd = f"sudo -S -p '' sh -c {_sq(cmd)}"
        return await self.a.access.ssh(ip, cmd, sudo_pw=root_cmd, timeout_s=timeout_s)

    async def upgrade_check(self, ip: str, name: str) -> dict:
        # lists older than a day are refreshed first: what is waiting can only be known then
        rc, out, err = await self._remote(
            ip, "find /var/lib/apt/lists -maxdepth 0 -mmin +1440 | grep -q . && "
                "apt-get update -q >/dev/null 2>&1; true", 300, root_cmd=True)
        rc, out, err = await self._remote(ip, LINUX, 60)
        if rc is None or "OS=" not in (out or ""):
            return {"ok": False, "note": f"cannot read {name} over ssh: {_last(err) or 'no answer'}"}
        f = parse_linux(out)
        # what the page listed (the morning's reading), then the row brought up to date: an
        # unattended upgrade half an hour after the morning check would otherwise leave the
        # page offering it all day — three presses, three "nothing to update"
        before = {u["pkg"]: u for u in (self.rec["hosts"].get(ip) or {}).get("updates") or []}
        read_at = (self.rec["hosts"].get(ip) or {}).get("ts")
        self._refresh_host(ip, f)
        now = [u for u in f["updates"] if not u.get("phased")]
        held = len(f["updates"]) - len(now)
        n, sec = len(now), sum(1 for u in now if u["security"])
        if not n:
            gone = sorted(set(before) - {u["pkg"] for u in f["updates"]})
            since = ""
            if gone:
                how = await self._installed_how(ip, gone)
                since = (f" — {', '.join(gone[:4])}{'…' if len(gone) > 4 else ''}, listed at "
                         f"{time.strftime('%H:%M', time.localtime(read_at)) if read_at else 'the last check'}, "
                         f"{'were' if len(gone) > 1 else 'was'} installed afterwards"
                         + (f", {how}" if how else "") + ". The list is up to date now")
            return {"ok": False, "note": f"{name} has nothing to update{since}"
                                         + (f" — {held} held back by Ubuntu's phased rollout, "
                                            f"{_by_itself(held, 'installs', 'install')}" if held else "")}
        chk = {"ok": True, "note": f"{plural(n, 'update')} waiting ({sec} security)", "before": n,
               "risk": []}
        plan = await self.a.backups.snapshot_plan(ip)
        if plan is not None:
            if plan.get("error"):
                return {"ok": False, "note": f"{plan['error']} — no snapshot, no update"}
            for sname in plan["replace"]:
                chk["risk"].append(f"its VM already has lanowl's snapshot {sname} — "
                                   "approving REMOVES it and takes a new one")
            for sname in plan["keep"]:
                chk["risk"].append(f"its VM also has the snapshot '{sname}' (not lanowl's) "
                                   "— it is kept")
            chk["snap_replace"] = plan["replace"]
        return chk

    def _refresh_host(self, ip: str, f: dict):
        """One machine's row re-read outside the daily check (an Update's pre-check)."""
        h = dict(self.rec["hosts"].get(ip) or {})
        for k in ("updates", "reboot_since", "reboot_pkgs", "lists_ts"):
            h.pop(k, None)
        h.update({"kind": "linux", **f, "ts": time.time()})
        h.pop("error", None)
        self.rec["hosts"][ip] = h
        self._track_first_seen()
        self._save()

    async def _installed_how(self, ip: str, pkgs: list) -> str:
        """"at 06:59, by Ubuntu's automatic security updates" — from the machine's apt history,
        or "" when it does not say."""
        pat = "|".join(re.escape(p) for p in pkgs[:12])
        # apt writes the MACHINE's local time: the VPS runs on UTC, so its "06:59" was 08:59
        # here — said as "06:59" beside the check's "06:30" it read as half an hour later
        cmd = (f"grep -h -B4 -E 'Upgrade:.*[ ,]({pat})[: ]' /var/log/apt/history.log 2>/dev/null "
               "| grep -E '^(Start-Date|Commandline):' | tail -2; echo \"TZ=$(date +%z)\"")
        try:
            rc, out, _ = await self._remote(ip, cmd, 30)
        except Exception:
            return ""
        m = re.search(r"Start-Date:\s*(\d{4})-(\d\d)-(\d\d)\s+(\d\d):(\d\d):(\d\d)", out or "")
        c = re.search(r"Commandline:\s*(\S+)", out or "")
        z = re.search(r"TZ=([+-])(\d\d)(\d\d)", out or "")
        if not m:
            return ""
        off = (1 if not z or z.group(1) == "+" else -1) * (int(z.group(2)) * 3600 + int(z.group(3)) * 60) if z else 0
        at = calendar.timegm(tuple(int(x) for x in m.groups()) + (0, 0, 0)) - off
        day = "" if time.strftime("%m-%d", time.localtime(at)) == time.strftime("%m-%d") else \
            time.strftime(" on %d/%m", time.localtime(at))
        who = ("by Ubuntu's automatic security updates (unattended-upgrades)" if c and "unattended" in c.group(1)
               else "by lanowl's own Update" if c and "systemd-run" in (out or "")
               else f"by {c.group(1).rsplit('/', 1)[-1]}" if c else "")
        return f"at {time.strftime('%H:%M', time.localtime(at))}{day}" + (f", {who}" if who else "")

    async def upgrade_run(self, ip: str, name: str, chk: dict) -> dict:
        # systemd-run: dpkg runs as a unit of its own, so an ssh link that drops halfway cannot
        # leave it half-configured. Config files kept as they are; needrestart only LISTS
        # (NEEDRESTART_MODE=l) — nothing is restarted behind the owner's back.
        cmd = ("systemd-run --wait --collect --quiet --unit=lanowl-apt-upgrade-$(date +%s) "
               "--setenv=DEBIAN_FRONTEND=noninteractive --setenv=NEEDRESTART_MODE=l "
               "sh -c 'apt-get update -q && apt-get -y -q -o Dpkg::Options::=--force-confdef "
               "-o Dpkg::Options::=--force-confold --with-new-pkgs upgrade'; echo RC=$?")
        self.a.actions.step("installing the updates")
        watch = asyncio.ensure_future(self._apt_watch(ip, time.time(), int(chk.get("before") or 0)))
        try:
            rc, out, err = await self._remote(ip, cmd, 2700, root_cmd=True)   # a Pi Zero, months behind
        finally:
            watch.cancel()
        self.a.actions.step("reading what is left")
        m = re.search(r"RC=(\d+)", out or "")
        if rc is None or not m:
            return {"ok": False, "ran": rc is not None,
                    "error": f"the upgrade did not report back: {_last(err) or f'rc {rc}'}"}
        rc2, out2, _ = await self._remote(ip, LINUX, 60)
        f = parse_linux(out2) if rc2 == 0 else {"updates": []}
        held = sum(1 for u in f.get("updates") or [] if u.get("phased"))
        left = len(f.get("updates") or []) - held
        done = max(0, int(chk.get("before") or 0) - left - held)
        # the runner proposes the reboot from this flag (actions._reboot_after); the words only say it
        pend = bool(f.get("reboot_since"))
        tail = f"; a reboot finishes {'it' if done == 1 else 'them'}" if pend else ""
        if m.group(1) != "0":
            return {"ok": False, "ran": True,
                    "error": f"apt-get failed (exit {m.group(1)}) — {done} installed, {left} left"
                             + ("\nA reboot is pending" if pend else "")}
        self.start("after an upgrade")          # the dashboard's list, at once
        said = (f"{plural(done, 'package')} updated" + (f", {left} left" if left else "")
                + (f", {held} held back by Ubuntu's phased rollout ({_by_itself(held, 'comes', 'come')})"
                   if held else ""))
        return {"ok": True, "ran": True, "result": said + tail, "updated": said,
                "reboot_pending": pend}

    async def _apt_watch(self, ip: str, since: float, total: int):
        """While apt runs: its latest line and how many packages are set up, read from the
        machine's own journal (the systemd-run unit's output) — the page's proof that it is not
        stuck. A machine too busy to answer is said so; the last good line is kept."""
        cmd = (f"journalctl -u 'lanowl-apt-upgrade-*' --since @{int(since) - 5} -o cat "
               "--no-pager | awk 'NF {last = $0} /^Setting up / {n++} "
               "END {print \"N=\" n + 0; print last}'")
        while True:
            await asyncio.sleep(APT_WATCH_S)
            try:
                rc, out, err = await self._remote(ip, cmd, 20, root_cmd=True)
            except Exception as e:                # never the upgrade's problem
                rc, out, err = None, "", str(e)
            lines = (out or "").strip().splitlines()
            m = re.fullmatch(r"N=(\d+)", lines[0].strip()) if lines else None
            if rc == 0 and m:
                self.a.actions.progress(text=lines[1].strip() if len(lines) > 1 else "",
                                        n=int(m.group(1)), of=total)
            else:
                self.a.actions.progress(error="no answer from it right now")

    # --- a container: the container_update action (actions.py) ---------------------------------
    # With the owner's approval only. Offered for a container whose app has a newer version
    # (a moving tag), run by compose from a public registry, on a machine the owner let lanowl
    # update (`upgrade` in its `manage`, as for apt); containers.run_update does the work.
    def container_updatable(self) -> dict:
        """{ip: {container: plan}} — the containers an Update may be asked for."""
        a = getattr(self.a, "actions", None)
        if a is None or not a.enabled or not a._cfg("container_update").get("enabled", True):
            return {}
        out: dict = {}
        for ip in self.upgradable():
            h = self.rec["hosts"].get(ip) or {}
            if h.get("error") or h.get("kind") != "linux":
                continue
            for c in h.get("containers") or []:
                plan, _ = ct.update_offer(c)
                if plan is not None:
                    out.setdefault(ip, {})[c["name"]] = plan
        return out

    def container_listing(self) -> str:
        """"192.168.10.5 (broker, tv-server)": what the model may propose an Update for, or "none"."""
        return "; ".join(f"{ip} ({', '.join(sorted(cs))})" for ip, cs in self.container_updatable().items()) or "none"

    async def container_check(self, p: dict) -> dict:
        """The read-only check before an Update, at the proposal and again at the approval: the
        container is still there, still on the image proposed, and the registry — asked now — still
        has a newer app version. Fills the card's command. {"ok", "note", "risk", "plan"}."""
        ip, args = p["ip"], p.get("args") or {}
        name, who = str(args.get("container") or ""), p.get("name") or p["ip"]
        if name not in self.container_updatable().get(ip, {}):
            return {"ok": False, "note": f"{name or 'that container'} cannot be updated from here now"}
        d = await self._docker(ip)
        if d["state"] != "ok":
            return {"ok": False, "note": f"Docker on {who} could not be read: {d['reason'] or 'no answer'}"}
        c = next((x for x in d["containers"] if x["name"] == name), None)
        if c is None:
            return {"ok": False, "note": f"{name} is not running on {who} any more"}
        if c["image_id"] != args.get("image_id"):
            return {"ok": False, "note": f"{name} runs another image than the one proposed (updated by hand?)"}
        row = await self._judge_one(ip, c)
        if row.get("carried") or row["status"] == "unchecked":
            return {"ok": False, "note": f"the registry could not be asked just now ({row.get('reason') or 'no answer'}) "
                                         "— not updating on yesterday's word"}
        plan, why = ct.update_offer(row)
        if plan is None:
            return {"ok": False, "note": f"{name}: {why}"}
        cmd = "\n".join(ct.update_commands(plan))
        if p.get("status") == "running" and p.get("command") and p["command"] != cmd:
            # approved: what runs is what the owner read on the card, or nothing
            return {"ok": False, "note": f"{name}'s compose setup changed since the card was shown "
                                         "— nothing was run; ask for the Update again"}
        p["command"] = cmd
        return {"ok": True, "plan": plan, "risk": ct.update_risks(plan),
                "note": f"{name} runs {plan['old']}; {plan['new']} is out (the registry was asked just now)"}

    async def _judge_one(self, ip: str, c: dict) -> dict:
        """One container, read now and judged against its registry; its row in the record is
        replaced by the result, so the dashboard and its finding follow at once."""
        t = time.time()                                  # its caller read `c` just before
        h = self.rec["hosts"].get(ip)
        prev = (h or {}).get("containers") or []
        row = (await ct.Containers(self._http).check_host({"state": "ok", "reason": "", "containers": [c]},
                                                          prev))["containers"][0]
        old = next((x for x in prev if x.get("name") == c["name"]), None)
        if old is not None and old.get("apps") and old.get("image_id") == row["image_id"]:
            row["apps"] = old["apps"]
        if h is not None:
            rows = [x for x in prev if x.get("name") != c["name"]]
            rows.insert(next((i for i, x in enumerate(prev) if x.get("name") == c["name"]), len(rows)), row)
            h["containers"] = rows
            self._judged[(ip, c["name"])] = t
            self._save()
        return row

    async def container_refresh(self, ip: str, name: str) -> Optional[dict]:
        """Read the machine's containers again and judge `name`; None if it could not be read."""
        d = await self._docker(ip)
        h = self.rec["hosts"].get(ip)
        if h is not None:
            h["docker"] = {"state": d["state"], "reason": d["reason"]}
        c = next((x for x in d["containers"] if x["name"] == name), None) if d["state"] == "ok" else None
        return await self._judge_one(ip, c) if c is not None else None

    async def container_run(self, p: dict, chk: dict) -> dict:
        """The Update the owner approved: containers.run_update, then the machine's row re-read."""
        plan, ip = chk["plan"], p["ip"]

        async def sh(cmd, timeout_s):
            return await self._shell(ip, cmd, timeout_s)
        from .devcmd import mask_secrets
        lg = self.a.access.login(ip) if getattr(self.a, "access", None) is not None else None
        pw = (lg.password,) if lg is not None and getattr(lg, "password", None) else ()

        def scrub(text):              # env-style secrets too (DB_PASSWORD=, SECRET_KEY …, user:pw@)
            return mask_secrets(text, also=pw)
        res = await ct.run_update(plan, sh, step=self.a.actions.step, scrub=scrub)
        try:
            row = await self.container_refresh(ip, plan["container"])
        except Exception:
            log.warning("updates: %s not read again after its update", plan["container"], exc_info=True)
            row = None
        if not res["ok"]:
            return {"ok": False, "ran": res.get("ran", True), "error": res["error"],
                    **({"rolled_back": res["rolled_back"]} if "rolled_back" in res else {})}
        now = (row or {}).get("running") or plan["new"]
        return {"ok": True, "ran": True,
                "result": f"{plan['container']} {plan['old']} → {now}, running"
                          + (" (healthy)" if res.get("healthy") else "")
                          + f"\nThe old image is kept as {plan['base']}:{ct.ROLLBACK_TAG}"}

    # --- RouterOS: the routeros_upgrade action ---------------------------------------------
    # Download first, reboot after: a download that fails (small APs have ~3 MB of flash
    # free) changes nothing, and the
    # reboot is the Reboot button's own — alerts held, watched until it answers again.
    def ros_upgradable(self) -> dict:
        c = (((self.a.cfg.get("actions") or {}).get("catalog") or {}).get("routeros_upgrade") or {})
        return {str(ip): dict(v or {}) for ip, v in (c.get("hosts") or {}).items()}

    async def _ros_update(self, ip: str, wait_s: float, until) -> dict:
        """`/system package update print`, again until `until(status)` or `wait_s` is up."""
        t0, f = time.time(), {}
        while True:
            rc, out, err = await self.a.access.ssh(ip, "/system package update print",
                                                   user_suffix="+ct", timeout_s=20)
            if rc == 0:
                f = {k: routeros_field(out, k) for k in ("installed-version", "latest-version",
                                                         "status", "channel")}
                f["read"] = True                 # its status was read at least once
                if until(f["status"]):
                    return f
            elif rc == 255 and self._hostkey_changed(ip):
                # no use asking again until the owner accepts the new key
                return {**f, "timeout": True, "hostkey": True, "error": _last(err)}
            if time.time() - t0 > wait_s:
                return {**f, "timeout": True, "error": _last(err)}
            await asyncio.sleep(ROS_POLL_S)

    def _hostkey_changed(self, ip: str) -> bool:
        hk = getattr(self.a, "hostkeys", None)
        return hk is not None and hk.get(ip) is not None

    async def _neighbour(self, ip: str, since: float) -> dict:
        """{"version", "router"}: what the device announced to its network's router (MNDP) since it
        booted after `since` — how an update is confirmed when lanowl cannot log in to the device.
        {} when the router is not lanowl's to read, or has heard nothing new from it."""
        from . import routeros
        from .model import on_main_side, router_host
        import ipaddress
        dev = self.a.inv.get(ip)
        mac = str((dev.attrs.get("mac") if dev is not None else "") or "")
        main, rows, router = router_host(self.a.cfg), None, ""
        if main and main != ip and on_main_side(self.a.cfg, ip):
            r = await routeros.shared(self.a.cfg).read("ip/neighbor")
            rows, router = (r.data.get("json") if r.ok and r.data else None), main
        else:
            try:
                a = ipaddress.ip_address(ip)
            except ValueError:
                return {}
            s = next((s for s in getattr(self.a.sites, "sites", None) or []
                      if s.get("kind") == "routeros" and s.get("router") and s["router"] != ip
                      and any(a in n for n in s.get("nets") or [])), None)
            if s is not None:
                # the router picks the row by the address it heard (str of a parsed address)
                rc, out, _ = await self.a.access.ssh(
                    s["router"], f"/ip neighbor print terse without-paging where address={a}",
                    user_suffix="+ct", timeout_s=20)
                rows, router = (parse_neighbors(out) if rc == 0 else None), s["router"]
        v = neighbour_version(rows, ip, mac, time.time() - since + 5)
        return {"version": v, "router": self._name(router)} if v else {}

    async def ros_upgrade_check(self, ip: str, name: str) -> dict:
        dev = self.a.inv.get(ip)
        if dev is not None and dev.attrs.get("role") == "wan-gateway" and \
                (self.a._last_report or {}).get("wan_state") in ("backup", "down"):
            return {"ok": False, "note": f"the network's internet is on the {name} right now — "
                                         "not updating it"}
        chk = await self.a.actions.reboot._check_routeros(ip, name, {})
        if not chk.get("ok"):
            return chk
        rc, out, err = await self.a.access.ssh(
            ip, "/system package update check-for-updates once", user_suffix="+ct", timeout_s=30)
        f = await self._ros_update(ip, 30, lambda st: bool(st) and "finding out" not in st)
        inst, lat = f.get("installed-version", ""), f.get("latest-version", "")
        rb = await self._routerboard(ip)
        fw = bool(rb["fw"] and rb["fw_new"] and rb["fw"] != rb["fw_new"])
        known = bool(lat) and not f.get("timeout")
        await self._refresh_ros(ip, f, rb, known)
        if not known and not fw:
            return {"ok": False, "note": f"{name} could not find out MikroTik's latest version "
                                         f"({f.get('status') or 'no answer'})"}
        ros = known and vkey(lat) > vkey(inst)
        if not ros and not fw:
            return {"ok": False, "note": f"{name} is already on the latest RouterOS ({inst}) "
                                         "and its firmware is current"}
        # the Update button flashes the RouterBOARD firmware too — after
        # RouterOS (which brings the new firmware with it), with one more reboot of its own
        plan = ([f"RouterOS {inst} → {lat}, then its firmware (one more reboot)"] if ros else
                [f"RouterBOARD firmware {rb['fw']} → {rb['fw_new']} (one reboot)"])
        chk.update(note="; ".join(plan) + "; " + chk["note"], before=inst, latest=lat, ros=ros)
        # what goes dark with it: the main router takes the internet, the tunnels, a standby
        # link and the WAN watcher's messages ("wan") with it
        also = {str(x) for x in self.ros_upgradable().get(ip, {}).get("also_hold") or []}
        chk["clients"] = sorted(set(chk.get("clients") or []) | also - {ip})
        return chk

    async def _refresh_ros(self, ip: str, f: dict, rb: dict, known: bool):
        """The row brought up to date with what the Update's check just read, so the dashboard
        shows it at once — as the apt machines' `_refresh_host`."""
        h = self.rec["hosts"].get(ip)
        if not h or h.get("kind") != "routeros":
            return
        inst, lat = f.get("installed-version", ""), f.get("latest-version", "")
        if inst:
            h["installed"] = inst
        if f.get("channel"):
            h["channel"] = f["channel"]
        if known:
            if vkey(lat) <= vkey(inst or h.get("installed", "")):
                h["security_releases"] = []
            elif lat != h.get("latest"):
                h["security_releases"] = [v for v in between(inst, lat) if await self._security_release(v)]
            h["latest"] = lat
        if rb.get("fw"):
            h["fw"], h["fw_new"] = rb["fw"], rb["fw_new"]
        h.pop("error", None)
        h["ts"] = time.time()
        self._save()

    async def _ros_log(self, ip: str) -> Optional[list]:
        """The device's log, line by line as it prints it; None: it could not be read."""
        rc, out, _ = await self.a.access.ssh(ip, "/log print without-paging", user_suffix="+ct",
                                             timeout_s=30)
        return [s.strip() for s in out.splitlines() if s.strip()] if rc == 0 else None

    async def _routerboard(self, ip: str) -> dict:
        rc, out, _ = await self.a.access.ssh(ip, "/system routerboard print", user_suffix="+ct",
                                             timeout_s=20)
        f = parse_routeros(out) if rc == 0 else {}
        return {"fw": f.get("fw", ""), "fw_new": f.get("fw_new", "")}

    async def ros_upgrade_run(self, ip: str, name: str, chk: dict) -> dict:
        h = self.ros_upgradable().get(ip, {})
        hold = float(h.get("hold_min", 10)) * 60
        parts, last = [], None
        if chk.get("ros", True):
            r = await self._ros_package(ip, name, chk, hold)
            if not r.get("ok"):
                return r
            parts.append(r.pop("step"))
            last = r
            if r.get("nologin"):
                # RouterOS is in; its firmware needs lanowl's login, which waits for the owner
                self.start("after an upgrade")
                steps = parts + [last["result"].replace("rebooted — ", ""), r["nologin"],
                                 "its firmware: not looked at — that needs lanowl's login"]
                return {"ok": True, "ran": True, "result": "\n".join(_lines(steps))}
        rb = await self._routerboard(ip)
        if rb["fw"] and rb["fw_new"] and rb["fw"] != rb["fw_new"]:
            self.a.actions.step("flashing the firmware")
            await self.a.access.ssh(ip, "/system routerboard upgrade", stdin=b"y\n",
                                    user_suffix="+ct", timeout_s=60)
            await asyncio.sleep(ROS_FW_SETTLE_S)
            r2 = await self.a.actions.reboot.run(ip, name, chk, via="routeros", back_s=ROS_BACK_S,
                                                 hold_s=hold)
            if not r2.get("ok"):
                self.start("after an upgrade")
                return {"ok": False, "ran": True,
                        "error": "\n".join(_lines(parts + [f"firmware flashed, then: {r2.get('error')}"]))}
            rb2 = await self._routerboard(ip)
            if rb2["fw"] != rb2["fw_new"] or not rb2["fw"]:
                self.start("after an upgrade")
                return {"ok": False, "ran": True,
                        "error": "\n".join(_lines(parts + [f"rebooted, but the firmware is still "
                                                           f"{rb2['fw'] or '?'} (expected {rb['fw_new']})"]))}
            parts.append(f"firmware {rb['fw']} → {rb2['fw']}")
            last = r2
        self.start("after an upgrade")
        if last is None:
            return {"ok": False, "ran": False, "error": "nothing was left to update"}
        # one fact a line: the new version, the firmware, how the reboot went
        steps = parts + [last["result"].replace("rebooted — ", "")]
        return {"ok": True, "ran": True, "result": "\n".join(_lines(steps))}

    async def _ros_package(self, ip: str, name: str, chk: dict, hold: float) -> dict:
        """RouterOS itself: download, reboot, read the version back. {"ok", "step"|"error"}."""
        self.a.actions.step("downloading RouterOS")
        # Why a download failed is in the device's log, and only there for now: a MikroTik
        # logs to memory, and the reboot that installs it by hand wipes it. Its last line now
        # marks where this download's lines begin.
        before = await self._ros_log(ip)
        t_ask = time.time()
        rc, _, err = await self.a.access.ssh(ip, "/system package update download",
                                             user_suffix="+ct", timeout_s=ROS_DOWNLOAD_S)
        if rc == 255 and self._hostkey_changed(ip):
            # it changed since the check: nothing ran on it, and nothing is guessed about why
            return {"ok": False, "ran": False,
                    "error": "\n".join(_lines(["nothing was run on it", self.a.hostkeys.words(ip)]
                                              + await self._version_words(ip, 0.0)))}
        # a command that came back with the status never moving did not start one — no use
        # waiting the full time for it
        asked = time.time()
        f = await self._ros_update(ip, ROS_DOWNLOAD_S, lambda st: bool(re.search(
            r"downloaded|reboot|error|fail|not enough", st or "", re.I)) or (
            rc is not None and bool(ROS_IDLE.search(st or "")) and time.time() - asked > ROS_START_S))
        st = f.get("status", "")
        if f.get("timeout") or not re.search(r"downloaded|reboot", st, re.I):
            if not f.get("read") or f.get("hostkey"):
                # lanowl never read how it went: "nothing was installed" would be a guess
                return {"ok": False, "ran": True,
                        "error": "\n".join(_lines(
                            ["the download was asked for, and its progress could not be read: "
                             + (self.a.hostkeys.words(ip) if f.get("hostkey") else (f.get("error") or "no answer"))
                             + " — whether it installed is not known"]
                            + await self._version_words(ip, t_ask)))}
            return {"ok": False, "ran": False,
                    "error": f"the download did not {'start' if ROS_IDLE.search(st) else 'finish'} "
                             f"— nothing was installed ({st or f.get('error') or 'no answer'}); "
                             f"{_ros_log_says(before, await self._ros_log(ip))}"}
        t_boot = time.time()
        r = await self.a.actions.reboot.run(ip, name, chk, via="routeros", back_s=ROS_BACK_S,
                                            hold_s=hold)
        if not r.get("ok"):
            return {**r, "error": f"downloaded, then: {r.get('error')}"}
        self.a.actions.step("reading the version back")
        f = await self._ros_update(ip, 60, lambda st: True)
        now_v = f.get("installed-version", "")
        if not now_v:
            # its own answer is missing: what its router heard it announce since the reboot, and
            # why lanowl could not ask the device — never a version made up ("?")
            nb = await self._neighbour(ip, t_boot)
            why = (self.a.hostkeys.words(ip) if f.get("hostkey") else
                   f"lanowl could not read its version: {f.get('error') or 'no answer'}")
            self.start("after an upgrade")
            if nb and vkey(nb["version"]) == vkey(chk.get("latest", "")):
                return {**r, "step": f"RouterOS {chk.get('before')} → {nb['version']} (as it announces "
                                     f"itself to {nb['router']})", "nologin": why}
            return {"ok": False, "ran": True,
                    "error": "\n".join(_lines(
                        [f"it rebooted; {why}",
                         f"{nb['router']} hears it announce RouterOS {nb['version']} (expected "
                         f"{chk.get('latest')})" if nb else
                         "its router has not heard it announce a version since the reboot"]))}
        if vkey(now_v) != vkey(chk.get("latest", "")):
            self.start("after an upgrade")
            return {"ok": False, "ran": True,
                    "error": f"it rebooted, but still runs RouterOS {now_v} "
                             f"(expected {chk.get('latest')})"}
        return {**r, "step": f"RouterOS {chk.get('before')} → {now_v}"}

    async def _version_words(self, ip: str, since: float) -> list:
        """[the line on what RouterOS the device announces to its router], or []."""
        nb = await self._neighbour(ip, since)
        return [f"it runs RouterOS {nb['version']} now, as it announces itself to {nb['router']}"] if nb else []

    # --- what others read ---------------------------------------------------------------
    def _esxi_view(self, ip: str, h: dict) -> dict:
        """An ESXi host for the dashboard: installed, newest, the releases since, the steps."""
        lat, beh = h.get("esxi_latest"), h.get("esxi_behind") or []
        b = getattr(self.a, "backups", None)
        bk = (((getattr(b, "rec", None) or {}).get("machines") or {}).get(ip) or {}).get("last_ok") \
            if b is not None and getattr(b, "enabled", False) else None
        return {"installed": esxi_installed(h) if h.get("build") else (h.get("os") or ""),
                "table": h.get("esxi_table") or "",
                "latest": {"name": lat["name"], "short": esxi_short(lat["name"]), "build": lat["build"],
                           "when": esxi_date(lat.get("date", "")), "notes": lat.get("notes") or ""} if lat else None,
                "behind": [{"name": r["name"], "build": r["build"], "when": esxi_date(r.get("date", "")),
                            "notes": r.get("notes") or "", "security": r.get("security")} for r in beh],
                "steps": esxi_steps(h, bk) if lat else []}

    def _ha_own(self, h: dict) -> list:
        """Home Assistant's updates, without the firmware a Reolink's own check already tells
        (the same installed and newer version): one update, said once — under its device."""
        said = {(r.get("firmware"), (r.get("rlk_latest") or {}).get("version"))
                for r in self.rec["hosts"].values() if r.get("kind") == "reolink" and r.get("rlk_latest")}
        return [u for u in h.get("ha_updates") or []
                if (str(u.get("installed") or ""), str(u.get("latest") or "")) not in said]

    def _reolink_view(self, ip: str, h: dict) -> dict:
        """A Reolink for the dashboard: its firmware, the newer one with its notes, the steps."""
        lat = h.get("rlk_latest")
        return {"model": h.get("model") or "", "hardware": h.get("hardware") or "",
                "firmware": h.get("firmware") or "", "table": h.get("rlk_table") or "",
                "latest": {"version": lat["version"], "when": esxi_date(lat.get("date", "")),
                           "notes": lat.get("notes") or "", "url": lat.get("url") or "",
                           "security": bool(lat.get("security"))} if lat else None,
                "steps": reolink_steps(h, ip) if lat else []}

    def reolink_fact(self, ip: str) -> str:
        """The security review's line on a Reolink's firmware, from this check's reading; "" when
        there is none."""
        h = self.rec["hosts"].get(ip) or {}
        if h.get("kind") != "reolink" or not h.get("firmware"):
            return ""
        if h.get("rlk_latest"):
            return f"{reolink_words(h)} (Reolink's download list for its hardware, read by lanowl's update check)"
        if h.get("rlk_table"):
            return f"firmware {h['firmware']}: the newest is not known — {h['rlk_table']}"
        return f"firmware {h['firmware']}: the newest Reolink lists for its hardware ({h.get('hardware')})"

    def esxi_fact(self, ip: str) -> str:
        """The security review's line on an ESXi host's patch level, from this check's reading;
        "" when there is none."""
        h = self.rec["hosts"].get(ip) or {}
        if h.get("kind") != "esxi" or not h.get("build"):
            return ""
        if h.get("esxi_latest"):
            return f"{esxi_words(h)} (Broadcom's build table, read by lanowl's update check)"
        if h.get("esxi_table"):
            return f"{esxi_installed(h)}: the latest build is not known — {h['esxi_table']}"
        return f"{esxi_installed(h)}: the newest build of its line (Broadcom's build table)"

    def apps_fact(self, ip: str) -> str:
        """The security review's lines on the packages inside a machine's containers
        (apppkgs.fact); "" when there are none."""
        h = self.rec["hosts"].get(ip) or {}
        return "\n".join([x for c in h.get("containers") or [] for x in ap.fact(c)][:40])

    def view(self) -> dict:
        fs = self.findings() if self.rec.get("hosts") else []
        offer = self.container_updatable()
        hosts = []
        for ip, h in self.rec["hosts"].items():
            ros_behind = bool(h.get("latest")) and vkey(h["latest"]) > vkey(h.get("installed", ""))
            fw_pending = bool(h.get("fw") and h.get("fw_new") and h["fw"] != h["fw_new"])
            hosts.append({"ip": ip, "name": h.get("name") or self._name(ip), "kind": h.get("kind"),
                          "os": h.get("os") or (f"RouterOS {h['installed']}" if h.get("installed") else ""),
                          "error": h.get("error"), "uptime": h.get("uptime"),
                          "updates": sum(1 for u in h.get("updates") or [] if not u.get("phased"))
                                     + len(self._ha_own(h)) + int(ros_behind) + int(fw_pending)
                                     + int(bool(h.get("esxi_latest"))) + int(bool(h.get("rlk_latest"))),
                          "phased": sum(1 for u in h.get("updates") or [] if u.get("phased")),
                          "clients": h.get("clients"),
                          "ros_behind": ros_behind, "fw": h.get("fw"), "fw_new": h.get("fw_new"),
                          "security": sum(1 for u in h.get("updates") or [] if u.get("security"))
                                      + int(ros_behind and bool(h.get("security_releases")))
                                      + int(bool(esxi_security(h.get("esxi_behind") or [])))
                                      + int(bool((h.get("rlk_latest") or {}).get("security"))),
                          **({"esxi": self._esxi_view(ip, h)} if h.get("kind") == "esxi" else {}),
                          **({"reolink": self._reolink_view(ip, h)} if h.get("kind") == "reolink" else {}),
                          "reboot_since": h.get("reboot_since"), "latest": h.get("latest"),
                          # the list itself, for the device sheet: what an Update
                          # would install, and what asked for the pending reboot
                          "packages": [{"pkg": u["pkg"], "to": u.get("version"),
                                        "from": u.get("from"), "security": bool(u.get("security")),
                                        "phased": bool(u.get("phased"))}
                                       for u in h.get("updates") or []],
                          "reboot_pkgs": h.get("reboot_pkgs") or [],
                          "ha": [{k: u.get(k) for k in ("title", "installed", "latest")}
                                 for u in self._ha_own(h)],
                          "security_releases": h.get("security_releases") or [],
                          "lists_age": (time.time() - h["lists_ts"]) if h.get("lists_ts") else None,
                          # the machine's containers (containers.py): the list, why there is none,
                          # and how many have something to update (not an apt update: no button)
                          "docker": h.get("docker") or None,
                          "containers": [{**ct.view_row(c), "can_update": c.get("name") in offer.get(ip, {}),
                                          "apps": ap.view(c.get("apps")),
                                          **({"dot": "red"} if any(ap.told(v) for v in (c.get("apps") or {}).get("vuln") or [])
                                             else {})}
                                         for c in h.get("containers") or []],
                          "ctr_waiting": sum(1 for c in h.get("containers") or []
                                             if c.get("status") in ("app", "tag")),
                          "ts": h.get("ts")})
        s = self.rec["scan"]
        return {"enabled": self.enabled, "last": self.rec.get("last_done"), "at": self.at,
                "last_manual": self.rec.get("last_manual"),
                "running": self.running, "hosts": hosts,
                "upgradable": sorted(set(self.upgradable()) | set(self.ros_upgradable())),
                "findings": sorted(({k: v for k, v in f.items() if k != "fp"} for f in fs),
                                   key=lambda f: (not f["page"], f["key"])),
                "scan": {"ts": s.get("done"), "devices": s.get("devices"), "error": s.get("error"),
                         "deny": sorted(self.scan_deny),
                         "day": self.scan_day,
                         "check": self.a.cves.view() if getattr(self.a, "cves", None) is not None else None,
                         "found": {ip: self._found_view(ip, v) for ip, v in (s.get("found") or {}).items()}}}

    def _found_view(self, ip: str, v: list) -> dict:
        """One machine's matches for the page: the CVEs with their verdicts, what applies first."""
        vd = [(x, self.verdict_of(ip, x)) for x in self.matches(ip)]
        counts: dict = {}
        for _, d in vd:
            counts[d["v"]] = counts.get(d["v"], 0) + 1
        cves = sorted(((x, d) for x, d in vd if d["v"] != "ref"),
                      key=lambda p: (RANK_V.get(p[1]["v"], 9), -(p[0].get("cvss") or 0)))
        return {"name": self._name(ip), "count": len(v), "cves": len(cves), "refs": counts.get("ref", 0),
                "confirmed": len(self.applying(ip)), "counts": counts, "words": self.cve_words(ip),
                "vulns": [{"id": x["id"], "cvss": x.get("cvss"), "product": x.get("product"),
                           "port": "/".join(str(p) for p in x["ports"]), "exploit": bool(x.get("exploit")), "verdict": d["v"],
                           "why": d.get("why"), "url": d.get("url"), "by": d.get("by")}
                          for x, d in cves[:40]]}

    def weekly_lines(self) -> list:
        """The weekly review's lines: what is waiting, then what matters and what the owner
        dismissed — a count line, and one "• " line per finding under it (weekly.format_weekly
        puts the device's name in bold on those)."""
        if not self.enabled or not self.rec.get("hosts"):
            return []
        fs = self.findings()
        n = sum(1 for f in fs if f["key"].startswith(("upd:", "secupd:", "ros:", "ha:", "esxi:", "rlk:"))
                or (f["key"].startswith("ctr:") and (":app:" in f["key"] or ":tag:" in f["key"])))
        pages = merge_models([f for f in fs if f["page"]])
        lines = [f"🛡 Updates: {plural(n, 'thing')} waiting to be updated"]
        if pages:
            lines.append(f"{len(pages)} that matter:")
            lines += [f"• {f['text']}" for f in pages[:3]]
        dism = [f for f in fs if f.get("dismissed")]
        if dism:
            # known to the owner: not news, and the reason is theirs
            lines.append(f"{len(dism)} dismissed by the owner as known:")
            lines += [f"• {f['text']}" + (f" (owner: {f['dismissed']['note']})"
                                          if f["dismissed"]["note"] else "")
                      for f in dism[:4]]
        # what is only ever said here: images rebuilt with the same app version, and local builds
        # whose base image moved (containers.py)
        q = ct.weekly_counts(self.rec["hosts"])
        if q["rebuilt"]:
            lines.append(f"🐳 {plural(q['rebuilt'], 'container image')} rebuilt with the same app version")
        for ip, image, base in q["bases"][:4]:
            lines.append(f"• {label(self._name(ip), ip)}: rebuild {image} — its base {base} has a newer build")
        # the packages inside the containers, counted (apppkgs.py): only a critical one with a fix,
        # on a flow the internet reaches, is ever told in its own message
        lines += ap.weekly_lines(self.rec["hosts"], self._name)
        return lines


def _sq(text: str) -> str:
    return "'" + text.replace("'", "'\"'\"'") + "'"


def _lines(steps: list) -> list:
    """What a run did, each fact as a line of its own, each starting with a capital."""
    return [s[:1].upper() + s[1:] for s in steps if s]


def _by_container(fs: list) -> list:
    """Findings grouped by machine and container, in the order they come."""
    groups: dict = {}
    for f in fs:
        groups.setdefault((f["ip"], f.get("container"), bool(f.get("pkg"))), []).append(f)
    return list(groups.values())


def _by_itself(n: int, one: str, many: str) -> str:
    """'it comes by itself' / 'they come by themselves': the verb and the pronoun follow the count."""
    return f"it {one} by itself" if n == 1 else f"they {many} by themselves"


def tg_item(f: dict) -> str:
    """A finding as Telegram HTML: the device's name in bold, its address plain.

    The finding's text is plain and starts with "Name (ip): ", the way the dashboard shows
    it, so the name is found by its address; a Home Assistant entity (no address in its text)
    leads with its title instead. One line, "Name (ip): what"; a finding that carries the
    reason apart (`why`, the model's or the code's) is the name line, the fact, and the reason
    quoted under it. Anything else is escaped as it is."""
    text, ip = str(f.get("text") or ""), str(f.get("ip") or "")
    why = str(f.get("why") or "")
    if why and text.endswith(": " + why):
        text = text[:-len(why) - 2]
    else:
        why = ""
    tag = f"({ip}): "
    i = text.find(tag) if ip else -1
    if i > 0 and text[i - 1] == " ":
        name, sep, fact = f"<b>{_html(text[:i - 1])}</b> ({_html(ip)})", ": ", text[i + len(tag):]
    elif ip and text.startswith(f"{ip}: "):             # a device known only by its address
        name, sep, fact = f"<b>{_html(ip)}</b>", ": ", text[len(ip) + 2:]
    elif str(f.get("key") or "").startswith("ha:") and ": " in text:
        head, _, fact = text.partition(": ")
        name, sep = f"<b>{_html(head)}</b>", ": "
    else:
        name, sep, fact = "", "", text
    # the command to run, as a hint under the fact (a container's update, containers.py)
    hint = f"\n<code>{_html(f['hint'])}</code>" if f.get("hint") else ""
    if why:
        return (f"{name}\n" if name else "") + f"{_html(fact)}\n<blockquote>{_html(why)}</blockquote>" + hint
    return f"{name}{sep}{_html(fact)}" + hint


def tg_items(fs: list) -> str:
    """The findings as one Telegram section. A one-line item is a "• " line; one with the
    reason quoted under it (several lines) stands as a block of its own, a blank line around."""
    blocks: list = []                       # a run of "• " lines is one block, a quoted item its own
    for f in fs:
        item = tg_item(f)
        if "\n" in item:
            blocks.append(item)
        elif blocks and blocks[-1].startswith("• "):
            blocks[-1] += "\n• " + item
        else:
            blocks.append("• " + item)
    return "\n\n".join(blocks)


def _last(text: str) -> str:
    return ((text or "").strip().splitlines() or [""])[-1][:160]


def _ros_log_says(before: Optional[list], after: Optional[list]) -> str:
    """What the device logged since `before` about a download, quoted as it wrote it — the
    lines on errors, packages and updates; never lanowl's own logins."""
    if before is None or after is None:
        return "its log could not be read"
    # the log only grows (its oldest lines dropped when full): the new lines follow the first
    # place `before`'s last lines are found, each stamped to the second
    tail, new = before[-3:], after
    for i in range(len(after) - len(tail) + 1):
        if tail and after[i:i + len(tail)] == tail:
            new = after[i + len(tail):]
            break
    said = [s for s in new if ROS_LOG_WHY.search(s)]
    return f"its log: {' | '.join(said[-3:])}" if said else "its log says nothing about it"
