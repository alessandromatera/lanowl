"""The devices' own ports and logs, read on a clock.

lanowl watches a device from outside — does it answer — and the owl can read one from inside
when the owner asks (devread.py). Between the two nothing looked: a port back at 100 Mbps after
a power cut, a NIC that drops its link now and then, a disk error in a journal — none of it shows
from outside.

Two reads, one login a device:

    ports   each physical Ethernet port's negotiated speed and duplex. The main router's over its
            kept API connection (routeros.py) every `router_every_s`, with no login — without the
            API each REST read is a login in its log, so then hourly like the rest; every other
            device lanowl has a login for, every `every_h` hours (never more often than hourly). A
            port that comes up slower than it usually runs (1 Gbps → 100 Mbps, or half duplex) is
            read again a minute later and, still slower, told once in lanowl's own words: the
            numbers, and what the device says the other end offers. Back to its usual speed: told
            once more. A port that does it twice in a week has a device behind it that changes the
            link by itself (one going to sleep drops it to 10/100 for Wake-on-LAN): said so, then
            left quiet. Its sheet still shows it.
    log     the device's own log, the lines written since the last read (`manage: [logs]`). The code
            drops the routine (Wi-Fi clients joining and leaving, DHCP, lanowl's own logins) and
            tags what it recognises (a link, a reboot, a disk); the owl reads the rest and says
            something only when it is not normal. Nothing is sent for the first `quiet_days`: the
            verdicts are kept, so what would have been said can be read before anything is.
            Then by the two doors of a device going down (alerts.md): a `critical` device's note,
            or a critical verdict from any device, at once; every other device's waits for the
            next digest, one line a device. Such a note never sends a digest by itself — the
            first digest after MORNING_H goes for one that has waited since before that morning.
            A VM (the inventory's `host`) that started again is the exception: told at once by the
            code, with its host's log lines of the hour before (_tell_restart), and the owl's note
            after it does not tell the restart again.

Not read here: the main router's log (wanwatch.py, every minute over the same connection) and a
Linux host's auth log when lanowl's key reads it every two minutes (hostlog.py).

Each round is one login, and a device writes every login in its own log (two lines on a MikroTik,
whose memory log keeps a thousand): that is why it is hourly.
"""
from __future__ import annotations

import asyncio
import csv
import hashlib
import io
import json
import logging
import re
import shlex
import socket
import time
from collections import Counter
from datetime import datetime, timedelta, timezone
from dataclasses import dataclass, field
from typing import Callable, Optional

from .gone import drop_rows, say
from .hostlog import HEAD, PROG, last_addr
from .logqueue import KEEP_S
from .mask import mask_log
from .model import num, router_host
from .prompts import CALL_SUMMARY
from .records import kept_lines
from .report import _html, blabel, human_duration, label, plural
from .reviews import MODEL_MAX
from .wanwatch import verdict_kind, verdict_problem, verdict_severity

log = logging.getLogger("lanowl.devwatch")

KINDS = ("mikrotik", "openwrt", "linux", "esxi", "unifi")      # the kinds with ports and a log
CONFIRM_S = 60          # a slower port is read again this long after, before it is told
WEEK = 7 * 86400
QUIET_AFTER = 2         # drops and returns in a week that make a port "changes by itself"
SETTLE_S = 7 * 86400    # a port slower for this long runs at its new speed: its usual from then
GONE_S = 30 * 86400     # a port not read for this long leaves the record
UNQUIET_S = 30 * 86400  # a quiet port with no change for this long is told again
ANCHOR_N = 40           # the last lines of a read, remembered: where the next read's new ones start
RECENT_N = 30           # lines worth a look kept a device, for its sheet
PENDING_MAX = 200       # lines waiting for the owl (it was busy, or off)
FINDINGS_N = 30
DIGEST_MAX = 100        # notes waiting for the next digest
MORNING_H = 8           # a note waiting since before this hour sends the first digest after it
ROUTINE_AFTER = 3       # "nothing worth telling" verdicts in a row on a line's shape: it is routine
ROUTINE_FORGET_D = 30   # a shape not seen for this long is forgotten
ROUTINE_BURST = 3       # a routine shape seen more than this many times its usual count is news
ROUTINE_MAX = 200       # shapes kept a device: a noisy or hostile log cannot grow the record
SHAPE_MAX = 160         # characters of a shape kept
HISTORY_TAGS = ("link", "reboot", "storage", "hardware", "memory")   # tagged lines whose history is counted and given to the model
PATTERN_DAYS = 3        # the same line on this many different days...
PATTERN_WITHIN_D = 30   # ...within this many days is a pattern
PATTERN_HOURS = 3       # "same hours": the days cluster in a window this wide
PATTERN_SHARE = 0.8     # the share of its days inside the window for a pattern to have "usual hours" (one stray daytime occurrence must not erase a nightly pattern)
EVENTS_MAX = 60         # shapes kept a device

# --- the commands --------------------------------------------------------------------------------
# Every section starts with a marker line, so one login answers both reads.
_PORTS, _LOG = "=== lanowl:ports", "=== lanowl:log"

# each physical Ethernet port (RouterOS): one line, name|status|rate|full-duplex|what the other end
# offers. A port that fails its monitor fails alone, not the line.
ROS_PORTS = (':foreach i in=[/interface ethernet find where disabled=no] do={:do {'
             ':local n [/interface ethernet get $i name]; '
             ':local m [/interface ethernet monitor $i once as-value]; '
             ':put ($n . "|" . ($m->"status") . "|" . ($m->"rate") . "|" . ($m->"full-duplex") . "|" '
             '. [:tostr ($m->"link-partner-advertising")])} on-error={}}')
# its log, one line an entry: id|time|topics|message — the id is stable while the router runs, so
# a line read twice is known even when RouterOS writes its time another way the next day
ROS_LOG = (':foreach i in=[/log find] do={:put ($i . "|" . [/log get $i time] . "|" . '
           '[:tostr [/log get $i topics]] . "|" . [/log get $i message])}')
# each interface's /sys entry (Linux, OpenWrt, UniFi): name|where it sits|state|speed|duplex|wifi|type.
# A physical port is type 1, not under /virtual/, not Wi-Fi.
SYS_PORTS = ('for i in /sys/class/net/*; do n=${i##*/}; [ "$n" = lo ] && continue; '
             'echo "$n|$(readlink -f $i)|$(cat $i/operstate 2>/dev/null)|$(cat $i/speed 2>/dev/null)|'
             '$(cat $i/duplex 2>/dev/null)|$([ -e $i/wireless -o -e $i/phy80211 ] && echo wifi)|'
             '$(cat $i/type 2>/dev/null)"; done')
ESXI_PORTS = "esxcli --formatter=csv network nic list"
# a Linux journal: errors from every service, and the kernel's own lines (links, disks)
JOURNAL_MATCH = "PRIORITY=0 PRIORITY=1 PRIORITY=2 PRIORITY=3 + _TRANSPORT=kernel"
JOURNAL_AUTH = " + SYSLOG_FACILITY=4 + SYSLOG_FACILITY=10"       # when hostlog.py does not read it
# One read takes every new line up to this many: a boot writes over a thousand kernel lines, and a read of
# 400 an hour left a boot's own lines arriving all day. 5,000 is about three boots.
JOURNAL_MAX = 5000
# More new lines than the owl takes (`max_lines`, PENDING_MAX waiting): the ones that matter go first —
# a tagged line (a disk, a link, a reboot…), then one with an error word — and the newest fill the
# rest; the owl is told how many it was not shown.
_ERRWORD = re.compile(r"\b(?:errors?|fail(?:ed|s|ure)?|corrupt\w*|timed? ?out|panic|critical|warn(?:ing)?|denied|"
                      r"unable|cannot|can't|not properly|bad|lost|refused|segfault|oops)\b", re.I)
# A journal cursor names the boot its entry belongs to (b=…). While journald restarts (a package
# update re-executing systemd and restarting its services) PID 1 writes through the kernel's
# buffer, so those lines come in with _TRANSPORT=kernel and read like a boot: the boot id says
# whether the machine really started again.
_BOOT_ID = re.compile(r"(?:^|;)b=([0-9a-f]+)")
_CURSOR_T = re.compile(r"(?:^|;)t=([0-9a-f]{1,16})(?:;|$)")     # its entry's time, in microseconds
# what a summary says when it says the device itself started again (a "restarted" left out)
_SAYS_BOOT = re.compile(r"\b(?:re)?booted\b|\brebooting\b|\bpower[- ]cut\b|without (?:a )?(?:proper|clean) shutdown", re.I)
# The kernel's boot time (/proc/stat btime), read with the journal. A boot writes over a thousand
# kernel lines, so a boot's own lines can arrive in a later read (more than JOURNAL_MAX, the model
# busy, lanowl itself down), whose cursor is of the same boot as the last one: a line stamped this
# long after the boot time IS the boot, however late it is read.
_BTIME = "-- btime:"
BOOT_SPAN_S = 300
SOON_S = 600.0          # look_soon: never two reads closer than this
# A VM's restart is told at once, with what its host (the inventory's `host`)
# logged about its disks, hardware, memory or links in the hour before: a VM stuck on a slow
# datastore is the host's disk, not the VM.
HOST_BEFORE_S = 3600
HOST_TAGS = {"storage", "hardware", "memory", "reboot", "link"}
HOST_LINES = 5           # its host's lines quoted in the message, the latest
HOST_LOG = {
    "esxi": "tail -n 2000 /var/log/vmkwarning.log; tail -n 2000 /var/log/vobd.log",
}
# a line's own time with its zone: ESXi writes UTC ("…Z"), a journal its offset ("+0100")
_T_ZONED = re.compile(r"\b(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})(?:\.\d+)?(Z|[+-]\d{2}:?\d{2})\b")

LOGS = {
    "mikrotik": None,                     # ROS_LOG, inside the RouterOS script
    "openwrt": f'echo "{_LOG} log"; logread 2>/dev/null | tail -n 600',
    "unifi": (f'echo "{_LOG} log"; if [ -r /var/log/messages ]; then tail -n 600 /var/log/messages; '
              'else logread 2>/dev/null | tail -n 600; fi'),
    "esxi": (f'echo "{_LOG} vobd"; tail -n 600 /var/log/vobd.log; '
             f'echo "{_LOG} vmkwarning"; tail -n 300 /var/log/vmkwarning.log'),
}
# what the log of each kind is, for the owl
ABOUT = {
    "mikrotik": "a MikroTik router or access point (RouterOS); its log is in memory and starts "
                "again empty after a restart",
    "openwrt": "an OpenWrt router or access point (logread)",
    "unifi": "a UniFi access point (/var/log/messages)",
    "esxi": "a VMware ESXi host: vobd.log is its events (links, storage, hardware, logins), "
            "vmkwarning.log the kernel's warnings. Its lines are stamped in UTC (…Z); lanowl puts the "
            "owner's local time in front of each (\"14:05:09 · 2026-03-14T13:05:09Z …\"): say that one",
    "linux": "a Linux machine: its journal's errors from every service and the kernel's own lines",
}

# --- the routine, dropped by the code --------------------------------------------------------------
# Wi-Fi clients, DHCP, the bridge re-learning a port: what an access point writes all day. And
# ESXi's copies: it writes each event as `vob.*` and again as `esx.*` (a link once a port group),
# so one of them is kept.
_SYSLOG_HUM = re.compile(
    r"\b(?:hostapd|wpa_supplicant|wevent|stahtd|mcad|dnsmasq-dhcp|odhcpd|syswrapper|"
    r"wpa_driver_nl80211)(?:\[\d+\])*:|kernel:\s*(?:\[[\d. ]+\]\s*)?wlan:|\[DHCP-SM\]|\bgarp\.|"
    r"\bEVENT_STA_|\[STA_TRACKER\]|\bsfe_ipv[46]_|Binding to interface '|"
    r"fanctrl_log\(\): Sensor \S+ temp: \d+|\budhcpc(?:\[\d+\])?: (?:sending renew|lease of)|"
    r"entered (?:blocking|disabled|forwarding|learning) state|"
    r"(?:entered|left) promiscuous mode|renamed from veth|\bveth[0-9a-f]+\b|IPv6: ADDRCONF|"
    r"\[UFW (?:BLOCK|AUDIT|ALLOW)\]|synchronized to upstream time servers|"
    r"\[vob\.net\.pg\.uplink\.transition|\[vob\.net\.firewall\.|\[vob\.clock\.|\[vob\.user\.ssh\.session")
_ROS_HUM_TOPICS = {"wireless", "wifi", "caps", "capsman", "dhcp"}
_ROS_BAD = {"error", "critical", "warning"}
_LOGGED_OUT = re.compile(r"\buser \S+ logged out from ")

# what the code recognises, tagged for the owl and the sheet
TAGS = (
    ("link", re.compile(r"\blink (?:is )?(?:up|down)\b|linkstate (?:up|down)|uplink.{0,20} is (?:up|down)|"
                        r"connectivity (?:lost|restored)|Lost network connectivity|NIC Link is|carrier (?:lost|acquired)|"
                        r"link becomes ready|lost carrier", re.I)),
    ("reboot", re.compile(r"\breboot|rebooted|booting|init complete|Linux version \d|system started|"
                          r"without proper shutdown|power (?:loss|failure)|watchdog", re.I)),
    ("storage", re.compile(r"I/O error|EXT4-fs (?:error|warning)|XFS \S+.{0,20}error|Buffer I/O|"
                           r"blk_update_request|lost access to volume|bad sector|read-only file ?system|"
                           r"\bSMART\b|ata\d+.{0,40}(?:error|failed|exception)|nvme\S*.{0,40}(?:error|timeout|reset)|"
                           r"ScsiDeviceIO|filesystem (?:error|corrupt)|No space left", re.I)),
    ("hardware", re.compile(r"temperature|overheat|thermal|voltage|\bpsu\b|power supply|\bfan\b|"
                            r"Machine check|\bECC\b", re.I)),
    ("memory", re.compile(r"out of memory|oom-killer|Killed process|oom_reaper", re.I)),
    # a cron job's own PAM session ("pam_unix(cron:session): session opened") is no one logging in
    ("login", re.compile(r"logged in|(?<!\(cron:session\): )session (?:was )?opened|Accepted (?:password|publickey|keyboard)|"
                         r"auth succeeded", re.I)),
    ("failed-login", re.compile(r"login failure|Failed password|authentication failure|Invalid user|"
                                r"auth(?:entication)? fail|Bad password", re.I)),
    ("config", re.compile(r"changed by|added by|removed by|configuration (?:has )?changed", re.I)),
)
# what journalctl says of itself, never a program's line (those start with their time)
_NO_RIGHTS = re.compile(r"^(?:Hint: You are currently )?not seeing messages from other users|"
                        r"^No journal files were opened due to insufficient permissions", re.M)
_NO_CURSOR = re.compile(r"Failed to (?:seek|get cursor)")
# a line sudo wrote about lanowl's own command (a long one goes on in a second line)
_OWN_SUDO = re.compile(HEAD + r"sudo(?:\[\d+\])?:\s+\S+ : (?:\(command continued\)|.*COMMAND=).*=== lanowl:")
_NAMED = re.compile(r"(?:[Ii]nvalid user|for user|for(?: invalid user)?)\s+(\S+) from ")
# a login or a session, the shape lanowl's own leave in a log
_SESSION = re.compile(r"logged (?:in|out)|login|session|Accepted|auth succeeded|Child connection|"
                      r"Exit \(|Disconnect|connection from|via ssh|SSH", re.I)
# who logged in and from where, in each kind's words, read from the line's start (hostlog.HEAD): the
# same words inside a user name somebody typed are not a login, nor are another kind's. ESXi's lines start in many ways, so
# what comes before is any text without the words a refused login is written with.
_ESX_LEAD = r"^(?:(?!login|password|[Uu]ser |['@]).)*"
_UNIX_LOGIN = (re.compile(HEAD + PROG + r"Accepted \S+ for (\S+) from (\S+) port "),                   # OpenSSH
               re.compile(r"^(?:[^:]*:\d\d:\d\d(?:\s+\S+){1,3}?\s+dropbear\[\d+\]:\s+)?(?:\w+ )?auth succeeded for "
                          r"'([^']+)'(?: with [^']*)? from \[?([0-9a-fA-F.:]+?)\]?:\d+"))              # dropbear
_LOGIN = {
    "mikrotik": (re.compile(r"^(?:\S+ )?(?:\S+ [\w,-]+: )?user (\S+) logged (?:in|out) from (\S+) via [\w-]+\s*$"),),
    "esxi": (re.compile(_ESX_LEAD + r"SSH session was (?:opened|closed) for '([^@']+)@([^']+)'"),
             re.compile(_ESX_LEAD + r"User ([^@\s]+)@(\S+) logged (?:in|out)\b")),
    "linux": _UNIX_LOGIN, "openwrt": _UNIX_LOGIN, "unifi": _UNIX_LOGIN,
}
# a line that says somebody got in
_GOT_IN = re.compile(r"\bAccepted \S+ for |auth succeeded|logged in\b|session was opened")


# --- ports -----------------------------------------------------------------------------------------
@dataclass
class Port:
    name: str
    up: bool
    mbps: int = 0
    full: Optional[bool] = None
    partner: str = ""            # what the other end offers (RouterOS says)


def mbps_of(v) -> int:
    """'1Gbps', '100Mbps', '2.5Gbps', '1000' -> Mbps; 0 = no link or not known (-1, 65535…)."""
    s = str(v or "").strip().lower().replace(" ", "")
    m = re.match(r"^(\d+(?:\.\d+)?)(g|m)?(?:bps|b/s)?$", s)
    if not m:
        return 0
    n = int(round(float(m.group(1)) * (1000 if m.group(2) == "g" else 1)))
    return n if 0 < n <= 400000 and n != 65535 else 0


def speed_words(mbps: int) -> str:
    return f"{mbps / 1000:g} Gbps" if mbps >= 1000 else f"{mbps} Mbps"


def link_words(mbps: int, full: Optional[bool]) -> str:
    return speed_words(mbps) + ("" if full is None else " full duplex" if full else " HALF duplex")


def _yes(v) -> Optional[bool]:
    s = str(v or "").strip().lower()
    return True if s in ("true", "yes") else False if s in ("false", "no") else None


def _offers(v) -> str:
    """RouterOS's link-partner-advertising, shorter: '10M-baseT-half;1G-baseT-full' -> '10M-half, 1G-full'."""
    parts = [re.sub(r"-base[A-Za-z0-9]+", "", x.strip()) for x in re.split(r"[;,]", str(v or ""))]
    return ", ".join(x for x in parts if x)


def parse_ros_ports(text: str) -> list:
    out = []
    for ln in (text or "").splitlines():
        p = ln.strip().split("|")
        if len(p) < 4 or not p[0].strip():
            continue
        up = p[1].strip() == "link-ok"
        n = mbps_of(p[2]) if up else 0
        out.append(Port(p[0].strip(), up and n > 0, n, _yes(p[3]) if up else None,
                        _offers(p[4]) if len(p) > 4 else ""))
    return out


def parse_ros_monitor(rows: list) -> list:
    """The main router's `interface/ethernet/monitor` rows (API or REST)."""
    out = []
    for r in rows or []:
        if not isinstance(r, dict) or not r.get("name"):
            continue
        up = str(r.get("status") or "") == "link-ok"
        n = mbps_of(r.get("rate")) if up else 0
        out.append(Port(str(r["name"]), up and n > 0, n, _yes(r.get("full-duplex")) if up else None,
                        _offers(r.get("link-partner-advertising"))))
    return out


def parse_sys_ports(text: str) -> list:
    """/sys/class/net, physical ports only. One whose speed is never known (a VM's virtio NIC
    says -1) is left out: there is nothing to compare."""
    out = []
    for ln in (text or "").splitlines():
        p = ln.split("|")
        if len(p) < 7:
            continue
        name, real, state, speed, duplex, wifi, typ = (x.strip() for x in p[:7])
        if typ != "1" or wifi or not real.startswith("/sys/devices/") or "/virtual/" in real \
                or "/gadget/" in real:
            continue
        n = mbps_of(speed)
        if state == "up" and not n:
            continue
        out.append(Port(name, state == "up", n if state == "up" else 0,
                        {"full": True, "half": False}.get(duplex) if state == "up" else None))
    return out


def parse_esxi_ports(text: str) -> list:
    """`esxcli --formatter=csv network nic list`."""
    rows = [r for r in csv.reader(io.StringIO((text or "").strip())) if r]
    if not rows:
        return []
    ix = {h.strip(): i for i, h in enumerate(rows[0])}

    def g(r, k):
        i = ix.get(k)
        return r[i].strip() if i is not None and i < len(r) else ""
    out = []
    for r in rows[1:]:
        name = g(r, "Name")
        if not name:
            continue
        up = (g(r, "LinkStatus") or g(r, "Link")).lower() == "up"
        n = mbps_of(g(r, "Speed")) if up else 0
        out.append(Port(name, up and n > 0, n,
                        {"full": True, "half": False}.get(g(r, "Duplex").lower()) if up else None))
    return out


PARSE_PORTS = {"mikrotik": parse_ros_ports, "openwrt": parse_sys_ports, "unifi": parse_sys_ports,
               "linux": parse_sys_ports, "esxi": parse_esxi_ports}


def step(st: dict, p: Port, now: float) -> str:
    """One reading of one port against the speed it usually runs at; `st` is the port's record.

    Returns "" (nothing to say), "check" (slower, once: read it again before telling), "drop"
    (slower twice in a row), or "back" (its usual speed again, after a drop). No link is no
    judgement: unplugged is the device's business, not a speed."""
    if not p.up or not p.mbps:
        st.pop("seen_low", None)
        return ""
    full = p.full is not False                  # not said: counted as full
    if p.partner:
        st["partner"] = p.partner
    if not st.get("usual"):
        st.update(usual=p.mbps, usual_full=full)
        return ""
    usual, ufull = int(st["usual"]), bool(st.get("usual_full", True))
    if p.mbps < usual or (p.mbps == usual and ufull and not full):
        if st.get("low_since"):
            st["low_mbps"], st["low_full"] = p.mbps, full
            if now - float(st["low_since"]) >= SETTLE_S:          # its speed now
                st.update(usual=p.mbps, usual_full=full, low_since=0, told=False)
            return ""
        if not st.get("seen_low"):
            st["seen_low"] = now
            return "check"
        st["low_since"] = st.pop("seen_low")
        st["low_mbps"], st["low_full"] = p.mbps, full
        return "drop"
    st.pop("seen_low", None)
    low = float(st.get("low_since") or 0)
    if p.mbps > usual or (p.mbps == usual and full and not ufull):
        st.update(usual=p.mbps, usual_full=full)                  # faster: its usual from now on
    if low:
        st["low_since"] = 0
        st["back_after"] = now - low
        st["cycles"] = [t for t in st.get("cycles") or [] if now - t < WEEK] + [now]
        return "back"
    return ""


def quiet(st: dict, now: float) -> bool:
    """A port lanowl stopped telling about (it changes by itself) — until a month without a change."""
    q = float(st.get("quiet") or 0)
    if q and now - max([q] + list(st.get("cycles") or [])) >= UNQUIET_S:
        st["quiet"] = 0
        return False
    return bool(q)


# --- logs ------------------------------------------------------------------------------------------
def sections(text: str) -> dict:
    """{"ports": text, "log:<source>": text} from one round's output."""
    out, cur, buf = {}, None, []
    for ln in (text or "").splitlines():
        if ln.startswith(_PORTS):
            cur, buf = "ports", []
            out[cur] = buf
        elif ln.startswith(_LOG):
            cur, buf = "log:" + (ln[len(_LOG):].strip() or "log"), []
            out[cur] = buf
        elif cur is not None:
            buf.append(ln)
    return {k: "\n".join(v) for k, v in out.items()}


def ros_line(raw: str) -> tuple:
    """'*2A|2026-03-14 07:05:12|system;error;critical|router was …' -> (key, shown line, topics).
    The key has the line's minute and second: after a restart the ids start again, and the same boot
    writes the same words under the same ones. Not its date, which RouterOS writes another way the
    next day, nor its hour, which the summer time may move."""
    p = raw.split("|", 3)
    if len(p) < 4:
        return raw, raw, set()
    topics = {t for t in p[2].split(";") if t}
    return f"{p[0]}|{p[1][-5:]}|{p[2]}|{p[3]}", f"{p[1]} {','.join(p[2].split(';'))}: {p[3]}", topics


def _old_key(key: str) -> str:
    """ros_line's key as records written before 0.6.2 hold it: without the time."""
    p = key.split("|", 3)
    return f"{p[0]}|{p[2]}|{p[3]}" if len(p) == 4 else key


def _h(s: str) -> str:
    return hashlib.sha1(s.encode("utf-8", "replace")).hexdigest()[:12]


def new_since(keys: list, anchor: list) -> tuple:
    """(index of the first new line, whether the last read was found). The new lines are those
    after the last one the previous read ended with; with that read gone (a restart emptied the
    log, or more was written than one read holds), all of them."""
    a = set(anchor or [])
    for i in range(len(keys) - 1, -1, -1):
        if _h(keys[i]) in a:
            return i + 1, True
    return 0, False


def tags_of(line: str) -> list:
    return [t for t, rx in TAGS if rx.search(line)]


def hum(kind: str, line: str, topics: set) -> bool:
    if kind == "mikrotik":
        # a logout is never news alone: its login, from where, is the line that says who
        return (bool(topics & _ROS_HUM_TOPICS) and not (topics & _ROS_BAD)) or bool(_LOGGED_OUT.search(line))
    return bool(_SYSLOG_HUM.search(line))


def login_of(line: str, kind: str) -> tuple:
    """(user, address) of a line of this kind of device that says a login went through, or ended;
    ("", "") for any other."""
    m = next((m for m in (rx.search(line) for rx in _LOGIN.get(kind, ())) if m), None)
    return (m.group(1), m.group(2).strip("[]")) if m else ("", "")


def learn_self(lines: list, user: str, kind: str) -> str:
    """The address the device saw lanowl's own login come from: the last ssh login of lanowl's user
    in what was just read (the read ran inside it). '' when none."""
    for ln in reversed(lines):
        who, addr = login_of(ln, kind)
        if who and who == user and (" via " not in ln or ln.rstrip().endswith(" via ssh")):
            return addr
    return ""


def own(line: str, user: str, addrs: set, kind: str) -> bool:
    """lanowl's own login, logout or command — not news. A login as lanowl's user from anywhere
    else, or as another user from lanowl's machine, is somebody else, and stays: so does one written
    in a way that does not say who."""
    who, addr = login_of(line, kind)
    if who:
        return addr in addrs and user in ("", who)
    if _GOT_IN.search(line):
        return False
    if last_addr(line) in addrs - {""} and _SESSION.search(line):
        m = _NAMED.search(line)
        return not user or m is None or m.group(1) == user
    if _OWN_SUDO.search(line):
        return True
    return bool(user and re.search(
        HEAD + PROG + r"pam_unix\((?:sshd|sudo):session\): session (?:opened|closed) for user "
        rf"(?:{re.escape(user)}\b|root\(uid=0\) by {re.escape(user)}\b)", line))


# --- the shape of a line ---------------------------------------------------------------------------
# A line with only what changes every time replaced by a placeholder: a time, a process id, a source
# port, a counter, the number of a duration or a size, a long digest. What says WHO and WHAT stays — user names,
# addresses, host names, program names, the words — so "root logged in from A" and the same from B
# are two shapes. Applied in this order (a time before its digits, a port after its address); a MAC
# address (aa:bb:cc:00:11:22) is an identity and is left alone.
_EPH = r"(?:3[3-9]\d{3}|[4-6]\d{4})"
_SHAPE = (
    (re.compile(r"\b(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun)\s+[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}(?:\s+\d{4})?"), "<time>"),
    (re.compile(r"\b[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}(?:\s+\d{4})?"), "<time>"),
    (re.compile(r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?"), "<time>"),
    (re.compile(r"\b[a-z]{3}/\d{1,2}/\d{4}\s+\d{2}:\d{2}:\d{2}"), "<time>"),                    # RouterOS
    (re.compile(r"\b\d{4}-\d{2}-\d{2}\b|\b\d{1,2}/\d{1,2}/\d{2,4}\b"), "<date>"),
    (re.compile(r"(?<![\w:])\d{1,2}:\d{2}:\d{2}(?:[.,]\d+)?(?![\w:])"), "<time>"),
    (re.compile(r"\[\s*\d+\.\d+\]"), "[<uptime>]"),                                  # kernel: [ 1234.567890]
    (re.compile(r"(?<=\w)\[\d+\]"), "[<pid>]"),                                          # sshd[1234]
    (re.compile(r"\b(pid|tid|sid|sess|session|seq|sequence|count|counter|serial|len|"
                r"size|bytes|packets|pkts|rx|tx|sent|rcvd|received)(\s*[=:#]\s*|\s+)\d+\b"), r"\1\2<n>"),
    # only a port from the range a client is given for one connection (33000 and up): a low one
    # names a service, and "the same line on another port" must stay another shape
    (re.compile(r"\bport\s+%s\b" % _EPH), "port <port>"),                              # sshd: from A port 51234
    (re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3}):%s\b" % _EPH), r"\1:<port>"),       # 192.168.10.5:51234
    (re.compile(r"(\]):%s\b" % _EPH), r"\1:<port>"),                                      # [fe80::1]:51234
    # a duration or a size loses its number and keeps its unit: 5 s and 5 hours, 10 MB and 10 GB
    # are not the same line
    (re.compile(r"\b\d+m\d+s\b"), "<n>m<n>s"),
    (re.compile(r"(?<![\w.])\d+(?:\.\d+)?(ms|us|s)\b"), r"<n>\1"),
    (re.compile(r"\b\d+(?:\.\d+)?\s(ms|us|secs?|seconds?|min|minutes?|hours?)\b"), r"<n> \1"),
    (re.compile(r"\b\d+(?:\.\d+)?(\s?)([KMGT]i?B|bytes?)\b"), r"<n>\1\2"),
    (re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"), "<hex>"),
    # only a long digest (32 and up): a shorter hex word can be a name, a key id, a MAC without colons
    (re.compile(r"\b(?:0x)?[0-9a-fA-F]{32,}\b"), "<hex>"),
    (re.compile(r"\*[0-9A-F]+\b"), "*<id>"),                                             # RouterOS ids
    (re.compile(r"#\d+\b"), "#<n>"),
)


def shape_of(line: str) -> str:
    """The line with its volatile parts replaced (see above); '' for a blank one. Pure."""
    s = line or ""
    for rx, rep in _SHAPE:
        s = rx.sub(rep, s)
    s = re.sub(r"\s+", " ", s).strip()
    # a long line keeps its head to read and a mark of the whole: two lines that differ only past
    # the cut (the user, the address) must never share a shape
    return s if len(s) <= SHAPE_MAX else f"{s[:SHAPE_MAX - 15]}… #{_h(s)}"


# --- recurring events --------------------------------------------------------------------------------
# The same tagged line on many nights (a port that drops at about the same hour) is judged once, then
# counted: the code keeps, per device, the days each shape was seen and the minute of the day; the
# owl reads that history and interprets it.
_PREFIX = re.compile(r"^\[([a-z,-]+)\]\s+")
_MON = {m: i + 1 for i, m in enumerate("jan feb mar apr may jun jul aug sep oct nov dec".split())}
_T_ISO = re.compile(r"\b(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})")
_T_ROS = re.compile(r"\b([A-Za-z]{3})/(\d{1,2})/(\d{4})\s+(\d{2}):(\d{2}):(\d{2})")
_T_SYS = re.compile(r"\b([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})(?:\s+(\d{4}))?")
_T_BARE = re.compile(r"^(\d{1,2}):(\d{2}):(\d{2})(?![\w:])")


def line_time(line: str, now: float) -> float:
    """The event's own time read from the line, as local time; `now` when the line has none or it is
    not plausible (older than 35 days, more than a day ahead). A leading "[tag,tag] " is skipped."""
    s = _PREFIX.sub("", line or "", count=1)
    t = None
    try:
        m = _T_ISO.search(s)
        if m:
            t = datetime(*(int(x) for x in m.groups())).timestamp()
        else:
            m = _T_ROS.search(s)
            if m and m.group(1).lower() in _MON:
                t = datetime(int(m.group(3)), _MON[m.group(1).lower()], int(m.group(2)), int(m.group(4)),
                             int(m.group(5)), int(m.group(6))).timestamp()
            else:
                m = _T_SYS.search(s)
                if m and m.group(1).lower() in _MON:
                    mo, dd, hh, mi, ss = _MON[m.group(1).lower()], *(int(m.group(i)) for i in (2, 3, 4, 5))
                    if m.group(6):
                        t = datetime(int(m.group(6)), mo, dd, hh, mi, ss).timestamp()
                    else:
                        y = datetime.fromtimestamp(now).year
                        t = datetime(y, mo, dd, hh, mi, ss).timestamp()
                        if t > now + 86400:                 # December's line read in January
                            t = datetime(y - 1, mo, dd, hh, mi, ss).timestamp()
                else:
                    m = _T_BARE.match(s)
                    if m:
                        dt = datetime.fromtimestamp(now).replace(hour=int(m.group(1)), minute=int(m.group(2)),
                                                                 second=int(m.group(3)), microsecond=0)
                        t = (dt - timedelta(days=1) if dt.timestamp() > now else dt).timestamp()
    except (ValueError, OverflowError, OSError):
        t = None
    return t if t is not None and now - 35 * 86400 <= t <= now + 86400 else now


def line_epoch(line: str, now: float) -> float:
    """The line's own instant: its zone honoured when it writes one (ESXi's UTC "Z", a journal's
    "+0100"), else line_time's reading of it as local time."""
    m = _T_ZONED.search(_PREFIX.sub("", line or "", count=1))
    if m:
        try:
            z = m.group(7)
            tz = timezone.utc if z == "Z" else timezone(
                (1 if z[0] == "+" else -1) * timedelta(hours=int(z[1:3]), minutes=int(z[-2:])))
            t = datetime(*(int(x) for x in m.groups()[:6]), tzinfo=tz).timestamp()
            if now - 35 * 86400 <= t <= now + 86400:
                return t
        except (ValueError, OverflowError, OSError):
            pass
    return line_time(line, now)


def matters(line: str) -> int:
    """2 a tagged line, 1 one with an error word, 0 the rest (see pick)."""
    return 2 if _PREFIX.match(line or "") else 1 if _ERRWORD.search(line or "") else 0


def pick(lines: list, n: int) -> list:
    """At most `n` of `lines`, in their order: the tagged ones first, then those with an error word,
    then the newest of the rest; within each, the newest when they do not all fit. Pure."""
    if len(lines) <= n:
        return list(lines)
    keep = set()
    for rank in (2, 1, 0):
        idx = [i for i, ln in enumerate(lines) if matters(ln) == rank]
        room = n - len(keep)
        if room <= 0:
            break
        keep.update(idx[-room:])
    return [ln for i, ln in enumerate(lines) if i in keep]


# A line's own time in another zone than this machine's (ESXi writes UTC, "…Z"): the local time is
# put in front, the line kept as written after it ("14:05:09 · 2026-03-14T13:05:09.123Z …"), so the
# owl and the owner read the time on their own clock and the device's words stay whole.
_LOCAL_FRONT = re.compile(r"^(?:\d{2}/\d{2} )?\d{2}:\d{2}:\d{2} · ")


def local_front(line: str, now: float) -> str:
    """The line with the local time in front when it writes its time in another zone; as it is
    otherwise (no zone, or this machine's own). Pure but for the local zone."""
    m = _T_ZONED.search(line or "")
    if not m or _LOCAL_FRONT.match(line or ""):
        return line
    t = line_epoch(m.group(0), now)
    lt = datetime.fromtimestamp(t).astimezone()
    z = m.group(7)
    off = 0 if z == "Z" else (1 if z[0] == "+" else -1) * (int(z[1:3]) * 60 + int(z[-2:]))
    if lt.utcoffset() == timedelta(minutes=off):
        return line
    day = "" if lt.date() == datetime.fromtimestamp(now).astimezone().date() else lt.strftime("%d/%m ")
    return f"{day}{lt.strftime('%H:%M:%S')} · {line}"


def event_shape(line: str) -> str:
    """The shape of the line without its "[tags] " prefix nor the local time put in front of it: the
    same event on another night is one shape."""
    return shape_of(_LOCAL_FRONT.sub("", _PREFIX.sub("", line or "", count=1), count=1))


def shape_words(shape: str) -> str:
    """The shape for people: no <time>/<date> placeholders, one space, at most 90 characters."""
    s = re.sub(r"\s+", " ", re.sub(r"<(?:time|date)>", "", shape or "")).strip()
    return s if len(s) <= 90 else s[:89].rstrip() + "…"


def _day(ts: float) -> str:
    return time.strftime("%Y-%m-%d", time.localtime(ts))


def _minute(ts: float) -> int:
    lt = time.localtime(ts)
    return lt.tm_hour * 60 + lt.tm_min


def _hm(m: int) -> str:
    return f"{int(m) // 60:02d}:{int(m) % 60:02d}"


def _dmy(day: str) -> str:
    try:
        d = datetime.strptime(day, "%Y-%m-%d")
        return f"{d.day} {d:%b}"
    except ValueError:
        return day


def pattern_of(days: dict, today: str, now: float) -> Optional[dict]:
    """`days`: {"YYYY-MM-DD": {"n": lines that day, "min": minute of day of the first}}. A pattern is
    the same line on PATTERN_DAYS different days (not `today`) within PATTERN_WITHIN_D days; None
    with fewer. Its "window" is the PATTERN_HOURS-wide stretch of the 24h circle (it can wrap
    midnight) that holds most days, as (start_min, end_min), when it holds at least PATTERN_DAYS
    days and PATTERN_SHARE of all of them; else None."""
    cut = _day(now - PATTERN_WITHIN_D * 86400)
    use = {k: v for k, v in (days or {}).items() if k != today and k >= cut and isinstance(v, dict)}
    if len(use) < PATTERN_DAYS:
        return None
    mins = [int(v.get("min") or 0) % 1440 for v in use.values()]
    span = PATTERN_HOURS * 60
    best = None
    for s0 in sorted(set(mins)):
        held = [m for m in mins if (m - s0) % 1440 <= span]
        if best is None or len(held) > len(best[1]):
            best = (s0, held)
    s0, held = best
    win = None
    if len(held) >= PATTERN_DAYS and len(held) >= PATTERN_SHARE * len(mins):
        win = (s0, (s0 + max((m - s0) % 1440 for m in held)) % 1440)
    ds = sorted(use)
    inside = len(held) if win else 0
    return {"days": len(use), "first": ds[0], "last": ds[-1], "max": max(int(v.get("n") or 1) for v in use.values()),
            "window": win, "inside": inside, "outside": len(use) - inside}


def in_window(window, minute: int) -> bool:
    """Whether `minute` is inside the observed span padded evenly on both sides to PATTERN_HOURS."""
    if not window:
        return False
    a, b = window
    span = (b - a) % 1440
    total = max(span, PATTERN_HOURS * 60)
    return (minute - (a - (total - span) / 2)) % 1440 <= total


def _line_tags(line: str) -> list:
    """The tags a line reaches the owl with ("[link] ..."); tags_of for one that has no prefix."""
    m = _PREFIX.match(line or "")
    return m.group(1).split(",") if m else tags_of(line or "")


def history_items(batch: list, now: float) -> list:
    """(shape, first history tag, the event's time) for each line of the batch with a HISTORY tag."""
    out = []
    for ln in batch:
        h = [x for x in _line_tags(ln) if x in HISTORY_TAGS]
        if h:
            out.append((event_shape(ln), h[0], line_epoch(ln, now)))
    return out


# --- the module --------------------------------------------------------------------------------------
@dataclass
class Target:
    ip: str
    name: str
    kind: str
    ports: bool
    logs: bool
    auth: bool = False          # a Linux journal's auth lines too (hostlog.py does not read them)


SYSTEM = """You read new lines from the own log of one device on a home network: {about}.
lanowl already removed the routine (Wi-Fi clients joining and leaving, DHCP, its own logins) and
marks a line it recognises with a tag in brackets: [link], [reboot], [storage], [hardware],
[memory], [login], [failed-login], [config].

Most of what is left is still normal: a port going down and up once, a computer that sleeps, the
owner logging in from the home network, a clock set after a start, a service restarting once, a
warning the device writes every day. Then say nothing: "problem": false.

"problem": true only for what the owner should know or act on:
  - the device restarted on its own (not by lanowl: see LANOWL'S OWN ACTIONS), above all without
    a proper shutdown, which is a power cut;
  - a link going down and up again and again, or coming back slower;
  - storage, disk or filesystem errors; out of memory; temperature, fans, power supply;
  - a login that does not fit (from outside the home network, a user that should not be there,
    failed passwords again and again), or anything that reads like someone getting in;
  - anything else that reads like a fault building up.

Say what happened and when, with the device's own words for it. Never a reason the lines do not
show. One line is one event: never "failing", "degrading" or "dying" from a single line. If the
network had no internet at the time (WHAT WAS HAPPENING), what failed for that is not a finding.

Reply with ONLY this JSON object, no prose and no code fence:
{{"problem": true|false,
 "restarted": true|false,
 "kind": "security"|"health",
 "severity": "critical"|"warning"|"info",
 "summary": "<at most two short sentences, the only text the owner reads on the phone>",
 "detail": "<the evidence, for the dashboard: the key lines quoted>"}}

"restarted": true only when the summary says the device itself started again (a boot, a power
cut), never for a service or a daemon restarting.
"kind": "security" for access (logins, users, failed passwords, configuration changed by
someone), "health" for the device working. "critical" only for someone getting in or a device
about to fail; a restart or a flapping link is "warning"."""

# Said when a verdict calls a restart that the journal's boot id denies (asked once more)
NOT_RESTARTED = ("CORRECTION: your verdict said the machine restarted. lanowl read the journal's boot id: "
                 "it is the same boot as at the last read, so it did NOT restart. Judge the lines again "
                 "without a restart; \"restarted\" is false. Say a problem only if one is left.")
# Said when a verdict tells a VM's restart that lanowl already told the owner at once (asked once more)
ALREADY_TOLD = ("CORRECTION: your verdict tells the machine's restart. lanowl already told the owner that "
                "restart. Judge the lines again for anything else; \"restarted\" "
                "is false. Say a problem only if something else is left.")

# The words for an event that recurs, asked only AFTER the verdict above said it is worth telling:
# a model that knows "this happens most nights" calls the same night nothing, and an event the
# owner is told once must be told every time. So the history never reaches the verdict, only the
# words — and the code keeps the verdict's "problem" and "severity" whatever this call answers.
AGAIN = SYSTEM + """

THIS TIME the lines were already judged worth telling: "problem" is true and "severity" is
"{sev}". Keep both; write the words again, with what lanowl counted.

THE SAME LINES BEFORE is how often lanowl saw each of these lines on this device in the last 30
days, counted by the code: use its numbers and no others.
  - The summary says today's event, that it happened again, on how many days, and the usual
    hours when lanowl gives them. The count is lanowl's: "on 13 of the last 30 days", never
    "every night" or "always" when the number says less.
  - A line that returns at the same hours points to something on a clock (what is at the other
    end of the cable restarting or updating itself at night, a timer, a scheduled job), not to a
    loose cable or a one-off fault. Name that as a guess ("likely", once): it is the one reason
    you may give that the lines do not show.
  - NEW PATTERN: two sentences. What happens, on how many days of the 30 and at which hours;
    then the guess. Never that it is new, or that the owner was not told.
  - No NEW PATTERN marker: the owner was told the pattern already. One short sentence: today's
    event, "again", the count.
  - OUTSIDE ITS USUAL HOURS or MORE THAN USUAL: that is the news, say it first.
Never "nothing needs you" here: the event is told."""


@dataclass
class DevWatch:
    """The rounds, the port records, the log triage. Its own task (`run`), like hostlog.py: an ssh
    login to a wedged box must not stall the sweep or the WAN watcher."""
    a: object                                   # main.Lanowl
    on_alert: Callable[..., None]
    agent: Optional[object] = None
    llm_busy: Optional[Callable[[], bool]] = None
    model_on: Optional[Callable[[], bool]] = None
    on_event: Optional[Callable[..., None]] = None

    rec: dict = field(default_factory=dict)
    findings: list = field(default_factory=list)
    _recheck: dict = field(default_factory=dict)    # ip -> when to read its ports again
    _soon: dict = field(default_factory=dict)       # ip -> when to read it, before its hour is up
    _router_last: float = 0.0
    _router_error: str = ""
    _stop: bool = False
    _busy: bool = False

    def __post_init__(self):
        c = self.cfg
        self.enabled = bool(c.get("enabled", True))           # on unless switched off
        self.ports_on = self.enabled and bool(c.get("ports", True))
        self.logs_on = self.enabled and bool(c.get("logs", True))
        self.every_s = max(1.0, float(c.get("every_h") or 1)) * 3600      # never more often
        self.router_every_s = max(30.0, float(c.get("router_every_s") or 60))
        self.quiet_days = float(c.get("quiet_days", 7) or 0)
        t = c.get("triage") or {}
        self.timeout_s = float(t.get("timeout_s", 120))
        self.max_lines = int(t.get("max_lines", 60))
        rc = c.get("routine") if isinstance(c.get("routine"), dict) else {}
        self.routine_after = max(0, num(rc.get("after"), ROUTINE_AFTER, int))     # 0: learns nothing
        self.routine_forget_s = num(rc.get("forget_days"), ROUTINE_FORGET_D, float) * 86400
        self.notify = [str(x) for x in (t.get("notify_severities") or ["critical", "warning"])]
        try:
            self.rec = self.a.state.load_record("devwatch") or {}
        except Exception:
            log.warning("devwatch: record unreadable, starting empty", exc_info=True)
            self.rec = {}
        self.rec.setdefault("dev", {})
        self.rec.setdefault("ports", {})
        if self.enabled:
            self.rec.setdefault("started", time.time())     # the quiet days count from here

    @property
    def cfg(self) -> dict:
        c = (self.a.cfg or {}).get("devwatch")
        return c if isinstance(c, dict) else {}

    def _save(self):
        if not getattr(self.a, "_persist_alerts", True):
            return
        try:
            self.a.state.save_record("devwatch", self.rec)
        except Exception as e:
            log.warning("devwatch: record not saved: %s", e)

    # --- what is read ------------------------------------------------------------------------
    def _hostlog_reads(self, ip: str) -> bool:
        hl = getattr(self.a, "hostlog", None)
        return bool(hl is not None and hl.enabled and any(
            h.ip == ip and not getattr(h, "blind", False) for h in hl.watched))

    def targets(self) -> list:
        """Every device this reads: a kind with ports and a log, a login of the sort it needs
        (devread.py decides), never the main router (its ports are read over the API, its log by
        wanwatch.py)."""
        if not self.enabled:
            return []
        rh = router_host(self.a.cfg)
        out = []
        for d in self.a.inv.devices:
            kind = str(d.attrs.get("kind") or "")
            if kind not in KINDS or d.ip == rh:
                continue
            try:
                reads = self.a.devreads.reads_of(d.ip)
            except Exception:
                reads = {}
            if "ports" not in reads:
                continue
            pl = self.a.kinds.plan(d.ip) if getattr(self.a, "kinds", None) is not None else None
            logs = self.logs_on and pl is not None and "logs" in pl.features
            if not (self.ports_on or logs):
                continue
            out.append(Target(d.ip, d.name, kind, self.ports_on, logs,
                              auth=kind == "linux" and logs and not self._hostlog_reads(d.ip)))
        return out

    def target(self, ip: str) -> Optional[Target]:
        return next((t for t in self.targets() if t.ip == ip), None)

    # --- the clock ---------------------------------------------------------------------------
    async def run(self):
        if not self.enabled:
            log.info("devwatch: off (devwatch.enabled)")
            return
        self.rec.setdefault("started", time.time())
        log.info("devwatch: %d device(s) every %gh, the main router's ports every %ds over its API "
                 "(hourly without it)%s", len(self.targets()), self.every_s / 3600, self.router_every_s,
                 "" if self.ports_on else " (ports off)")
        await asyncio.sleep(20)
        rounds: Optional[asyncio.Task] = None
        while not self._stop:
            now = time.time()
            rh = router_host(self.a.cfg)
            again = self._recheck.get(rh)
            if self.ports_on and (now - self._router_last >= self.router_every()
                                  or (again is not None and now >= again)):
                self._router_last = now
                self._recheck.pop(rh, None)
                try:
                    await self.router_round()
                except Exception:
                    log.exception("devwatch: the main router's ports")
            if rounds is None or rounds.done():
                rounds = asyncio.ensure_future(self._due_rounds())
            await asyncio.sleep(10)

    def stop(self):
        self._stop = True

    async def _due_rounds(self):
        """The devices whose hour is up, one at a time; then the ports read again a minute after
        they looked slower."""
        now = time.time()
        self.drop_gone()
        for t in self.targets():
            if self._stop:
                return
            d = self.rec["dev"].get(t.ip) or {}
            re_at = self._recheck.get(t.ip)
            if re_at is not None and now >= re_at:
                self._recheck.pop(t.ip, None)
                await self._guard(self.round(t, ports_only=True))
            elif now - float(d.get("last") or 0) >= self.every_s or now >= self._soon.get(t.ip, now + 1):
                self._soon.pop(t.ip, None)
                await self._guard(self.round(t))

    def look_soon(self, ip: str, at: float):
        """Read this device's log at `at` instead of at its hour: it came back with others, and whether
        it started again says what happened. Only a Linux log says it; at most every SOON_S."""
        t = self.target(ip) if self.enabled else None
        if t is None or t.kind != "linux" or not t.logs:
            return
        last = float((self.rec["dev"].get(ip) or {}).get("last") or 0)
        self._soon[ip] = max(at, last + SOON_S)

    async def _guard(self, coro):
        try:
            await coro
        except Exception:
            log.exception("devwatch: a round failed")

    # --- the main router, over its connection --------------------------------------------------
    @staticmethod
    def _api(cfg):
        from . import routeros
        return routeros.shared(cfg)

    def router_every(self) -> float:
        """Every `router_every_s` while its API connection is up; hourly otherwise: over REST each
        read is a login in the router's own log (routeros.py)."""
        r = self._api(self.a.cfg)
        return self.router_every_s if (r.enabled and r.up) else self.every_s

    async def router_round(self):
        ip = router_host(self.a.cfg)
        if not ip:
            return
        r = self._api(self.a.cfg)
        eth = await r.request("GET", "interface/ethernet", None, 20)
        if isinstance(eth, dict):
            self._router_error = str(eth.get("error") or "no answer")
            return
        names = [str(x.get("name")) for x in eth if isinstance(x, dict) and x.get("name")
                 and str(x.get("disabled")) not in ("true", "yes")]
        if not names:
            return
        rows = await r.request("POST", "interface/ethernet/monitor",
                               {"numbers": ",".join(names), "once": ""}, 20)
        if isinstance(rows, dict) or len(rows or []) != len(names):
            rows = []                           # one port at a time, where a list is refused
            for n in names:
                x = await r.request("POST", "interface/ethernet/monitor", {"numbers": n, "once": ""}, 20)
                if isinstance(x, list) and x:
                    rows.append({**x[0], "name": x[0].get("name") or n})
        self._router_error = ""
        dev = self.a.inv.get(ip)
        # every minute, its next read is the second one; hourly (no API), read again in a minute
        self._ports(Target(ip, dev.name if dev is not None else "the main router", "mikrotik", True,
                           False), parse_ros_monitor(rows), time.time(),
                    recheck=self.router_every() > CONFIRM_S)
        self._save()

    # --- a device's round ----------------------------------------------------------------------
    def command(self, t: Target, ports_only: bool = False) -> str:
        d = self.rec["dev"].get(t.ip) or {}
        if t.kind == "mikrotik":
            parts = [f':put "{_PORTS}"', ROS_PORTS]
            if t.logs and not ports_only:
                parts += [f':put "{_LOG} log"', ROS_LOG]
            return "; ".join(parts)
        parts = [f'echo "{_PORTS}"', ESXI_PORTS if t.kind == "esxi" else SYS_PORTS]
        if t.logs and not ports_only:
            parts.append(self._linux_log(t, d) if t.kind == "linux" else LOGS[t.kind])
        return "; ".join(parts)

    @staticmethod
    def _linux_log(t: Target, d: dict) -> str:
        cur = str(d.get("cursor") or "")
        match = JOURNAL_MATCH + (JOURNAL_AUTH if t.auth else "")
        # first read: only where the journal is now (its newest entry's cursor), nothing told
        sel = (f"--after-cursor={shlex.quote(cur)} -n {JOURNAL_MAX} {match}" if cur else "-n 1")
        return (f'if command -v journalctl >/dev/null 2>&1; then echo "{_LOG} journal"; '
                f"journalctl --no-pager -o short-iso --show-cursor {sel} 2>&1; "
                f"echo \"{_BTIME} $(awk '/^btime/{{print $2}}' /proc/stat 2>/dev/null)\"; "
                f'elif [ -r /var/log/syslog ]; then echo "{_LOG} syslog"; tail -n 600 /var/log/syslog; '
                f'elif [ -r /var/log/messages ]; then echo "{_LOG} messages"; tail -n 600 /var/log/messages; '
                f'elif command -v logread >/dev/null 2>&1; then echo "{_LOG} logread"; logread | tail -n 600; fi')

    async def _exec(self, t: Target, cmd: str, root: bool = False) -> tuple:
        dr = self.a.devreads
        if t.kind == "mikrotik":
            return await dr._routeros(t.ip, cmd, 60)
        rc, out, err = await dr._ssh1(t.ip, cmd, 60, root)
        if rc is None or (rc != 0 and not (out or "").strip()):
            last = ((err or out or "").strip().splitlines() or ["no answer"])[-1][:160]
            return False, last
        return True, out

    async def round(self, t: Target, ports_only: bool = False):
        now = time.time()
        d = self.rec["dev"].setdefault(t.ip, {})
        if not ports_only:
            d["last"] = now                     # claimed: a slow or failed one is not retried at once
        ok, out = await self._exec(t, self.command(t, ports_only), root=bool(d.get("root")))
        if ok and t.kind == "linux" and t.logs and not ports_only and not d.get("root") \
                and _NO_RIGHTS.search(out):
            d["root"] = True                    # the journal is root's (or adm's) on this one
            ok, out = await self._exec(t, self.command(t), root=True)
        d["ok"], d["error"] = ok, "" if ok else out
        if not ok:
            log.info("devwatch: %s (%s): %s", t.name, t.ip, out)
            self._save()
            return
        sec = sections(out)
        if t.ports and "ports" in sec:
            self._ports(t, PARSE_PORTS[t.kind](sec["ports"]), now, recheck=not ports_only)
        if t.logs and not ports_only:
            await self._logs(t, d, sec, now)
        self._save()

    # --- ports: the speed it usually runs at --------------------------------------------------
    def _ports(self, t: Target, ports: list, now: float, recheck: bool):
        for p in ports:
            key = f"{t.ip}|{p.name}"
            st = self.rec["ports"].setdefault(key, {})
            st.pop("gone", None)
            # kept with the port: a restart (a deploy, Restart to apply) must not leave every sheet
            # saying "not read yet" until the device's next hourly round
            st["last"] = {"at": now, "up": p.up, "mbps": p.mbps, "full": p.full}
            ev = step(st, p, now)
            if ev == "check" and recheck:
                self._recheck[t.ip] = now + CONFIRM_S
            elif ev in ("drop", "back"):
                self._tell_port(t, p, st, ev, now)
        # a port not in this read: off its sheet at once, but its usual speed and its mute are kept —
        # one read that failed for it must not make 100 Mbps its usual. Out of the record in a month.
        seen = {f"{t.ip}|{p.name}" for p in ports}
        for k, st in list(self.rec["ports"].items()):
            if k.startswith(t.ip + "|") and k not in seen and now - st.setdefault("gone", now) > GONE_S:
                del self.rec["ports"][k]

    def _tell_port(self, t: Target, p: Port, st: dict, ev: str, now: float):
        who = label(t.name, t.ip)
        detail = {"ip": t.ip, "name": t.name, "port": p.name, "event": ev, "mbps": p.mbps,
                  "full": p.full, "usual": st.get("usual")}
        if self.on_event is not None:
            try:
                self.on_event("link", None, json.dumps(detail, ensure_ascii=False), None)
            except Exception:
                pass
        stamp = time.strftime("%H:%M")
        if ev == "drop":
            log.warning("devwatch: %s %s at %s, usually %s", who, p.name, link_words(p.mbps, p.full),
                        speed_words(int(st["usual"])))
            if st.get("muted") or quiet(st, now):
                st["told"] = False
                return
            st["told"] = True
            offers = st.get("partner") or ""
            # the header, then the device and what is wrong with it, a fact a line
            self.on_alert(f"🟡 <b>LINK SLOWER</b> {stamp} — {blabel(t.name, t.ip)}\n\n"
                          f"{_html(p.name)} is at <b>{_html(link_words(p.mbps, p.full))}</b>.\n"
                          f"It usually runs at "
                          f"{_html(link_words(int(st['usual']), bool(st.get('usual_full', True))))}."
                          + (f"\n<i>The other end offers: {_html(offers)}</i>" if offers else ""),
                          f"link:{t.ip}:{p.name}")
            return
        log.info("devwatch: %s %s back at %s after %s", who, p.name, link_words(p.mbps, p.full),
                 human_duration(st.get("back_after") or 0))
        told, st["told"] = bool(st.get("told")), False
        by_itself = len(st.get("cycles") or []) >= QUIET_AFTER and not st.get("quiet")
        if by_itself:
            st["quiet"] = now
        if not told:
            return
        self.on_alert(f"🟢 <b>LINK BACK</b> {stamp} — {blabel(t.name, t.ip)}\n\n"
                      f"{_html(p.name)} is at {_html(link_words(p.mbps, p.full))} again, after "
                      f"{_html(human_duration(st.get('back_after') or 0))} at "
                      f"{_html(speed_words(int(st.get('low_mbps') or 0)))}."
                      + (f"\n\n<i>The {_nth(len(st['cycles']))} time this week: the device behind it "
                         "changes the link by itself (one going to sleep does). Not told again; its "
                         "sheet still shows it.</i>" if by_itself else ""),
                      f"link:{t.ip}:{p.name}")

    def set_mute(self, ip: str, port: str, on: bool, by: str = "the dashboard") -> dict:
        key = f"{ip}|{port}"
        st = self.rec["ports"].get(key)
        if st is None:
            return {"ok": False, "error": f"no port {port} known on {ip}"}
        st["muted"] = bool(on)
        if not on:
            st["quiet"] = 0
        self._save()
        dev = self.a.inv.get(ip)
        who = label(dev.name if dev is not None else "", ip)
        self.a._emit_telegram("digest", (f"🔕 <b>{_html(port)}</b> on {_html(who)}: its speed changes are no "
                                         f"longer told (muted from {_html(by)})." if on else
                                         f"🔔 <b>{_html(port)}</b> on {_html(who)}: its speed changes are "
                                         f"told again (from {_html(by)})."), event={"category": "maintenance"})
        return {"ok": True, "muted": bool(on)}

    # --- logs: what is new, what is routine, what the owl reads -------------------------------
    async def _logs(self, t: Target, d: dict, sec: dict, now: float):
        logs = {k[4:]: v for k, v in sec.items() if k.startswith("log:")}
        if not logs:
            d["log_error"] = "no log to read on it (no journal, syslog or logread)"
            return
        d.pop("log_error", None)
        cands, routine = self._new_lines(t, d, logs)
        fresh, learned = self._not_learned(d, cands, now)
        routine += learned
        d["routine"] = int(d.get("routine") or 0) + routine
        self._old_news(d, now)
        if learned and not fresh:
            log.info("devwatch: %s: only routine lines (%d)", t.name, learned)
        if fresh:
            d["recent"] = (list(d.get("recent") or []) + [{"ts": now, "line": x} for x in pick(fresh, RECENT_N)])[-RECENT_N:]
            self._keep_waiting(d, fresh, now)
        # the lines are kept before anything slow: the place in the log has moved past them
        if d.get("boot_tell"):
            if self._told_with_others(t, d):
                d["boot_told"], d["boot_told_at"] = d.pop("boot_tell"), now
            else:
                await self._tell_restart(t, d, now)
        if d.get("pending"):            # these, or the ones of a round the owl was busy or off in
            await self._triage(t, d, routine)

    @staticmethod
    def _old_news(d: dict, now: float):
        """The lines that have waited for the owl for more than a day are no news (logqueue.py's rule),
        nor is a boot among them: told now, an old restart would read as a new one. Counted
        from when they came: the date a line carries is whoever's wrote it (or a clock's that is wrong).
        A record from before 0.6.2 does not say when they came: their own date, that once."""
        pend, came = list(d.get("pending") or []), d.get("came")
        if not isinstance(came, dict):
            came = {_h(ln): line_epoch(ln, now) for ln in pend}
        kept = [ln for ln in pend if now - came.get(_h(ln), now) < KEEP_S]
        d["pending"], d["came"] = kept, {_h(ln): came.get(_h(ln), now) for ln in kept}
        if len(kept) == len(pend):
            return
        if not kept:
            d.pop("left_out", None)
        if now - float(d.get("boot_at") or now) >= KEEP_S and not d.get("boot_tell"):
            d.pop("boot_new", None)

    @staticmethod
    def _keep_waiting(d: dict, fresh: list, now: float):
        """The new lines beside those that wait, PENDING_MAX at most, each with when it came."""
        waiting = list(d.get("pending") or []) + fresh
        d["pending"] = pick(waiting, PENDING_MAX)
        d["left_out"] = int(d.get("left_out") or 0) + len(waiting) - len(d["pending"])
        came = d.get("came") or {}
        d["came"] = {_h(ln): came.get(_h(ln), now) for ln in d["pending"]}

    def _new_lines(self, t: Target, d: dict, logs: dict) -> tuple:
        """([(line, its tags)] written since the last read and not routine, how many were)."""
        lg = self.a.access.login(t.ip)
        user = (lg.user if lg is not None else "") or ""
        out, routine = [], 0
        anchors = d.setdefault("anchor", {})
        old_keys = t.kind == "mikrotik" and d.get("anchor_v") != 2
        for src, text in logs.items():
            if t.kind == "linux" and src == "journal":
                shown = self._journal(d, text)
                if shown is None:
                    continue                        # the first read: only where it is now
                topics = [set()] * len(shown)
            else:
                raw = [ln for ln in text.splitlines() if ln.strip()]
                keys, shown, topics = (zip(*map(ros_line, raw)) if raw and t.kind == "mikrotik"
                                       else (raw, raw, [set()] * len(raw)))
                before = anchors.get(src)
                start, found = new_since([_old_key(k) for k in keys] if old_keys else keys, before or [])
                anchors[src] = [_h(k) for k in keys[-ANCHOR_N:]]
                if before is None:
                    continue                        # the first read of this log: nothing told
                if not found and before and keys:
                    log.info("devwatch: %s's %s turned over since the last read", t.name, src)
                shown, topics = shown[start:], topics[start:]
            me = learn_self(shown, user, t.kind)
            if me:
                d["self"] = sorted(set(d.get("self") or []) | {me})[-4:]
            addrs = set(d.get("self") or []) | {self._source(t.ip)}
            for ln, tp in zip(shown, topics):
                if own(ln, user, addrs, t.kind) or hum(t.kind, ln, tp):
                    routine += 1
                else:
                    out.append((mask_log(ln[:2000])[:400], tags_of(ln)))
        if t.kind == "mikrotik":
            d["anchor_v"] = 2
        return out, routine

    def _not_learned(self, d: dict, cands: list, now: float) -> tuple:
        """([line as the owl gets it], how many were left out): without what this device writes all
        the time, learned from the owl's own verdicts (below)."""
        shapes = self._shapes(d, now)
        per_read = Counter(shape_of(ln) for ln, tg in cands if not tg)
        fresh, learned = [], 0
        for ln, tg in cands:
            sp = "" if tg or not self.routine_after else shape_of(ln)
            st = shapes.get(sp) if sp else None
            if st is not None and self._is_routine(st) and per_read[sp] <= ROUTINE_BURST * max(1, int(st.get("max") or 1)):
                st["seen"], st["last"] = int(st.get("seen") or 0) + 1, now         # still written: not forgotten
                learned += 1
                continue
            fresh.append((f"[{','.join(tg)}] " if tg else "") + local_front(ln, now))
        return fresh, learned

    # --- the routine this device writes all the time, learned ----------------------------------
    def _is_routine(self, st: dict) -> bool:
        return self.routine_after > 0 and int(st.get("n") or 0) >= self.routine_after

    def _shapes(self, d: dict, now: float) -> dict:
        """The device's shapes, those not seen for `forget_days` dropped first."""
        sh = d.get("shapes")
        if not isinstance(sh, dict):
            sh = d["shapes"] = {}
        for k in [k for k, v in sh.items() if not isinstance(v, dict)
                  or now - float(v.get("last") or 0) > self.routine_forget_s]:
            sh.pop(k, None)
        return sh

    def drop_gone(self) -> bool:
        """A device taken out of the inventory takes its rows with it: what its rounds kept (the
        log's place, what is routine, the recurring events) and the speeds its ports usually run
        at. The main router's ports stay. The inventory is the list, not the devices read now: a
        login missing for a moment (secrets.yaml being replaced) must not cost what took weeks to
        learn (gone.py)."""
        watched = {d.ip for d in self.a.inv.devices} | {router_host(self.a.cfg)}
        gone = set(drop_rows(self.rec["dev"], watched))
        ports = [k for k in self.rec["ports"] if k.partition("|")[0] not in watched]
        for k in ports:
            del self.rec["ports"][k]
        gone |= {k.partition("|")[0] for k in ports}
        for ip in [ip for ip in self._recheck if ip not in watched]:
            del self._recheck[ip]
        if gone:
            say(log, "devwatch", gone, "watched")
            self._save()
        return bool(gone)

    def _learn(self, d: dict, batch: list, told: bool, now: float):
        """What a real verdict teaches: nothing worth telling adds one to the streak of every shape
        in the batch; anything told sets them back to nothing. A tagged line (a link, a reboot, a
        login…) is never learned: the code already knows it matters."""
        if not self.routine_after:
            return
        shapes = self._shapes(d, now)
        counts = Counter()
        for ln in batch:
            if _TAGGED.match(ln) or tags_of(ln):
                continue
            sp = shape_of(_LOCAL_FRONT.sub("", ln, count=1))       # as read, without the local time put in front
            if sp:
                counts[sp] += 1
        for sp, n in counts.items():
            st = shapes.get(sp)
            if told:
                if st is not None:
                    st["n"] = 0
                continue
            st = shapes.setdefault(sp, {"n": 0, "seen": 0, "max": 0, "last": now})
            st.update(n=int(st.get("n") or 0) + 1, seen=int(st.get("seen") or 0) + n,
                      max=max(int(st.get("max") or 0), n), last=now)
        # a noisy or hostile log cannot grow the record: what is not routine yet goes first, then the oldest
        for k in sorted(shapes, key=lambda k: (self._is_routine(shapes[k]), shapes[k].get("last") or 0))[:max(0, len(shapes) - ROUTINE_MAX)]:
            shapes.pop(k, None)

    def forget_routine(self, ip: str, shape: Optional[str] = None) -> dict:
        """The owner: this shape (or, with none named, all of them) is read by the owl again."""
        d = self.rec["dev"].get(ip)
        if d is None or self.a.inv.get(ip) is None:
            return {"ok": False, "error": f"no device {ip}"}
        n = 0
        for k, st in (d.get("shapes") or {}).items():
            if (shape is None or k == shape) and self._is_routine(st):
                st["n"] = 0
                n += 1
        if shape is not None and not n:
            return {"ok": False, "error": "no such routine line"}
        self._save()
        return {"ok": True, "forgot": n}

    def routine_of(self, ip: str) -> list:
        """The shapes the owl no longer reads on this device, the latest seen first."""
        d = self.rec["dev"].get(ip) or {}
        out = [{"shape": k, "seen": int(v.get("seen") or 0), "last": v.get("last") or 0}
               for k, v in (d.get("shapes") or {}).items() if isinstance(v, dict) and self._is_routine(v)]
        return sorted(out, key=lambda x: -x["last"])

    def _journal(self, d: dict, text: str) -> Optional[list]:
        """The journal's new lines, and its new cursor kept; None on its first read."""
        lines, cursor, bt, boot_from = [], "", 0.0, 0
        for ln in text.splitlines():
            if ln.startswith("-- cursor:"):
                cursor = ln.split(":", 1)[1].strip()
            elif ln.startswith(_BTIME):
                try:
                    bt = float(ln[len(_BTIME):].strip() or 0)
                except ValueError:
                    bt = 0.0
                # a plausible instant only (not inf, not 1e18): it is used in times and commands.
                # Ours is the last line of the read, so a forged one before it is overwritten.
                if time.time() - 3650 * 86400 <= bt <= time.time() + 86400:
                    d["boot_at"] = bt
                else:
                    bt = 0.0
            elif ln.startswith("-- Boot ") or ln.rstrip() == "-- Reboot --":     # (an older systemd's)
                boot_from = len(lines)              # what follows is of a later boot than what precedes
            elif _NO_CURSOR.match(ln):
                d.pop("cursor", None)               # rotated away: start again from where it is
                return None
            elif ln.startswith("-- ") or ln.startswith("Hint: ") or not ln.strip():
                continue
            else:
                lines.append(ln)
        first = not d.get("cursor")
        if cursor and not first:
            self._set_clocks(d, lines, boot_from, cursor, bt)
        if cursor:
            old, new = _BOOT_ID.search(str(d.get("cursor") or "")), _BOOT_ID.search(cursor)
            if new:
                # the newest line read is of a later boot than the last read's: it started again.
                # Kept until the lines waiting for the owl are judged (they may span rounds).
                if old and old.group(1) != new.group(1) and not first:
                    d["boot_new"] = True
                    d["boot_tell"] = new.group(1)   # a VM's restart, told at once (_tell_restart)
                    d.pop("host_lines", None)       # the last boot's host lines are not this one's
                d["boot"] = new.group(1)
            d["cursor"] = cursor
        return None if first else lines

    @staticmethod
    def _set_clocks(d: dict, lines: list, boot_from: int, cursor: str, bt: float):
        """The lines a machine with no clock of its own (a Raspberry Pi) wrote before it had the time:
        stamped with the last time it remembered, minutes or days before it even started. In place:
        those of the boot it is in (from `boot_from`) get its kernel's boot time, which is right once
        the clock is; where no time is known they say so. As written, they would date a restart to
        before it happened."""
        old = str(d.get("cursor") or "")
        a, b = _BOOT_ID.search(old), _BOOT_ID.search(cursor)
        again = bool(a and b and a.group(1) != b.group(1))
        m = _CURSOR_T.search(old)
        before = int(m.group(1), 16) / 1e6 if m else 0.0        # the newest line of the last read
        now = time.time()
        if again and bt and bt < before - 60:
            bt = 0.0                                # it started after that line: its clock is still wrong
            d.pop("boot_at", None)
        n = 0
        for i, ln in enumerate(lines):
            at = _T_ZONED.match(ln) and line_epoch(ln, now)
            if not at:
                continue
            if i >= boot_from and bt and at < bt - 5:
                rest = ln[_T_ZONED.match(ln).end():]
                lines[i] = datetime.fromtimestamp(bt).astimezone().strftime("%Y-%m-%dT%H:%M:%S%z") + rest
            elif again and at < before - 60:
                lines[i] = "(its clock was not set yet)" + ln[_T_ZONED.match(ln).end():]
            else:
                continue
            n += 1
        if n:
            d["clock_lines"] = int(d.get("clock_lines") or 0) + n

    @staticmethod
    def _same_boot(t: Target, d: dict, batch: Optional[list] = None, now: Optional[float] = None) -> Optional[bool]:
        """A Linux journal's lines waiting for the owl: True all of the same boot as the last read
        and none of them the boot itself (the machine did not restart), False a new boot among them
        or a line stamped in the boot's first BOOT_SPAN_S (its own lines, read late), None not known
        (not a journal, no boot id in its cursor)."""
        if t.kind != "linux" or not d.get("boot"):
            return None
        if d.get("boot_new"):
            return False
        bt = float(d.get("boot_at") or 0)
        if bt and batch:
            now = time.time() if now is None else now
            if any(bt - 5 <= line_epoch(ln, now) <= bt + BOOT_SPAN_S for ln in batch):
                return False
        return True

    @staticmethod
    def _boot_told(d: dict) -> bool:
        """This boot's restart was already told to the owner at once (_tell_restart)."""
        return bool(d.get("boot") and d.get("boot_told") == d.get("boot"))

    @staticmethod
    def _says_restart(v: dict) -> bool:
        """The verdict tells the device itself started again: its "restarted", or, left out, its words."""
        if not verdict_problem(v) or verdict_kind(v, "health") == "security":
            return False                    # someone getting in is told whatever it says of a boot
        if "restarted" in v:
            return v.get("restarted") is True or str(v.get("restarted")).lower() == "true"
        return bool(_SAYS_BOOT.search(str(v.get("summary") or "")))

    # --- a VM that started again: told at once, with its host's log ------------------------------
    def _own_action_before(self, ip: str, bt: float) -> str:
        """What lanowl itself did on `ip` in the half hour before its boot (a reboot, an update
        that restarts it): such a restart is lanowl's own, told the usual way, not at once."""
        from .actions import CATALOG
        for p in getattr(getattr(self.a, "actions", None), "items", None) or []:
            done = float(p.get("done_ts") or 0)
            if p.get("ip") == ip and done and bt - 1800 <= done <= bt + 120:
                return str(CATALOG.get(p.get("action"), p.get("action")))
        return ""

    async def _host_lines(self, host_ip: str, bt: float, now: float) -> tuple:
        """([lines], error): what the VM's host logged about its disks, hardware, memory or links
        in the hour before `bt`, the latest HOST_LINES of them, quoted as written."""
        ht = self.target(host_ip)
        if ht is None:
            return [], "lanowl does not read its log (no login, or its logs are off)"
        if ht.kind == "linux":
            cmd = (f"journalctl --no-pager -o short-iso --since=@{int(bt - HOST_BEFORE_S)} "
                   f"--until=@{int(bt + 60)} {JOURNAL_MATCH} 2>&1")
        elif ht.kind in HOST_LOG:
            cmd = HOST_LOG[ht.kind]
        else:
            return [], f"a {ht.kind} is not a host lanowl reads for this"
        hd = self.rec["dev"].get(host_ip) or {}
        try:
            ok, out = await self._exec(ht, cmd, root=bool(hd.get("root")))
        except Exception as e:
            ok, out = False, str(e)[:160]
        if not ok:
            return [], out or "no answer"
        found, seen = [], set()
        for ln in out.splitlines():
            ln = ln.strip()
            if not ln or not (set(tags_of(ln)) & HOST_TAGS):
                continue
            if not bt - HOST_BEFORE_S <= line_epoch(ln, now) <= bt + 60:
                continue
            if ln not in seen:
                seen.add(ln)
                found.append(local_front(ln, now)[:320])
        found.sort(key=lambda x: line_epoch(x, now))
        return found[-HOST_LINES:], ""

    def _told_with_others(self, t: Target, d: dict) -> bool:
        """It went off in the same minute as others (together.py): the one message that they are back
        says it started again, and when. Never for a restart lanowl made, nor for a VM: what its host
        logged is worth its own message (_tell_restart)."""
        tell, dev = getattr(self.a, "restart_told", None), self.a.inv.get(t.ip)
        if dev is not None and (dev.attrs or {}).get("host"):
            return False
        bt = float(d.get("boot_at") or 0)
        return tell is not None and not (bt and self._own_action_before(t.ip, bt)) and tell(t.ip, bt)

    async def _tell_restart(self, t: Target, d: dict, now: float):
        """A VM (a device with a `host` in the inventory) started again: told at once, not at the
        next digest, with its boot time and what its host logged in the hour before. Not for a
        restart lanowl made itself, a paused device, or in the first quiet days."""
        bid = d.pop("boot_tell", None)
        dev = self.a.inv.get(t.ip)
        host = str(((dev.attrs or {}).get("host") if dev is not None else "") or "").strip()
        if not bid or not host:
            return
        bt = float(d.get("boot_at") or 0) or now
        own = self._own_action_before(t.ip, bt)
        if own:
            log.info("devwatch: %s started again after lanowl's own %r: told the usual way", t.name, own)
            return
        pauses = getattr(self.a, "pauses", None)
        if pauses is not None and pauses.is_paused(t.ip):
            log.info("devwatch: %s started again: paused, not told", t.name)
            return
        lines, err = await self._host_lines(host, bt, now)
        hdev = self.a.inv.get(host)
        hname = hdev.name if hdev is not None else host
        d["host_lines"] = lines
        when = time.strftime("%H:%M:%S", time.localtime(bt))
        if time.strftime("%Y-%m-%d", time.localtime(bt)) != time.strftime("%Y-%m-%d", time.localtime(now)):
            when = time.strftime("%d/%m %H:%M:%S", time.localtime(bt))
        if lines:
            hpart = (f"<b>Its host</b> {blabel(hname, host)} logged in the hour before:\n<blockquote>"
                     + "\n".join(_html(x) for x in lines) + "</blockquote>")
            hsum = f"its host {hname} ({host}) logged {plural(len(lines), 'line')} about its disks, hardware or links in the hour before"
        elif err:
            hpart = f"<i>Its host {blabel(hname, host)} could not be read: {_html(err)}</i>"
            hsum = f"its host {hname} ({host}) could not be read"
        else:
            hpart = f"<i>Its host {blabel(hname, host)} logged nothing about its disks, hardware or links in the hour before.</i>"
            hsum = f"its host {hname} ({host}) logged nothing about its disks, hardware or links in the hour before"
        summary = f"{t.name} ({t.ip}) started again at {when}; lanowl did not restart it, and {hsum}."
        held = now < self.quiet_until
        self._add_finding({"ts": now, "source": f"device log {t.name}", "ip": t.ip, "lines": len(lines),
                           "problem": True, "kind": "health", "severity": "warning", "restarted": True,
                           "summary": summary[:200], "detail": " | ".join(lines)[:1500] or (err or ""),
                           "log": lines, **({"held": True} if held else {})})
        if held:
            log.info("devwatch: %s: %s — kept, not sent (the first %g days)", t.name, summary[:80], self.quiet_days)
            return
        d["boot_told"], d["boot_told_at"] = bid, now
        log.info("devwatch: %s: started again at %s — told at once (%s)", t.name, when, hsum)
        self.on_alert(f"🟡 <b>RESTARTED</b> {time.strftime('%H:%M:%S')} — {blabel(t.name, t.ip)}\n"
                      f"It started again at {when} (a new boot); lanowl did not restart it.\n\n{hpart}",
                      f"devboot:{t.ip}")

    def _source(self, ip: str) -> str:
        """The address lanowl reaches `ip` from (no packet is sent)."""
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.connect((ip, 9))
                return s.getsockname()[0]
        except OSError:
            return str((self.a.cfg.get("observer") or {}).get("host_ip") or "")

    # --- the owl ---------------------------------------------------------------------------------
    @property
    def quiet_until(self) -> float:
        """Until when the owl's verdicts are kept, not sent; 0 with no quiet days."""
        if self.quiet_days <= 0:
            return 0.0
        s = self.rec.get("started")
        return (time.time() if s is None else float(s)) + self.quiet_days * 86400

    def _context(self, t: Target, d: dict, routine: int, now: float, batch: Optional[list] = None) -> str:
        dev = self.a.inv.get(t.ip)
        lo = dev.attrs.get("logs") if dev is not None else None
        about = str(lo.get("about") or "") if isinstance(lo, dict) else ""      # its `logs: {about}`
        bits = [f"DEVICE: {label(t.name, t.ip)} — {ABOUT.get(t.kind, t.kind)}"
                + (f"; the owner says: {about or dev.note}" if dev is not None and (about or dev.note) else "")]
        ports = [f"{k.split('|', 1)[1]} {link_words(v['last']['mbps'], v['last']['full']) if v['last']['up'] else 'no link'}"
                 for k, v in self.rec["ports"].items()
                 if k.startswith(t.ip + "|") and v.get("last") and not v.get("gone")]
        if ports:
            bits.append("ITS PORTS NOW: " + "; ".join(ports))
        from .actions import CATALOG
        # from half an hour before the lines begin: they may have waited, or been read late
        since = min([now - self.every_s - 600] + [line_epoch(ln, now) - 1800 for ln in batch or []])
        clock = "%H:%M" if _day(since) == _day(now) else "%d/%m %H:%M"
        acts = []
        for p in getattr(self.a.actions, "items", None) or []:
            if p.get("ip") == t.ip and float(p.get("done_ts") or p.get("ts") or 0) >= since:
                acts.append(f"{CATALOG.get(p.get('action'), p.get('action'))} — {p.get('status')}"
                            + (f" at {time.strftime(clock, time.localtime(p['done_ts']))}" if p.get("done_ts") else ""))
        bits.append(f"LANOWL'S OWN ACTIONS on it since {time.strftime(clock, time.localtime(since))}: "
                    + ("; ".join(acts) if acts else "none"))
        ran = self.a.hostlog.own_words(t.ip, since, "%H:%M:%S" if _day(since) == _day(now) else "%d/%m %H:%M:%S")
        if ran:                     # its daily checks and backups, which use sudo there
            bits.append(ran)
        bits += self._boot_words(t, d, batch, now)
        ww = getattr(self.a, "wanwatch", None)
        wan = ww._wan_context(now) if ww is not None else ""
        if wan:
            bits.append(f"WHAT WAS HAPPENING ON THE INTERNET CONNECTION: {wan}")
        bits.append(f"ROUTINE LINES ALREADY REMOVED: {routine}.")
        return "\n".join(bits)

    def _boot_words(self, t: Target, d: dict, batch: Optional[list], now: float) -> list:
        """What the journal's boot id and the kernel's boot time say of a restart, for the owl."""
        boot = self._same_boot(t, d, batch, now)
        if boot is None:
            return []
        bt = float(d.get("boot_at") or 0)
        since = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(bt)) if bt else ""
        if boot:
            return ["ITS BOOT (lanowl compared the journal's boot id with the last read): the same boot, so "
                    "the machine did NOT restart since the last read" + (f"; it has been up since {since}" if bt else "")
                    + ". Services stopping and starting, systemd re-executing itself "
                    "(\"Reexecuting\", \"systemd … running in system mode\", \"Detected virtualization\") or the "
                    "journal starting again are a package update or a service restart, not a boot: "
                    "\"restarted\" is false."]
        at = f" at {since} (its kernel's boot time)" if bt else ""
        host = d.get("host_lines")
        host = host if isinstance(host, list) else []
        if d.get("boot_new"):
            bits = ["ITS BOOT (lanowl compared the journal's boot id with the last read): a new boot, the "
                    f"machine started again{at or ' since the last read'}."]
        else:
            bits = [f"ITS BOOT: the machine started again{at}. Lines stamped in its first minutes are that "
                    "boot's own, read late (a boot writes more lines than one read takes): never say it "
                    "did not restart."]
        if d.get("clock_lines"):
            bits.append(f"{plural(d['clock_lines'], 'line')} of that start came before its clock was set and "
                        "carried a wrong time: lanowl put the boot time on them. "
                        + (f"It started again at {since}: give no other time for it." if since else
                           "When it started is not known: give no time for it."))
        if self._boot_told(d):
            told = float(d.get("boot_told_at") or 0)
            bits.append("lanowl ALREADY TOLD THE OWNER this restart"
                        + (f" at {time.strftime('%H:%M', time.localtime(told))}" if told else "")
                        + (", with what its host logged" if "host_lines" in d else "")
                        + ": \"restarted\" is false; say a problem only for something else in these lines.")
        if host:
            bits.append("WHAT ITS HOST LOGGED in the hour before the boot (disks, hardware, memory, links): "
                        + " | ".join(str(x) for x in host))
        return bits

    # --- recurring events: the same tagged line on many nights ----------------------------------
    def _events(self, d: dict, now: float) -> dict:
        """The device's {shape: {"tag", "days": {date: {"n", "min"}}, "told"}}: days older than
        PATTERN_WITHIN_D dropped, a shape with none left dropped, the oldest beyond EVENTS_MAX dropped."""
        ev = d.get("events")
        if not isinstance(ev, dict):
            ev = d["events"] = {}
        cut = _day(now - PATTERN_WITHIN_D * 86400)
        for k in list(ev):
            v = ev[k]
            if not isinstance(v, dict) or not isinstance(v.get("days"), dict):
                ev.pop(k)
                continue
            for dk in [x for x in v["days"] if x < cut]:
                v["days"].pop(dk)
            if not v["days"]:
                ev.pop(k)
        for k in sorted(ev, key=lambda k: max(ev[k]["days"]))[:max(0, len(ev) - EVENTS_MAX)]:
            ev.pop(k)
        return ev

    def _record(self, d: dict, items: list, now: float):
        ev = self._events(d, now)
        for shape, tag, ts in items:
            e = ev.setdefault(shape, {"tag": tag, "days": {}, "told": 0})
            day = e["days"].setdefault(_day(ts), {"n": 0, "min": _minute(ts)})
            day["n"] += 1
            day["min"] = min(int(day["min"]), _minute(ts))
        self._events(d, now)

    def _backfill(self, now: float):
        """Once: what the stored findings read in the last 30 days, so an install with history does
        not wait for three new days. Nothing is marked told."""
        if self.rec.get("events_backfilled") or not getattr(self.a, "_persist_alerts", True):
            return
        self.rec["events_backfilled"] = True
        try:
            rows = self.a.state.events(now - PATTERN_WITHIN_D * 86400, "finding", limit=5000)
            for e in sorted(rows, key=lambda e: e["ts"]):
                try:
                    f = json.loads(e["detail"])
                except (ValueError, TypeError):
                    continue
                ip = f.get("ip") if isinstance(f, dict) else None
                if not (ip and str(f.get("source") or "").startswith("device log ") and f.get("log")
                        and self.a.inv.get(ip) is not None):
                    continue
                d = self.rec["dev"].setdefault(ip, {})
                self._record(d, history_items([str(x) for x in f["log"]], float(f.get("ts") or e["ts"])),
                             now)
        except Exception as e:
            log.debug("devwatch: backfill of the recurring events: %s", e)
        self._save()

    def _judge(self, d: dict, items: list, now: float) -> dict:
        """For each shape of the batch, what the record says before today's lines are added."""
        ev = self._events(d, now)
        today = _day(items[0][2])
        cut = _day(now - PATTERN_WITHIN_D * 86400)
        cnt = Counter(i[0] for i in items)
        out = {}
        for shape, n in cnt.items():
            e = ev.get(shape) or {}
            days = e.get("days") or {}
            out[shape] = {"pat": pattern_of(days, today, now), "told": e.get("told") or 0, "n": n,
                          "today_n": int((days.get(today) or {}).get("n") or 0),
                          "others": sorted(k for k in days if k != today and k >= cut)}
        return out

    @staticmethod
    def _history_block(judged: dict, minute: int) -> str:
        at = _hm(minute)
        rows = []
        for shape, j in list(judged.items())[:8]:
            p, w = j["pat"], shape_words(shape)
            if p is None:
                k = len(j["others"])
                rows.append(f'- "{w}": ' + (f"on {k} other day{'' if k == 1 else 's'} "
                                            f"({', '.join(_dmy(x) for x in j['others'])}); today at {at}." if k else
                                            f"never before in these {PATTERN_WITHIN_D} days."))
                continue
            win = p["window"]
            s = f'- "{w}": on {p["days"]} other days (first {_dmy(p["first"])}, last {_dmy(p["last"])})'
            if win:
                s += (f", {p['inside']} of them between {_hm(win[0])} and {_hm(win[1])}; today at {at}"
                      + (", inside those hours." if in_window(win, minute) else "."))
            else:
                s += f", not at the same hours; today at {at}."
            if not j["told"]:
                s += " NEW PATTERN."
            if win and not in_window(win, minute):
                s += " OUTSIDE ITS USUAL HOURS."
            if j["today_n"] + j["n"] > p["max"]:
                s += f" MORE THAN USUAL: {j['today_n'] + j['n']} line(s) today, at most {p['max']} on a day before."
            rows.append(s)
        return (f"THE SAME LINES BEFORE, on this device (counted by lanowl over the last {PATTERN_WITHIN_D} days: "
                "correct, use no other numbers):\n" + "\n".join(rows))

    def _add_finding(self, f: dict):
        self.findings = (self.findings + [f])[-FINDINGS_N:]
        if self.on_event is not None:
            try:
                self.on_event("finding", None, json.dumps(f, ensure_ascii=False), None)
            except Exception:
                pass

    async def _ready(self, t: Target) -> bool:
        """The owl can be asked now: there is one, it is on, and the hourly audit has left it."""
        if self.agent is None or (self.model_on is not None and not self.model_on()):
            return False                            # the lines are kept on its sheet, waiting
        for _ in range(40):
            if self.llm_busy is None or not self.llm_busy():
                return True
            await asyncio.sleep(15)
        log.info("devwatch: %s's lines wait for the next round (the model is busy)", t.name)
        return False

    async def _ask(self, t: Target, system: str, text: str, what: str = "triage") -> Optional[dict]:
        try:
            v = await self.agent.ask_json(system, text, timeout_s=self.timeout_s, call=CALL_SUMMARY)
        except Exception as e:
            log.warning("devwatch: %s's %s failed: %s", t.name, what, e)
            return None
        if not v:
            log.info("devwatch: %s's %s: no usable verdict", t.name, what)
        return v or None

    async def _triage(self, t: Target, d: dict, routine: int):
        """The waiting lines, read by the owl. With no verdict they go on waiting."""
        self._backfill(time.time())
        if not await self._ready(t):
            return
        now = time.time()
        pending = list(d.get("pending") or [])
        batch = pick(pending, self.max_lines)
        left = int(d.get("left_out") or 0) + len(pending) - len(batch)
        items = history_items(batch, now)
        judged = self._judge(d, items, now) if items else {}
        ctx = self._context(t, d, routine, now, batch)
        lines = (f"\n\nNEW LINES ({len(batch)}"
                 + (f"; {left} more were read with them and left out: lanowl kept the tagged lines and those "
                    "with an error word first, then the newest" if left else "")
                 + "):\n" + "\n".join(batch))
        about = ABOUT.get(t.kind, t.kind)
        v = await self._ask(t, SYSTEM.format(about=about), ctx + lines)
        if not v:
            return
        v = await self._restart_checked(t, d, v, batch, SYSTEM.format(about=about), ctx + lines, now)
        restarted = self._says_restart(v) and self._same_boot(t, d, batch, now) is False
        for k in ("left_out", "boot_new", "clock_lines"):
            d.pop(k, None)
        d["pending"] = []
        problem, sev = verdict_problem(v), verdict_severity(v)
        if problem and any(j["pat"] for j in judged.values()):
            # it recurs: the same verdict, its words written again with the count (see AGAIN)
            w = await self._ask(t, AGAIN.format(about=about, sev=sev),
                                ctx + "\n" + self._history_block(judged, _minute(items[0][2])) + lines,
                                "words for a recurring event (the first ones stand)")
            if w and str(w.get("summary") or "").strip():
                v = {**v, "summary": w["summary"], "detail": w.get("detail") or v.get("detail")}
        self._learn(d, batch, problem, now)
        self._record(d, items, now)
        if problem:                                 # told as a pattern: from now on "again", in one sentence
            for s in judged:
                if judged[s]["pat"] and s in d["events"]:
                    d["events"][s]["told"] = now
        if self._deliver(t, v, batch, problem, sev, now) and restarted:
            # this boot's later lines (a boot writes more than one read takes) do not tell it again
            d["boot_told"], d["boot_told_at"] = d["boot"], now

    async def _restart_checked(self, t: Target, d: dict, v: dict, batch: list, system: str, asked: str,
                               now: float) -> dict:
        """The verdict, unless it tells a restart that did not happen (the boot id is the code's fact)
        or was told already: then it is asked once more with that, and a claim repeated is dropped."""
        boot = self._same_boot(t, d, batch, now)
        if not self._says_restart(v) or not (boot is True or (boot is False and self._boot_told(d))):
            return v
        why = "the journal's boot id is unchanged" if boot else "that restart was already told"
        log.info("devwatch: %s: the owl says it restarted, %s — asked again", t.name, why)
        w = await self._ask(t, system, asked + "\n\n" + (NOT_RESTARTED if boot else ALREADY_TOLD), "triage, asked again,")
        if w and not self._says_restart(w):
            return w
        log.info("devwatch: %s: dropped %r — it says the machine restarted; %s", t.name,
                 str(v.get("summary") or "")[:160], why)
        return {**v, "problem": False, "restarted": False,
                "summary": ("Hoo. Nothing needs you: services restarted, the machine did not since the last "
                            "read (its boot is unchanged)." if boot else
                            "Hoo. Nothing new: its restart was already told.")}

    def _deliver(self, t: Target, v: dict, batch: list, problem: bool, sev: str, now: float) -> bool:
        """The verdict to its door: kept, held in the first days, at once from a critical device or
        for a critical verdict, else in the next digest. Whether the owner is told."""
        summary = str(v.get("summary") or "").strip()
        tell = problem and sev in self.notify
        held = tell and now < self.quiet_until
        dev = self.a.inv.get(t.ip)
        later = (tell and not held and sev != "critical"
                 and (dev is None or dev.criticality != "critical"))
        f = {"ts": now, "source": f"device log {t.name}", "ip": t.ip, "lines": len(batch),
             "problem": problem, "kind": verdict_kind(v, "health"), "severity": sev,
             "summary": summary[:200], "detail": str(v.get("detail") or "")[:1500],
             "log": kept_lines(batch), **({"held": True} if held else {}),
             **({"digest": True} if later else {})}
        self._add_finding(f)
        if not problem:
            log.info("devwatch: %s: nothing worth telling (%s)", t.name, summary[:80])
            return False
        seclog = getattr(self.a, "seclog", None)
        if seclog is not None and f["kind"] == "security" and sev in ("critical", "warning"):
            seclog.add(source=f["source"], ip=t.ip, sev=sev, title=summary or "a login that does not fit",
                       detail=f["detail"], by="model", paged=tell and not held and not later)
        if held:
            log.info("devwatch: %s: %s — kept, not sent (the first %g days)", t.name, summary[:80],
                     self.quiet_days)
            return False
        if not tell:
            return False
        if later:
            self.rec["digest"] = (list(self.rec.get("digest") or [])
                                  + [{"ts": now, "ip": t.ip, "name": t.name, "severity": sev,
                                      "summary": summary[:MODEL_MAX],
                                      "at": min((line_epoch(ln, now) for ln in batch if _line_tags(ln)), default=now)}])[-DIGEST_MAX:]
            self._save()
            log.info("devwatch: %s: %s — for the next digest (a %s device)", t.name, summary[:80],
                     dev.criticality if dev is not None else "removed")
            return True
        emoji = {"critical": "🔴", "warning": "🟡"}.get(sev, "⚪")
        self.on_alert(f"{emoji} <b>DEVICE LOG</b> {time.strftime('%H:%M:%S')} — {blabel(t.name, t.ip)}\n\n"
                      + (f"🦉 {_html(summary)}" if summary else "something unusual in its log")
                      + f"\n<i>from {plural(len(batch), 'new log line')}</i>", f"devlog:{t.ip}")
        return True

    # --- the digest ------------------------------------------------------------------------------
    def digest_news(self) -> list:
        """The notes waiting for the next digest, one a device, the latest device first: its
        newest summary, how many notes, the worst severity."""
        rank = {"critical": 2, "warning": 1}
        by: dict = {}
        for n in self.rec.get("digest") or []:
            g = by.setdefault(n["ip"], {"ip": n["ip"], "name": n.get("name") or "", "n": 0,
                                        "severity": "info", "first": n["ts"]})
            g.update(n=g["n"] + 1, summary=n.get("summary") or "", last=n["ts"], name=n.get("name") or g["name"],
                     at=n.get("at"))
            if rank.get(n.get("severity"), 0) > rank.get(g["severity"], 0):
                g["severity"] = n["severity"]
        return sorted(by.values(), key=lambda g: -g["last"])

    def digest_due(self, now: Optional[float] = None) -> bool:
        """A note has waited since before the last MORNING_H: the next digest goes for it."""
        notes = self.rec.get("digest") or []
        if not notes:
            return False
        now = time.time() if now is None else now
        lt = time.localtime(now)
        morning = time.mktime((lt.tm_year, lt.tm_mon, lt.tm_mday, MORNING_H, 0, 0, 0, 0, -1))
        if now < morning:
            morning = time.mktime((lt.tm_year, lt.tm_mon, lt.tm_mday - 1, MORNING_H, 0, 0, 0, 0, -1))
        return min(float(n["ts"]) for n in notes) < morning

    def digest_told(self, upto: float):
        """A digest carried the notes up to `upto`."""
        left = [n for n in self.rec.get("digest") or [] if float(n["ts"]) > upto]
        if len(left) != len(self.rec.get("digest") or []):
            self.rec["digest"] = left
            self._save()

    # --- the dashboard ---------------------------------------------------------------------------
    def ports_of(self, ip: str) -> list:
        now = time.time()
        out = []
        for k, st in sorted(self.rec["ports"].items()):
            if not k.startswith(ip + "|") or (st.get("gone") and not st.get("low_since")):
                continue
            lv = st.get("last") or {}
            out.append({"name": k.split("|", 1)[1], "up": lv.get("up"), "mbps": lv.get("mbps"),
                        "full": lv.get("full"), "at": lv.get("at"), "usual": st.get("usual"),
                        "usual_full": st.get("usual_full", True), "low_since": st.get("low_since") or 0,
                        "partner": st.get("partner") or "", "muted": bool(st.get("muted")),
                        "quiet": quiet(st, now), "changes_7d": len([c for c in st.get("cycles") or []
                                                                    if now - c < WEEK])})
        return out

    def log_of(self, ip: str) -> dict:
        t = self.target(ip)
        d = self.rec["dev"].get(ip) or {}
        if t is None and not d:
            return {}
        dev = self.a.inv.get(ip)
        return {"read": bool(t and t.logs), "ports": bool(t and t.ports) or ip == router_host(self.a.cfg),
                "at_once": bool(dev is not None and dev.criticality == "critical"),
                "every_h": self.every_s / 3600, "last": d.get("last"), "ok": d.get("ok"),
                "error": d.get("error") or d.get("log_error") or "", "routine": d.get("routine") or 0,
                "recent": list(d.get("recent") or [])[-10:][::-1], "routine_lines": self.routine_of(ip),
                "quiet_until": self.quiet_until if self.quiet_days else 0}


_TAGGED = re.compile(r"^\[[a-z,-]+\] ")        # a line the code tagged, as the owl is given it


def _nth(n: int) -> str:
    return {1: "first", 2: "second", 3: "third"}.get(n, f"{n}th")
