"""An ESXi host for the update check: what it says of itself, and how far behind its build is.

Read only, over ssh (`esxi_read`: `vmware -vl`, `esxcli … list`, `vim-cmd … get…`). The build is
compared with Broadcom's table of every build, and the notes of the releases in between say whether
one of them fixed a vulnerability. An update is the owner's, by hand (`esxi_steps`): lanowl may run on
this host, and would switch itself off halfway. updates.py calls it; `http` is its capped request and
`rec` its record, where the table and the notes are kept.
"""
from __future__ import annotations

import asyncio
import csv
import html
import io
import re
import time
from typing import Optional

from .report import _html, blabel, plural


def vkey(v: str) -> tuple:
    return tuple(int(x) for x in re.findall(r"\d+", v or "")[:4])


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


# --- asking Broadcom ------------------------------------------------------------------------
async def build_table(http, rec: dict) -> tuple:
    """(rows, why): Broadcom's build table, read at most every 6 hours; the last good one
    when it does not answer. `why` says why there is none at all."""
    c = rec.setdefault("esxi_table", {})
    if c.get("rows") and time.time() - float(c.get("ts") or 0) < ESXI_TABLE_S:
        return c["rows"], ""
    st, _, body = await http("GET", ESXI_BUILDS, cap=ESXI_TABLE_CAP)
    rows = parse_esxi_builds(body.decode("utf-8", "replace")) if st == 200 else []
    if rows:
        c.update(rows=rows, ts=time.time())
        return rows, ""
    if c.get("rows"):
        return c["rows"], ""
    return [], (f"Broadcom's build table did not answer (HTTP {st})" if st and st != 200
                else "Broadcom's build table did not answer" if not st
                else "Broadcom's build table has no build lanowl can read")


async def _advisories(http, rec: dict, url: str) -> Optional[dict]:
    """What a release's notes name ({"vmsa", "cve"}), None when they could not be read
    (asked again at the next check). Kept for 30 days: published notes rarely change."""
    cache = rec.setdefault("esxi_notes", {})
    hit = cache.get(url)
    if hit and time.time() - float(hit.get("ts") or 0) < 30 * 86400:
        return hit
    st, _, body = await http("GET", url, cap=ESXI_NOTES_CAP)
    if st != 200:
        return hit
    cache[url] = {**esxi_ids(body.decode("utf-8", "replace")), "ts": time.time()}
    return cache[url]


async def patch_level(http, rec: dict, version: str, build: str) -> dict:
    """The installed build against Broadcom's table: the newest release of its line, the
    releases since (each with the advisories its notes name; None: not read), and why it
    could not be judged."""
    if not build:
        return {"esxi_table": "its build could not be read"}
    rows, why = await build_table(http, rec)
    if not rows:
        return {"esxi_table": why}
    newer = esxi_newer(version, build, rows)
    own = next((r for r in rows if r["build"] == build), None)
    if not any(vkey(r["line"])[:2] == vkey(version)[:2] for r in rows):
        return {"esxi_table": f"Broadcom's build table lists no ESXi {'.'.join(map(str, vkey(version)[:2]))}"}
    read = [r for r in newer if r["notes"]][:ESXI_NOTES_MAX]
    ids = await asyncio.gather(*(_advisories(http, rec, r["notes"]) for r in read))
    by = {r["build"]: i for r, i in zip(read, ids)}
    behind = []
    for r in newer:
        i = by.get(r["build"])
        behind.append({**{k: r[k] for k in ("name", "date", "build", "notes")},
                       "security": None if i is None else (i.get("vmsa") or i.get("cve") or [])})
    return {"esxi_table": "", "esxi_name": own["name"] if own else "",
            "esxi_latest": behind[0] if behind else None, "esxi_behind": behind}
