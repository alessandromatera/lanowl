"""The Timeline: seven days as one stream, for the dashboard (GET /api/timeline).

Ups & downs, what Telegram was told, the log checks, the new devices and the action history
are five places to look for one story. When the internet blacks out a minute after a router
update the owner approved, the two belong side by side.

Outages are grouped into INCIDENTS the way the alert gate groups them: what the gate raised
together is one problem and one message. Every Telegram message records the issue keys it
announced (main._emit_telegram), and outages announced by one message are one incident. For
devices that never page, outages that start within
GROUP_S of each other are one incident — the gate raises those in the same sweep. Asleep on
schedule and paused are grouped apart: they are nobody's problem, and never merged with one.

Each incident and each internet outage carries what happened around it: the Telegram messages
about it, an internet outage at the same moment, and an action on the network that ran just
before (a likely cause, said as "after", never as "because").

One event is one row. A blip and the main link's drop that overlap are one drop. A log
check and the security item it raised are one row. The changes one configuration read found
are one row. An action asked again on the same device is one row with its repeats. And the
owner's work — actions run on two devices or more, one after the other — is one story, with
the outages and blips its actions came before, the log checks that came after them on the same
machines, and what the owl said meanwhile. A row inside another carries `in` (the id of the row
it is drawn in); the page draws it there, and on its own where that row is not shown.

`assemble()` is pure (unit-tested); `build()` gathers its inputs.
"""
from __future__ import annotations

import ipaddress
import json
import re
import time
from typing import Optional

from .actions import COOLDOWN_MIN
from .configwatch import change_id
from .model import router_host, wan_links
from .wanexplain import RANK, merge

GROUP_S = 180.0       # outages that start this close together are one incident
CAUSE_S = 600.0       # an action on the network this long before may be what did it
WAN_NEAR_S = 180.0    # an internet outage this close to an incident's start is part of it
RAN = ("done", "failed", "running")       # approved and not run (skipped, cancelled) did nothing
STORY_S = 86400.0     # a log check or config change that names a new device within a day is its story
TOLD_S = 120.0        # a digest leaves within this of the audit that wrote it
FULL_MAX = 20000      # a message is shown whole ("The whole message"); the cap is only a safety
TOLD_AFTER_S = 1500.0  # a message about an outage leaves up to this after its end (RECOVERED waits)
DROP_SLACK_S = 5.0    # a blip and the main link's drop this close (or overlapping) are one drop
TWIN_S = 120.0        # a log check and the security item it raised are written this close
READ_S = 600.0        # the changes one configuration read found are written this close
REPEAT_S = 1200.0     # the same action on the same device asked again this soon: one row
RUN_GAP_S = 900.0     # actions asked this soon after the last one ended are one piece of work
AFTER_S = 3 * 3600.0  # a log check on a machine this long after the work on it is in its story
WORK_AFTER_S = 120.0  # an outage this soon after an action on the device (or in front of it) ended is its work
# the actions that can take a device down (those with a cooldown after they changed something),
# and a device command; a scan or an investigation reads, it never does
WORK_KINDS = (*COOLDOWN_MIN, "device_command")
GIST_MAX = 220        # what a message said after its title, in one line
WAN_KEY = "wan-incident:"                 # the WAN watcher's issue key (wanwatch.WAN_KEY)
LOGSRC = ("device log", "router log", "host log")
OWN_VIEW = ("lanowl", "lanowl-path")     # a gap in lanowl's own view of the internet (wanexplain)
_CIDR = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3}/\d{1,2})(?![\d])")
# a title's own clock ("🔴 CRITICAL 10:12:05 — 3 issues"): the row already says when
_CLOCK = re.compile(r"^(\S+\s+[A-Z][A-Z0-9 &/'-]*?)\s+\d{1,2}:\d{2}(?::\d{2})?(?=\s*(?:—|·|$))")
_CALL = re.compile(r"^(?:🦉\s*)?Hoo\.\s*")
# a device's name too common to say that a line is about it ("MikroTik", "iPhone")
_GENERIC = {"mikrotik", "iphone", "ipad", "android", "espressif", "raspberrypi", "unknown",
            "localhost", "router", "laptop", "desktop", "galaxy", "routerboard"}


def _plain(text) -> str:
    """A Telegram message's words without its tags (<b>Name</b> (ip) is "Name (ip)"), so a name
    or a title is found in it however the message is dressed."""
    t = re.sub(r"<[^>]+>", "", str(text or ""))
    return t.replace("&lt;", "<").replace("&gt;", ">").replace("&amp;", "&")


def _first_line(text: str) -> str:
    t = re.sub(r"<[^>]+>", "", str(text or "")).replace("&lt;", "<").replace("&gt;", ">").replace("&amp;", "&")
    return t.strip().split("\n")[0][:200]


def _head(text) -> str:
    """A message's title without its clock: "🔴 CRITICAL 10:12:05" is "🔴 CRITICAL"."""
    return _CLOCK.sub(r"\1", _first_line(text))


def _gist(text) -> str:
    """What a message said after its title, in one line: its next two lines, the owl's call
    left out ("🔴 CRITICAL" alone said nothing; "Internet / WAN · running on the BACKUP link" does)."""
    lines = [ln.strip() for ln in _plain(text).split("\n") if ln.strip()][1:3]
    s = " · ".join(_CALL.sub("", ln) for ln in lines)
    return s if len(s) <= GIST_MAX else s[:GIST_MAX - 1].rstrip() + "…"


def _told(m: dict, full: bool = False) -> dict:
    """A message as it is shown under its event."""
    return {"ts": m["ts"], "channel": m.get("channel"), "text": _head(m.get("text")),
            "gist": _gist(m.get("text")), **({"full": str(m.get("text") or "")[:FULL_MAX]} if full else {}),
            **_to(m)}


def _wan_msg(m: dict) -> bool:
    """A message of the WAN watcher's: by its key, or, in a record from before keys, by its words."""
    keys = m.get("keys") or []
    if keys:
        return any(str(k).startswith(WAN_KEY) for k in keys)
    t = _plain(m.get("text"))[:300]
    return "Internet / WAN" in t or "Internet is back" in t


def _alert(m: dict) -> bool:
    """A message that can be about an outage by the names it says: not an action's echo (its
    title says "#41"), not a log's verdict ("DEVICE LOG"), which each sit under their own row."""
    h = _first_line(m.get("text"))
    return not re.search(r"#\d", h) and " LOG" not in h.upper()


def _end(w: dict) -> float:
    return max(x["ts"] + x["s"] for x in [w] + list(w.get("also") or []))


def one_drop(ev: list) -> list:
    """WAN moments (merge()) -> one per drop. A blip and the main link's drop (or a blackout)
    that overlap are one drop seen twice: the pings lost the internet while the router switched
    to the backup. The worst kind stands (wanexplain.RANK); the others ride on it as `also`."""
    out: list = []
    for e in sorted(ev, key=lambda e: e["ts"]):
        if out and e["ts"] <= _end(out[-1]) + DROP_SLACK_S:
            parts = [{k: x[k] for k in ("ts", "kind", "s")} for x in [out[-1]] + list(out[-1].get("also") or []) + [e]]
            head = min(parts, key=lambda x: (RANK.get(x["kind"], 9), x["ts"]))
            out[-1] = {**head, "also": sorted((x for x in parts if x is not head), key=lambda x: x["ts"])}
            continue
        out.append(dict(e))
    return out


def to_of(d: dict):
    """Where a message went, from its record: a list of "telegram" and "webhook" (empty: it
    went nowhere), or None for a record from before the records said, which only ever meant
    Telegram. The page labels it (index.html sentTo)."""
    to = d.get("to") if isinstance(d, dict) else None
    return [x for x in ("telegram", "webhook") if x in to] if isinstance(to, list) else None


def to_all(msgs: list):
    """Where a verdict's or a device's messages went, together: the union, or None when any of
    them is an old record (no `to`), which the page reads as Telegram."""
    tos = [m.get("to") for m in msgs]
    if not tos or any(t is None for t in tos):
        return None
    return [x for x in ("telegram", "webhook") if any(x in t for t in tos)]


def _to(m: dict) -> dict:
    """`{"to": [...]}` for a message record that has it, else nothing."""
    return {"to": m["to"]} if m.get("to") is not None else {}


def _key_ip(key: str) -> str:
    """An issue key is kind:ip:group:device (main.Lanowl._key); only `down` keys name an
    outage the logbook knows."""
    parts = str(key).split(":")
    return parts[1] if len(parts) >= 4 and parts[0] == "down" else ""


def outages(rows: list, now: float, since: float) -> list:
    """Logbook entries (logbook.entries, newest first) -> one interval per outage: an `up`
    carries how long it was down, an open `down` runs until now."""
    out = []
    for e in rows:
        if e.get("kind") == "up":
            # an `up` whose `down` is older than the record: down since before the window
            a = e["ts"] - e["down_for"] if e.get("down_for") is not None else since
            b, op = e["ts"], False
        elif e.get("kind") == "down" and e.get("open"):
            a, b, op = e["ts"], now, True
        else:
            continue
        if b < since:
            continue
        out.append({"ip": e["ip"], "name": e.get("name") or e["ip"], "a": max(a, since), "b": b, "open": op,
                    "cat": "paused" if e.get("paused") else "sched" if e.get("by_design") else "down"})
    return sorted(out, key=lambda o: o["a"])


def _cause(actions: list, t: float, ips: set, network: set) -> Optional[dict]:
    """The action that ran on one of these devices, or on the network in front of them, in
    the CAUSE_S before `t` — the latest one."""
    best = None
    for p in actions:
        if p.get("status") not in RAN or not p.get("ip"):
            continue
        ran = p.get("started_ts") or p.get("decided_ts") or p.get("ts") or 0
        if not (t - CAUSE_S <= ran <= t + 60):
            continue
        if p["ip"] in ips or p["ip"] in network:
            if best is None or ran > best["ts"]:
                best = {"id": p.get("id"), "title": p.get("title"), "label": p.get("label"),
                        "ts": ran, "status": p.get("status")}
    return best


def _work(actions: list, ip: str, t: float, now: float, router: str, lan: tuple, upstream: dict) -> Optional[dict]:
    """The owner's action an outage of `ip` beginning at `t` is the work of — counted apart
    from the device going down: a router's update must not count every device behind it.
    Stricter than `_cause`, which only says what came before: the outage began while the
    action ran, or within WORK_AFTER_S of its end, and the action ran on the device itself, on
    a device it is reached through (the inventory's `depends_on`, up the chain), or on the main
    router for a device of the home LAN; and it really ran there (live, started, not a dry run)
    and is one that can take a device down (WORK_KINDS: never a scan or an investigation). A
    device behind an access point nobody declared, or an outage ten minutes after a short update,
    stays a drop. `ip` "wan": the internet, whose only device in front is the main router."""
    front, x = {ip}, ip
    while x in upstream and upstream[x] not in front:
        x = upstream[x]
        front.add(x)
    if router and (ip == "wan" or (any(_holds(n, ip) for n in lan) if lan else ip not in upstream)):
        front.add(router)
    for p in actions:
        if p.get("status") not in RAN or p.get("ip") not in front or p.get("action") not in WORK_KINDS:
            continue
        # it really ran on the device: live, not a dry run, started (a queued one has not)
        if p.get("mode") != "live" or (p.get("outcome") or {}).get("dry_run") or not p.get("started_ts") or p.get("queued"):
            continue
        ran = p["started_ts"]
        end = max(ran, p.get("done_ts") or (now if p.get("status") == "running" else ran))
        if ran - 60 <= t <= end + WORK_AFTER_S:
            return {"id": p.get("id"), "title": p.get("title"), "label": p.get("label")}
    return None


def _ip_rx(ip: str):
    """This address and not a longer one (.11 is not .117)."""
    return re.compile(r"(?<![\d.])" + re.escape(ip) + r"(?![\d])")


def _words(x: dict) -> str:
    """What a log check or a config change says, to look for a device's address or name in."""
    if x["type"] == "check":
        return " ".join([str(x.get("summary") or ""), str(x.get("detail") or "")] + list(x.get("log") or []))
    return " ".join([str(x.get("what") or ""), str(x.get("why") or "")] + list(x.get("lines") or []))


def _holds(net: str, ip: str) -> bool:
    try:
        return bool(ip) and ipaddress.ip_address(ip) in ipaddress.ip_network(net, strict=False)
    except ValueError:
        return False


def stories(news: list, others: list, lan: tuple = ()) -> dict:
    """A new device's story: the log checks and config changes of the day after it joined that
    NAME it (its address, its MAC, its name when that is not a common word), then the ones that
    share a network those name (a route to 192.168.77.0/24 that names it, and the VPN peer for
    the same 192.168.77.0/24 elsewhere). Its own LAN never links anything: every line there
    would. {new device id: [(item, why)]}, oldest first. Only words are compared: two devices
    are never merged here (the owner, 10-08: the owl decides what is one box)."""
    out = {}
    for d in news:
        t0 = d["ts"]
        near = [x for x in others if t0 - 600 <= x["ts"] <= t0 + STORY_S]
        if not near:
            continue
        seeds = []
        if d.get("ip"):
            seeds.append((_ip_rx(d["ip"]), d["ip"]))
        if d.get("mac"):
            seeds.append((re.compile(re.escape(d["mac"]), re.I), d["mac"].upper()))
        nm = str(d.get("name") or "")
        if len(nm) >= 6 and nm.lower() not in _GENERIC and not nm.lower().startswith(("a phone", "private")):
            seeds.append((re.compile(r"(?<![\w])" + re.escape(nm) + r"(?![\w])", re.I), nm))
        linked, nets = [], set()
        for x in near:
            t = _words(x)
            hit = next((w for rx, w in seeds if rx.search(t)), None)
            if hit:
                linked.append((x, f"names {hit}"))
                nets |= set(_CIDR.findall(t))
        nets = {n for n in nets if not _holds(n, d.get("ip")) and n not in lan
                and int(n.split("/")[1]) >= 16 and not n.endswith("/32")}
        for x in near:
            if any(x is y for y, _ in linked):
                continue
            hit = next((n for n in sorted(nets) if n in _words(x)), None)
            if hit:
                linked.append((x, f"same network {hit}"))
        if linked:
            out[d["id"]] = sorted(linked, key=lambda v: v[0]["ts"])
    return out


def owl_items(audits: list, telegram: list, since: float) -> list:
    """The hourly audit's verdicts, one row each time it CHANGES — its health, or the devices
    it names as issues — or sends a digest; the rest repeat the hour before. Each carries the
    digest it sent."""
    out, prev = [], None
    for a in sorted(audits, key=lambda x: x["ts"]):
        if a.get("health") is None and not a.get("summary"):
            continue                              # the model gave nothing: the monitor's report stood
        key = (a.get("health"), tuple(sorted(str(i.get("device") or "") for i in a.get("issues") or [])))
        sent = str(a.get("digest") or "").startswith("sent")
        changed = key != prev
        prev = key
        if a["ts"] < since or not (changed or sent):
            continue
        told = [m for m in telegram if m.get("channel") == "digest" and abs(m["ts"] - a["ts"]) <= TOLD_S
                and "digest" in _first_line(m.get("text")).lower()]
        out.append({"type": "owl", "ts": a["ts"], "health": a.get("health"), "summary": a.get("summary") or "",
                    "issues": [{"device": i.get("device"), "severity": i.get("severity"),
                                "cause": i.get("cause") or i.get("root_cause")} for i in a.get("issues") or []],
                    "changed": changed, "digest": a.get("digest") or "",
                    "told": [{**_told(m), "_m": m} for m in told]})
    return out


_JOIN = re.compile(r"(?:and|but|while|whereas)\s", re.I)
# a clause that goes on about several things named before it ("both look like a visitor's phone")
_BACKREF = re.compile(r"(?:both|they|all of them|each|neither|none of them|the two|the three|these|those)\b", re.I)


def _clauses(sent: str) -> list:
    """One sentence's clauses: split after a semicolon, or at a comma before and / but / while /
    whereas — never inside brackets, where the owl puts a device's address and kind."""
    out, depth, i0, i = [], 0, 0, 0
    while i < len(sent):
        ch = sent[i]
        depth += ch == "("
        depth -= ch == ")" and depth > 0
        if not depth and ch == ";" or not depth and ch == "," and _JOIN.match(sent, i + 1 + (sent[i + 1:i + 2] == " ")):
            out.append(sent[i0:i])
            i0 = i + 1
        i += 1
    return [c.strip() for c in out + [sent[i0:]] if c.strip()]


def about_it(sent: str, rxs: list) -> str:
    """The part of one of the owl's sentences that is about this device: the clauses that name
    it, when the sentence also speaks of the network or of other devices (the network's health,
    then this device, then another one). The sentence whole when another clause goes on about several
    devices at once ("…; both look like a visitor's phone"), or when nothing can be cut."""
    parts = _clauses(sent)
    keep = [p for p in parts if any(rx.search(p) for rx in rxs)]
    rest = [_JOIN.sub("", p, count=1) if _JOIN.match(p) else p for p in parts if p not in keep]
    if len(parts) < 2 or not keep or any(_BACKREF.match(p) for p in rest):
        return sent.strip()
    out = "; ".join(_JOIN.sub("", p, count=1) if _JOIN.match(p) else p for p in keep).rstrip(" ,;:")
    return out[:1].upper() + out[1:] + ("" if out.endswith((".", "!", "?")) else ".")


def owl_words(d: dict, audits: list) -> dict:
    """What the owl said about one new device, from the last audit that spoke of it: its note
    when the audit raised it (the words of its Telegram message), else the part of a summary
    sentence about it (about_it); and how many audits raised it as an issue."""
    rxs = [_ip_rx(d["ip"])] if d.get("ip") else []
    nm = str(d.get("name") or "")
    if len(nm) >= 6 and nm.lower() not in _GENERIC:
        rxs.append(re.compile(re.escape(nm), re.I))
    said, raised, at = "", 0, None
    for a in sorted(audits, key=lambda x: x["ts"]):
        if a["ts"] < d["ts"]:
            continue
        mine = [i for i in a.get("issues") or [] if any(rx.search(str(i.get("device") or "")) for rx in rxs)]
        raised += bool(mine)
        for sent in re.split(r"(?<=[.!?])\s+", str(a.get("summary") or "")):
            if any(rx.search(sent) for rx in rxs):
                said, at = about_it(sent, rxs), a["ts"]
        note = next((str(i["note"]).strip() for i in mine if str(i.get("note") or "").strip()), "")
        if note:
            said, at = note, a["ts"]
    return {k: v for k, v in (("said", said), ("said_ts", at), ("raised", raised)) if v}


def twins(items: list) -> None:
    """A log check and the security item it raised (same words, same machine, written together)
    are one row: the check's, which carries the item's state (`sec`) and its messages. In place."""
    checks = [x for x in items if x["type"] == "check" and x.get("problem")]
    for s in items:
        if s["type"] != "security" or s.get("in") or not str(s.get("source") or "").startswith(LOGSRC):
            continue
        title = str(s.get("title") or "")[:80]
        # the same log (its source names the machine: a host log's check has no address)
        c = next((c for c in checks if abs(c["ts"] - s["ts"]) <= TWIN_S and title
                  and str(c.get("summary") or "")[:80] == title and not c.get("sec")
                  and c.get("source") == s.get("source")
                  and (not c.get("ip") or not s.get("ip") or c["ip"] == s["ip"])), None)
        if c is None:
            continue
        s["in"] = c["id"]
        c["sec"] = {"id": s.get("id"), "sev": s.get("sev"), **({"handled": s["handled"]} if s.get("handled") else {})}
        seen = {t["ts"] for t in c.get("told") or []}
        c["told"] = sorted((c.get("told") or []) + [t for t in s.get("told") or [] if t["ts"] not in seen],
                           key=lambda t: t["ts"])


def reads(items: list) -> list:
    """The changes one configuration read found (two machines, or one machine's change the model
    explained and the rest the rule flagged) -> one row. Returns the new rows; marks the changes."""
    out, run = [], []
    for c in sorted((x for x in items if x["type"] == "config"), key=lambda x: x["ts"]) + [None]:
        if c is not None and run and c["ts"] - run[0]["ts"] <= READ_S:
            run.append(c)
            continue
        if len(run) >= 2:
            rid = f"cfgs:{run[0]['ts']:.0f}"
            for x in run:
                x["in"] = rid
            # what the most of them are part of; "ran on 5 of them" when it is the owner's work
            pos = [x["part_of"] for x in run if x.get("part_of")]
            po = None
            if pos:
                hid = max({p["id"] for p in pos}, key=lambda h: sum(1 for p in pos if p["id"] == h))
                po = next(p for p in pos if p["id"] == hid)
                n = len({x.get("ip") for x in run if (x.get("part_of") or {}).get("id") == hid})
                if po.get("kind") == "work" and n > 1:
                    po = {**po, "why": f"actions ran on {n} of them before this read"}
            out.append({"type": "configs", "id": rid, "ts": run[-1]["ts"], **({"part_of": po} if po else {})})
        run = [c]
    return out


def work(items: list, router: str = "") -> list:
    """The owner's actions as rows, in place: an action asked again on the same device soon after
    is one row (its first, with `repeats`); actions one after the other that ran on two devices
    or more are one story. Into the story go the outages and internet drops that came right after
    one of its actions (their `cause`), the log checks that found something on one of its
    machines in the AFTER_S after an action ran there (`after`: that action — said as "after",
    never as "because"), and what the owl said while it lasted. Returns the stories."""
    acts = sorted((x for x in items if x["type"] == "action"), key=lambda x: (x["asked"], x.get("id") or 0))
    heads, last, kids = [], {}, {}
    for x in acts:
        k = (x.get("action"), x.get("ip"))
        h = last.get(k)
        if h is not None and x["asked"] - max(y["ts"] for y in kids[id(h)]) <= REPEAT_S:
            x["in"] = f"act:{h['id']}"
            h["repeats"].append(x["id"])
            kids[id(h)].append(x)
            continue
        x["repeats"] = [x["id"]]
        kids[id(x)] = [x]
        last[k] = x
        heads.append(x)
    runs: list = []
    for h in heads:
        if not runs or h["asked"] > runs[-1]["end"] + RUN_GAP_S:
            runs.append({"heads": [], "end": 0.0})
        r = runs[-1]
        r["heads"].append(h)
        r["end"] = max([r["end"]] + [y["ts"] if y["status"] in RAN else y["asked"] for y in kids[id(h)]])
    ran_ts = lambda y: y.get("ran") or y["ts"]   # noqa: E731
    host = {}                                     # action id -> the row it is drawn in, at the top
    stories = []
    for r in runs:
        all_ = [y for h in r["heads"] for y in kids[id(h)]]
        ran = [y for y in all_ if y["status"] in RAN and y.get("ip")]
        for h in r["heads"]:
            for y in kids[id(h)]:
                host[y.get("id")] = f"act:{h['id']}"
        if len({y["ip"] for y in ran}) < 2:
            continue
        a, b = min(y["asked"] for y in all_), max(y["ts"] for y in ran)
        sid = f"work:{a:.0f}"
        ids, ips = {y.get("id") for y in all_}, {y["ip"] for y in ran}
        for h in r["heads"]:
            h["in"] = sid
            for y in kids[id(h)]:
                host[y.get("id")] = sid
        for x in items:
            if x.get("in") or x["type"] == "action":
                continue
            if x["type"] in ("incident", "wan"):
                if (x.get("cause") or {}).get("id") in ids and x["ts"] >= a - 60:
                    x["in"] = sid
            elif x["type"] in ("check", "security") and a <= x["ts"] <= b + AFTER_S:
                if x["type"] == "check" and not x.get("problem"):
                    continue
                if x["type"] == "security" and not str(x.get("source") or "").startswith(LOGSRC):
                    continue
                ip = x.get("ip") or (router if x.get("source") == "router log" else "")
                prev = [y for y in ran if y["ip"] == ip and ran_ts(y) <= x["ts"]]
                if prev:
                    y = max(prev, key=ran_ts)
                    x["in"] = sid
                    x["after"] = {"id": y.get("id"), "title": y.get("title"), "label": y.get("label"), "ts": ran_ts(y)}
            elif x["type"] == "owl" and a <= x["ts"] <= b:
                x["in"] = sid
        stories.append({"type": "story", "id": sid, "ts": a, "a": a, "b": b, "n": len(all_),
                        "ips": sorted(ips)})
    # a configuration read that found a change on a machine an action ran on since the read
    # before: after that action (its story, or its row)
    byid = {s["id"]: s for s in stories}
    ran_all = [y for y in acts if y["status"] in RAN and y.get("ip")]
    for c in items:
        if c["type"] != "config" or c.get("part_of") or not c.get("ip") or not c.get("since"):
            continue
        prev = [y for y in ran_all if y["ip"] == c["ip"] and c["since"] <= ran_ts(y) <= c["ts"]]
        if not prev:
            continue
        y = max(prev, key=ran_ts)
        h = host.get(y.get("id")) or f"act:{y.get('id')}"
        s = byid.get(h)
        c["part_of"] = {"id": h, "ts": s["a"] if s else ran_ts(y), **({"b": s["b"]} if s else {}),
                        "name": "your work" if s else f"#{y.get('id')} {y.get('title') or ''}".strip(),
                        "why": f"#{y.get('id')} {y.get('title') or ''} ran on it before this read".replace("  ", " "),
                        "kind": "work"}
    return stories


def assemble(rows: list, wan: list, telegram: list, actions: list, seclog: dict, seen: list,
             findings: list, groups: dict, now: float, days: float = 7.0,
             wan_since: Optional[float] = None, renames: tuple = (), why=None,
             audits: tuple = (), configs: tuple = (), lan: tuple = (), router: str = "",
             upstream: Optional[dict] = None) -> dict:
    """rows: logbook entries; wan: [{ts, kind, s}]; telegram: [{ts, channel, text, keys?, to?}];
    actions: public proposals; seclog: SecLog.view(); seen: Sites.seen(); findings: the log
    checks' verdicts; groups: {ip: inventory group}; why: {ts, kind, s} -> the code's reading
    of a WAN event ({where, short}, wanexplain.py); router: the main router's address (a router
    log's machine). Returns {items, lanes, since, now}."""
    since = now - days * 86400
    outs = outages(rows, now, since)
    network = {ip for ip, g in groups.items() if g == "network"}

    # --- incidents: union-find over outages ----------------------------------
    parent = list(range(len(outs)))

    def find(i):
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    def union(i, j):
        if outs[i]["cat"] == outs[j]["cat"]:
            parent[find(i)] = find(j)

    for i in range(len(outs)):                       # started together
        for j in range(i + 1, len(outs)):
            if outs[j]["a"] - outs[i]["a"] > GROUP_S:
                break
            union(i, j)
    for m in telegram:                               # announced together
        ips = {_key_ip(k) for k in m.get("keys") or []} - {""}
        if len(ips) < 2:
            continue
        hit = [i for i, o in enumerate(outs) if o["ip"] in ips and o["a"] - 900 <= m["ts"] <= o["b"] + 60]
        for i in hit[1:]:
            union(hit[0], i)
    clusters: dict = {}
    for i, o in enumerate(outs):
        clusters.setdefault(find(i), []).append(o)

    # WAN events: one per moment (a short one logged as a blip AND a blackout is the
    # blip — wanexplain.merge), and one per drop (a blip and the main link's drop that overlap)
    wev = one_drop([e for e in merge(wan) if e["ts"] >= since])
    wmsg: dict = {}              # the WAN watcher's messages, each under the drop it is about
    for m in telegram:
        if _wan_msg(m):
            hit = [i for i, w in enumerate(wev) if w["ts"] - 60 <= m["ts"] <= _end(w) + TOLD_AFTER_S]
            # a blip never pages: the message is about the drop or the blackout near it
            hit = [i for i in hit if wev[i]["kind"] != "blip"] or hit
            if hit:
                wmsg.setdefault(max(hit, key=lambda i: wev[i]["ts"]), []).append(m)

    items = []
    attached: set = set()        # the messages shown under the event they are about
    for ms in clusters.values():
        a, b = min(o["a"] for o in ms), max(o["b"] for o in ms)
        ips, names = {o["ip"] for o in ms}, [o["name"] for o in ms]
        cat = ms[0]["cat"]
        told = []
        if cat == "down":
            for m in telegram:
                if not (a - 60 <= m["ts"] <= b + TOLD_AFTER_S):
                    continue
                keys = {_key_ip(k) for k in m.get("keys") or []} - {""}
                if (keys & ips) or (not keys and _alert(m) and any(n and n in _plain(m.get("text", "")) for n in names)):
                    told.append(m)
            # the first alert first; only the ones drawn under it leave the stream
            told = sorted(told, key=lambda m: m["ts"])[:4]
            attached.update(id(m) for m in told)
            told = [_told(m) for m in told]
        cause = _cause(actions, a, ips, network) if cat == "down" else None
        for o in ms if cat == "down" else ():
            # each outage on its own: its lane draws the owner's work, the counts leave it out
            wk = _work(actions, o["ip"], o["a"], now, router, lan, upstream or {})
            if wk:
                o["work"] = wk["id"]
        items.append({"type": "incident", "ts": a, "a": a, "b": b, "cat": cat,
                      "open": any(o["open"] for o in ms),
                      "members": sorted(({"ip": o["ip"], "name": o["name"], "a": o["a"], "b": o["b"],
                                          "open": o["open"], **({"work": o["work"]} if o.get("work") else {})}
                                         for o in ms), key=lambda o: o["a"]),
                      "told": told,
                      "wan": [w for w in wev if abs(w["ts"] - a) <= WAN_NEAR_S] if cat == "down" else [],
                      "cause": cause})
    for i, w in enumerate(wev):
        v = why(w) if why is not None else None
        told = wmsg.get(i, [])[:4]                   # the rest keep their own rows
        attached.update(id(m) for m in told)
        # lanowl's own gap: the main router restarting for the owner's action (while it ran, or
        # just after), or a gap in lanowl's own view of the internet (wanexplain)
        own = _work(actions, "wan", w["ts"], now, router, lan, {}) or (
            {"where": v["where"]} if v and v.get("where") in OWN_VIEW else None)
        items.append({"type": "wan", **w, "cause": _cause(actions, w["ts"], set(), network),
                      **({"where": v["where"], "why": v["short"]} if v else {}),
                      **({"own": own} if own else {}),
                      **({"told": [_told(m) for m in told]} if told else {})})
    # what the owl said, each time its verdict changed or it sent a digest
    for o in owl_items(list(audits), telegram, since):
        for t in o["told"]:
            attached.add(id(t.pop("_m")))
        items.append(o)
    refused: dict = {}
    for p in actions:
        if (p.get("ts") or 0) < since:
            continue
        if p.get("status") == "refused" and not p.get("owner"):
            day = time.strftime("%Y-%m-%d", time.localtime(p["ts"]))
            refused.setdefault(day, []).append(p)
            continue
        at = p.get("done_ts") or p.get("decided_ts") or p["ts"]
        rx = re.compile(r"#%s(?!\d)" % p.get("id"))
        told = [m for m in telegram if p.get("id") is not None and p["ts"] - 60 <= m["ts"] <= at + 3600
                and rx.search(m.get("text", ""))]
        attached.update(id(m) for m in told)
        items.append({"type": "action", "ts": at,
                      "asked": p["ts"], "id": p.get("id"), "action": p.get("action"),
                      "title": p.get("title"), "label": p.get("label"), "ip": p.get("ip"),
                      "status": p.get("status"), "via": p.get("via"), "owner": bool(p.get("owner")),
                      "words": p.get("words"), "decided_from": p.get("decided_from"),
                      # when it started running: what came after it is said from then
                      **({"ran": p.get("started_ts") or p.get("decided_ts") or p["ts"]} if p.get("status") in RAN else {}),
                      "told": [_told(m, full=True) for m in told]})
    for day, ps in refused.items():
        items.append({"type": "refused", "ts": max(p["ts"] for p in ps), "n": len(ps),
                      "ids": [p.get("id") for p in ps]})
    # the configurations' changes (configwatch.py), and what the logs said: the stories' parts
    sids = {c.get("sid") for c in configs if c.get("sid")}
    for x in (seclog.get("open") or []) + (seclog.get("handled") or []):
        if (x.get("ts") or 0) >= since and x.get("id") not in sids:
            told = [m for m in telegram if abs(m["ts"] - (x.get("ts") or 0)) <= 900 and x.get("title")
                    and str(x["title"])[:40] in _plain(m.get("text", ""))]
            attached.update(id(m) for m in told)
            items.append({"type": "security", "ts": x["ts"], "id": x.get("id"), "title": x.get("title"),
                          "sev": x.get("sev"), "ip": x.get("ip"), "source": x.get("source"),
                          "handled": x.get("handled"), "count": x.get("count") or 1,
                          "told": [_told(m) for m in told]})
    handled = {x.get("id"): x.get("handled") for x in (seclog.get("handled") or [])}
    others = []
    for c in configs:
        if (c.get("ts") or 0) >= since:
            others.append({"type": "config", "id": change_id(c), "ts": c["ts"],
                           "ip": c.get("ip"), "name": c.get("name"), "risk": c.get("risk"),
                           "what": c.get("what"), "why": c.get("why"), "lines": list(c.get("lines") or [])[:12],
                           "sid": c.get("sid"), "handled": c.get("handled") or handled.get(c.get("sid")),
                           "by": c.get("by"), **({"since": c["since"]} if c.get("since") else {})})
    for f in findings:
        if (f.get("ts") or 0) >= since:
            # the message it sent (a device log's warning pages), found by its words
            said = str(f["summary"])[:40] if f.get("problem") and f.get("summary") else ""
            told = [m for m in telegram if abs(m["ts"] - f["ts"]) <= 900
                    and said in _plain(m.get("text", ""))] if said else []
            attached.update(id(m) for m in told)
            # with its device's address (a device log's): its site, its sheet
            others.append({"type": "check", "id": f"chk:{f['ts']:.3f}", "ts": f["ts"], "source": f.get("source"),
                           **({"ip": f["ip"]} if f.get("ip") else {}),
                           "problem": bool(f.get("problem")), "severity": f.get("severity"),
                           "kind": f.get("kind"), "summary": f.get("summary"), "detail": f.get("detail"),
                           "log": list(f.get("log") or []),
                           **{k: True for k in ("held", "digest") if f.get(k)},
                           **({"told": [_told(m) for m in told]} if told else {})})
    news = []
    for r in seen:
        if (r.get("first_seen") or 0) >= since and not r.get("before"):
            mac = str(r.get("mac") or "")
            told = [m for m in telegram if mac and mac.lower() in m.get("text", "").lower()]
            attached.update(id(m) for m in told)
            news.append({"type": "new_device", "id": f"new:{r.get('site') or 'home'}:{mac.upper()}",
                         "ts": r["first_seen"], "site": r.get("site"),
                         "site_name": r.get("site_name"), "ip": r.get("ip"), "mac": mac,
                         "name": r.get("name") or r.get("host") or "", "vendor": r.get("vendor") or "",
                         "guest": bool(r.get("guest")), "status": r.get("status") or "",
                         # when the router or lanowl last HEARD from it — not when a table last listed it
                         "last": r.get("heard"), "here": bool(r.get("here")),
                         "told": [_told(m, full=True) for m in told]})
    st = stories(news, others, tuple(lan))
    for d in news:
        d["owl"] = owl_words(d, list(audits))
        d["story"] = [{"id": x["id"], "type": x["type"], "ts": x["ts"], "why": why_,
                       "text": x.get("summary") if x["type"] == "check" else x.get("what"),
                       "where": x.get("source") if x["type"] == "check" else x.get("name"),
                       "level": (x.get("severity") if x.get("problem") else "fine") if x["type"] == "check"
                       else x.get("risk"), "sid": x.get("sid"), "handled": bool(x.get("handled"))}
                      for x, why_ in st.get(d["id"], [])]
        for x, why_ in st.get(d["id"], []):
            x.setdefault("part_of", {"id": d["id"], "ts": d["ts"], "name": d["name"] or d["ip"], "why": why_})
    items += news + others
    for m in telegram:
        if m["ts"] >= since:
            items.append({"type": "telegram", **_told(m, full=True),
                          **({"attached": True} if id(m) in attached else {})})
    for r in renames:                                # the owner's names (names.py)
        if (r.get("ts") or 0) >= since:
            items.append({"type": "rename", "ts": r["ts"], "ip": r.get("ip") or "", "site": r.get("site") or "",
                          "mac": r.get("mac") or "", "from": r.get("from") or "", "to": r.get("to") or ""})
    # one event, one row: a check and its security item; the owner's work; one read's changes
    twins(items)
    items += work(items, router)
    items += reads(items)
    items.sort(key=lambda x: x["ts"], reverse=True)

    lanes: dict = {}
    for o in outs:
        ln = lanes.setdefault(o["ip"], {"name": o["name"], "group": groups.get(o["ip"], ""), "segs": []})
        ln["segs"].append([o["a"], o["b"], "work" if o.get("work") else o["cat"]])
    return {"now": now, "since": since, "wan_since": wan_since, "items": items, "lanes": lanes}


def build(a, now: Optional[float] = None, days: float = 7.0) -> dict:
    """The stream from what lanowl holds: its SQLite history and its records."""
    from . import logbook, wanexplain
    now = now or time.time()
    since = now - days * 86400
    rows = logbook.entries(a.state, a.inv, a.cfg, now, days, limit=5000,
                           paused=a._pause_intervals(now), paused_now=a.pauses.ips())
    wan = [{"ts": e["ts"], "kind": k, "s": e["value"]}
           for k in ("main-outage", "blackout", "blip") for e in a.state.events(since, kind=k, limit=2000)]
    tg, fs = [], []
    for e in a.state.events(since, kind="telegram", limit=2000):
        try:
            d = json.loads(e.get("detail") or "{}")
        except ValueError:
            d = {}
        to = to_of(d)
        tg.append({"ts": e["ts"], "channel": d.get("channel"), "text": d.get("text") or "", "keys": d.get("keys") or [],
                   **({"to": to} if to is not None else {})})
    for e in a.state.events(since, kind="finding", limit=2000):
        try:
            fs.append({"ts": e["ts"], **json.loads(e.get("detail") or "{}")})
        except ValueError:
            continue
    acts = [a.actions.public(p) for p in a.actions.items if (p.get("ts") or 0) >= since]
    renames = []
    for e in a.state.events(since, kind="rename", limit=500):
        try:
            renames.append({"ts": e["ts"], **json.loads(e.get("detail") or "{}")})
        except ValueError:
            continue
    try:
        seen = a.sites.seen()
    except Exception:
        seen = []
    groups = {d.ip: d.group for d in a.inv.devices}
    try:
        wan_since = a.state.first_event_ts()
    except Exception:
        wan_since = None
    evs = wanexplain.evidence(a.state, since - 60)
    ants = wanexplain.standby_events(a.state, since - 60)
    moms = merge(wan)
    nw = getattr(getattr(a, "wanwatch", None), "netwatch", None)
    links = wan_links(a.cfg)
    why = lambda w: wanexplain.verdict(w, wanexplain.find(evs, w["ts"]), nw,   # noqa: E731
                                       wanexplain.context_for(w, moms, evs, ants), links=links)
    audits = []
    for e in a.state.events(since - 86400, kind="audit", limit=1000):
        try:
            audits.append({"ts": e["ts"], **json.loads(e.get("detail") or "{}")})
        except ValueError:
            continue
    cw = getattr(a, "configwatch", None)
    configs = list((cw.rec.get("changes") if cw is not None else None) or [])
    try:
        lan = tuple(str(n) for n in a.sites._lan(a.sites.get("home")))
    except Exception:
        lan = ()
    try:
        router = router_host(a.cfg) or ""
    except Exception:
        router = ""
    # what each device is reached through (the inventory's depends_on): an action there is in front of it
    upstream = {d.ip: str(d.attrs.get("depends_on")) for d in a.inv.devices if (d.attrs or {}).get("depends_on")}
    out = assemble(rows, wan, tg, acts, a.seclog.view(now), seen, fs, groups, now, days, wan_since,
                   renames, why=why, audits=audits, configs=configs, lan=lan, router=router, upstream=upstream)
    a.stories = story_index(out["items"], now)
    return out


def story_index(items: list, now: float) -> dict:
    """What each config change and security item is part of, for the cards that show them on
    Now and Security ("part of the access point you set up Tue 15:40"): {"cfg": {sid or id: part},
    "dev": {MAC: the new device's story, the owl's words, its messages}, "work", "wan", "ts"}.

    "work": {ip: [[a, b, action id]]}, the outages that were the owner's own work (`_work`: they
    began while the owner's action ran on that device or on one in front of it, or just after).
    "wan": the internet gaps that were lanowl's own: its view of the internet dropped
    (wanexplain's "lanowl", "lanowl-path"), or the main router was restarting for the owner's action.
    Both are drawn where they are, and left out of the counts: "went down this week", the
    internet's drops: a router's update must not count every device behind it as gone down."""
    cfg, dev, work, wan = {}, {}, {}, []
    for x in items:
        if x["type"] == "incident" and x.get("cat") == "down":
            for m in x.get("members") or []:
                if m.get("work"):
                    work.setdefault(m["ip"], []).append([m["a"], m["b"], m["work"]])
        if x["type"] == "wan" and x.get("own"):
            wan.append({"ts": x["ts"], "end": _end(x), **x["own"]})
        if x["type"] == "new_device" and (x.get("story") or now - x["ts"] < 3 * 86400):
            # keyed by MAC: Now and Devices find a new device's verdict and message by it
            to = to_all(x.get("told") or [])         # where they went; left out for old records
            dev[str(x.get("mac") or "").lower()] = {
                "id": x["id"], "name": x.get("name") or x.get("ip"), "ip": x.get("ip"), "ts": x["ts"],
                "n": len(x.get("story") or []), "owl": x.get("owl") or {},
                "told": [t["ts"] for t in x.get("told") or []],
                **({"to": to} if to is not None else {})}
        if x["type"] == "config" and x.get("part_of"):
            for k in (x.get("sid"), x["id"]):
                if k:
                    cfg[k] = x["part_of"]
    return {"cfg": cfg, "dev": dev, "work": work, "wan": wan, "ts": now}
