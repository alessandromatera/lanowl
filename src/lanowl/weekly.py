"""The weekly review: a week of history, counted by the monitor and narrated by the model.

Every other message lanowl sends is about the last minute or the last hour; the digest's
"Quietly getting worse" looks back 24 h at most. Yet the questions worth asking about a home
network are weekly ones: is the internet line having a bad week or a bad evening, which
device keeps falling off, did anything new join, did the log checks find anything. The SQLite
history holds the answers, and the router's log holds about a week and a half of link
failovers. This reads them once a week.

Same split as everywhere else: the numbers are computed here, deterministically, and are
printed in the message whether or not the model answers. The model only writes the note on
top — which of those numbers deserve the owner's attention, and why.
"""
from __future__ import annotations

import json
import logging
import re
import time
from typing import Optional

from . import wanexplain
from .model import wan_links
from .pause import overlaps
from .report import _html, blabel, format_model_off, format_paused, human_duration, label, plural
from .reviews import hhmm, today_at
from .sweep import offline_mode_ips

log = logging.getLogger("lanowl.weekly")

_DAYS = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")


FIRST_WEEK_S = 6 * 86400   # the first review waits for (nearly) a week of watching


def is_due(cfg: dict, now: float, last_sent: float, since: float = 0.0) -> bool:
    """Is this the configured weekday, past the configured time, and not yet sent today?
    And has lanowl watched for most of a week (`since`: when it began)? A first start on
    the review's day would otherwise review a week it never saw."""
    w = cfg.get("weekly") or {}
    if not w.get("enabled", False):
        return False
    lt = time.localtime(now)
    day = str(w.get("day", "sun")).lower()[:3]
    if day not in _DAYS or lt.tm_wday != _DAYS.index(day):
        return False
    slot = today_at(hhmm(w.get("time"), "10:00"), now)
    return now >= slot and last_sent < slot and slot - since >= FIRST_WEEK_S


def _random_mac(mac: str) -> bool:
    """Locally administered = a phone or tablet using a private, rotating address."""
    try:
        return bool(int(mac.split(":")[0], 16) & 0x02)
    except (ValueError, IndexError):
        return False


def _detail(detail) -> Optional[dict]:
    """An event's detail as the record it is, or None."""
    try:
        d = json.loads(detail)
    except (TypeError, ValueError):
        return None
    return d if isinstance(d, dict) else None


def _channel(detail: str) -> str:
    """A telegram event's channel: JSON with the text, or (older rows) the whole detail."""
    if str(detail).startswith("{"):
        return str((_detail(detail) or {}).get("channel") or "")
    return str(detail)


def _outages(week: dict) -> int:
    """Transitions -> outages: a down and its up are one, a lone one is one."""
    return week["transitions"] // 2 + week["transitions"] % 2


def _device_facts(state, inv, start: float, prev: float, now: float, paused: dict) -> dict:
    """The uptime league: every device that matters, but the ones dark on schedule and the ones
    paused at any point this week — a holiday is not downtime."""
    scheduled = offline_mode_ips(inv)
    cur, last = state.week_stats(start, now), state.week_stats(prev, start)
    rows = []
    for d in inv.devices:
        s, p = cur.get(d.ip) or {}, last.get(d.ip) or {}
        if d.criticality not in ("critical", "high", "warning") or d.ip in scheduled \
                or overlaps(paused, d.ip, start, now) or s.get("uptime_pct") is None:
            continue
        rows.append({"device": label(d.name, d.ip), "uptime_pct": s["uptime_pct"], "outages": _outages(s),
                     "latency_ms": s["latency_ms"], "last_week_uptime_pct": p.get("uptime_pct"),
                     "last_week_outages": _outages(p) if p else None})
    out = {"watched": len(rows),
           "at_or_above_99_5_pct": sum(1 for r in rows if r["uptime_pct"] >= 99.5),
           "worst_uptime": sorted([r for r in rows if r["uptime_pct"] < 99.5], key=lambda r: r["uptime_pct"])[:5],
           "most_outages": sorted([r for r in rows if r["outages"] >= 3], key=lambda r: -r["outages"])[:5]}
    try:
        names = {d.ip: d.name for d in inv.devices}
        out["degrading_last_24h"] = [{"device": label(names.get(r["ip"], ""), r["ip"]), "why": r["why"]}
                                     for r in state.degrading(now, paused=paused)[:5]]
    except Exception:
        log.warning("weekly: the getting-worse numbers could not be read", exc_info=True)
    return out


def _main_link_facts(wanwatch, start: float, prev: float) -> dict:
    """The main link's own drops, only with a failover the router's log reports (wan.watch)."""
    L = wan_links(getattr(wanwatch, "cfg", None) or {})
    if wanwatch is None or not L["failover"] or not getattr(wanwatch, "_edge_patterns", lambda: ("", ""))()[0]:
        return {}
    outs = wanwatch.outages_from_log()
    this = [(s, e) for s, e in outs if s.timestamp() >= start]
    secs = [(e - s).total_seconds() for s, e in this]
    covers = wanwatch.log_rows[0][0].timestamp() if wanwatch.log_rows else None
    per_day: dict = {}
    for s, _ in this:
        k = s.strftime("%a %d/%m")
        per_day[k] = per_day.get(k, 0) + 1
    return {"main_name": L["main"],
            # the router's log never read: not zero drops, nobody knows
            "main_drops": len(this) if covers else "UNKNOWN: the router's log has not been read",
            "main_drops_since": time.strftime("%d/%m", time.localtime(covers)) if covers and covers > start else None,
            "main_down_total": human_duration(sum(secs)) if secs else "0s",
            "main_longest": human_duration(max(secs)) if secs else None,
            "main_drops_per_day": per_day,
            "last_week_main_drops": sum(1 for s, _ in outs if prev <= s.timestamp() < start),
            "last_week_complete": bool(covers) and covers <= prev}


def _new_facts(state, start: float, discovery: Optional[dict]) -> dict:
    new = state.new_macs(start)
    named = [n for n in new if not _random_mac(n.get("mac", ""))]
    out = {"count": len(new), "with_random_mac": len(new) - len(named),
           "others": [f"{n.get('host') or '(no name)'} {n.get('ip')} {n.get('mac')}"
                      + (f" at {n['site']}" if n.get("site") not in (None, "home") else "")
                      + (" (fixed address)" if n.get("how") in ("arp", "scan") else "") for n in named[:6]]}
    if discovery:
        out["unknown_in_dhcp_now"] = discovery.get("unknown_count")
    return out


def compute_facts(state, inv, wanwatch=None, hostlog=None, discovery: Optional[dict] = None,
                  now: Optional[float] = None, days: int = 7, paused: Optional[dict] = None,
                  paused_now: Optional[list] = None) -> dict:
    """`paused`: {ip: [(start, end)]} (pause.intervals). A device paused at any point this
    week is left out of the uptime league, and the ones still paused are listed, so a pause gets
    a weekly reminder even when nothing else is said. `paused_now`: the report's `paused` list."""
    now = now or time.time()
    start, prev = now - days * 86400, now - 2 * days * 86400
    ev = state.events(start, limit=100_000)          # every one: these are counts
    first = state.first_event_ts()
    since = time.strftime("%d/%m", time.localtime(first)) if first and first > start else None
    day = lambda ts: time.strftime("%d/%m", time.localtime(ts))      # noqa: E731
    facts: dict = {"period": f"{day(start)} – {day(now)}",
                   "devices": _device_facts(state, inv, start, prev, now, paused or {})}
    if paused_now:
        facts["paused_by_owner"] = [
            {"device": label(p.get("name"), p.get("ip")), "ip": p.get("ip"),
             "name": p.get("name"), "ts": p.get("ts"), "up": p.get("up"),
             "since": time.strftime("%d/%m %H:%M", time.localtime(p["ts"]))}
            for p in paused_now]

    # --- the internet; one per moment: a short one recorded as a blip AND a blackout is the blip
    wm = wanexplain.merge([e for e in ev if e["kind"] in wanexplain.WAN_KINDS])
    black = [e["s"] for e in wm if e["kind"] == "blackout"]
    facts["internet"] = {**_main_link_facts(wanwatch, start, prev),
                         "no_internet_at_all": {"times": len(black), "total": human_duration(sum(black))},
                         "short_blips_not_paged": sum(1 for e in wm if e["kind"] == "blip"),
                         "blackouts_tracked_since": since}

    # --- what the checks said, and what was sent
    finds = [f for f in (_detail(e["detail"]) for e in ev if e["kind"] == "finding") if f is not None]
    probs = [f.get("summary") for f in finds if f.get("problem")]
    facts["log_checks"] = {"triaged": len(finds), "problems_n": len(probs), "problems": probs[:6]}
    sent = [_channel(e["detail"]) for e in ev if e["kind"] == "telegram"]
    facts["messages_sent"] = {"alerts": sent.count("critical"), "digests": sent.count("digest"),
                              **({"counted_since": since} if since else {})}
    facts["new_on_network"] = _new_facts(state, start, discovery)      # the network's membership
    public = [{"host": f"{h.name} ({h.ip})", "last_24h": hostlog.noise_24h(h)}
              for h in getattr(hostlog, "hosts", None) or [] if h.public]
    if public:
        facts["public_hosts"] = public
    return facts


_IPV4 = r"(?:\d{1,3}\.){3}\d{1,3}"
_ITEM = re.compile(rf"^• (?:(.+?) \(({_IPV4})\)|({_IPV4}))(?=:|$| )")


def _line_html(line: str) -> str:
    """One plain line of a section as Telegram HTML. A "• " line that opens with a device —
    "• Name (192.168.10.x): what", or a bare address — gets the name in bold; the rest is
    escaped as written."""
    m = _ITEM.match(line)
    if m and m.group(3):
        return f"• <b>{m.group(3)}</b>{_html(line[m.end():])}"
    if m:
        return f"• <b>{_html(m.group(1))}</b> ({m.group(2)}){_html(line[m.end():])}"
    return _html(line)


def format_weekly(facts: dict, narrative: Optional[str]) -> str:
    """The message. The numbers are always there; the model's note is on top when it wrote one.

    Blocks with a blank line between: the header, the owl's note, the numbers, then each
    section of `facts["updates"]` (a list of plain lines per section — updates, the security
    review, configurations — or a bare line), then what the owner does by hand."""
    lines = [f"📅 <b>Week in review</b> · {facts.get('period', '')}", ""]
    if narrative:
        lines += ["🦉 " + _html(narrative.strip()), ""]      # the model's note: the owl's mark
    lines.append("<b>Numbers</b>")
    w = facts.get("internet") or {}
    if "main_drops" in w:
        name = str(w.get("main_name") or "Main link")
        said = "unknown, the router's log has not been read"
        if isinstance(w["main_drops"], int):
            lw = w.get("last_week_main_drops")
            said = (f"{plural(w['main_drops'], 'drop')}, {w['main_down_total']} down"
                    + (f", longest {w['main_longest']}" if w.get("main_longest") else "")
                    + (f" since {w['main_drops_since']}, where the log starts" if w.get("main_drops_since") else "")
                    + (f" (last week: {lw}{'' if w.get('last_week_complete') else '+, log incomplete'})"
                       if lw is not None and not w.get("main_drops_since") else ""))
        lines.append(f"🌐 {name[:1].upper() + name[1:]}: {said}")
    nia = w.get("no_internet_at_all") or {}
    since = f" (tracked since {w['blackouts_tracked_since']})" if w.get("blackouts_tracked_since") else ""
    lines.append(f"🔴 No internet at all: "
                 + (f"{nia.get('times')}×, {nia.get('total')}" if nia.get("times") else "never")
                 + since)
    d = facts.get("devices") or {}
    if d.get("watched"):
        worst = (d.get("worst_uptime") or [None])[0]
        lines.append(f"📟 Devices: {d['at_or_above_99_5_pct']}/{d['watched']} at ≥99.5%")
        if worst:        # its own line: the worst one, its name first
            lines.append(f"• {blabel(worst['device'])}: {worst['uptime_pct']}% · "
                         f"{plural(worst['outages'], 'outage')} (the worst)")
    if facts.get("paused_by_owner"):
        lines.append(format_paused(facts["paused_by_owner"]))
    if facts.get("model_off"):
        lines.append(format_model_off(facts["model_off"]))
    m = facts.get("messages_sent") or {}
    if m:
        cs = f" (since {m['counted_since']})" if m.get("counted_since") else ""
        lines.append(f"✉️ Sent: {plural(m.get('alerts', 0), 'alert')}, {plural(m.get('digests', 0), 'digest')}{cs}")
    n = facts.get("new_on_network") or {}
    if n.get("count"):
        lines.append(f"🆕 New on the network: {n['count']}"
                     + (f" ({n['with_random_mac']} phones/tablets with a random MAC)"
                        if n.get("with_random_mac") else ""))
    lc = facts.get("log_checks") or {}
    if lc.get("triaged"):
        lines.append(f"🔎 Log checks: {plural(lc['triaged'], 'batch')} read, "
                     f"{lc.get('problems_n', len(lc.get('problems') or []))} worth reporting")
    for h in facts.get("public_hosts") or []:
        nz = h.get("last_24h") or {}
        if nz.get("attempts"):
            lines.append(f"🛡️ {blabel(h['host'])}: {nz['attempts']:,} failed passwords from "
                         f"{nz['sources']} addresses in 24h")
    se = facts.get("security_events") or {}                       # seclog.py
    if se.get("raised_this_week") or se.get("still_open"):
        lines.append(f"🛡️ Security events from the logs: {se.get('raised_this_week', 0)} this week"
                     + (f", {se.get('open') or len(se['still_open'])} still open on the Security tab"
                        if se.get("still_open") else ", all handled"))
    for sec in facts.get("updates") or []:                        # updates.py, exposure.py, reviews…
        sec = [sec] if isinstance(sec, str) else sec
        lines += ["", *[_line_html(x) for x in sec]]
    by_hand = facts.get("by_hand") or []                          # Actions.by_hand
    if by_hand:
        lines += ["", "🔁 By hand, again and again:"]
        for b in by_hand:
            who = f"{blabel(b['device'])}: " if b.get("device") else ""
            lines.append(f"• {who}{_html(b['action'])}, {b['n']}× in 30 days")
        lines.append("A standing order could do it for you: ask.")
    return "\n".join(lines)
