"""Slowly changing: the model reads a week of the sweep's own samples.

The thresholds see a device that is down, and one that is clearly worse today than last week
(`StateStore.degrading`, the "📉 Quietly getting worse" lines). What neither sees is a shape:
latency creeping up a few milliseconds a day, a camera that drops every night at 02:00, the
internet line flapping more each week, a device fine on average and bad every evening. A
model reading the whole week can.

Once a day (`drift.at`) code builds a table — per device and per day: probes missed, mean and
worst latency, times it went down, service checks failing; the hours of the day its misses
fall in; the internet per day; what the owner ran on the machines — and the model names what
is slowly changing, each with one check from CHECKS. Nothing pages: new ones ride the next
digest once; all are on Now and in the device's sheet. Devices asleep by design are marked;
paused ones are left out (no alerts, getting worse included).

Only what is meaningful. Left to itself the model reports that a device's latency doubled (8 →
17 ms: its Wi-Fi, not the device), that a spike has cleared, that something recovered — none
of it worth a look. So: latency alone is never a finding, nor something
that got better or is already over; what the model names must hold in its own numbers
(`holds`) — the device failing NOW, three times what it did at the start of the week; and only
a "high" one rides a digest (a "warning" stays on Now and in the weekly review).

One thing need not get worse to be told: a device that matters failing at the SAME HOURS every
day (`daily_hours`: the code finds it, the model says what it may be). It rides a digest
once, whatever its severity, and never again while it stays.
"""
from __future__ import annotations

import asyncio
import logging
import sqlite3
import time
from typing import Optional

from . import wanexplain
from .model import wan_links
from .reviews import SEVERITIES, FindingsReview, actions_done, today_at
from .sweep import offline_mode_ips

log = logging.getLogger("lanowl.drift")

DAYS = 7          # full days before today, and today so far

CHECKS = {
    "losing_probes": "missing more of its probes than it used to",
    "drops_more": "going down more often",
    "time_of_day": "trouble at the same hours every day",
    "service": "a service check failing more often",
    "internet": "the internet line getting worse",
    "other": "anything else",
}
GONE = ("slower", "better")          # checks it no longer has: noise, dropped unread

# What `holds` asks of a device's own numbers: in the last two days at least this much...
MISS_PCT, DOWNS, SVC = 2.0, 2, 10
WORSE = 3.0                          # ...and this many times its level at the start of the week

# The same hours every day (`daily_hours`): in the same two hours at least DAILY_PART of the probes
# missed (ten minutes of them), on DAILY_DAYS of the last seven days, the last time included, and
# most of all it missed (DAILY_SHARE): a device flaky all day long is not this.
DAILY_PART, DAILY_DAYS, DAILY_SHARE = 0.08, 5, 0.6
DAILY_STILL = 3                      # one already told stays while it was so on this many of them
DAILY_CRIT = ("critical", "high", "warning")      # a TV off every night is no trouble

SYSTEM = """You look after a home network for its owner, read on a phone. Below is a \
week of the monitor's own measurements — it probes every device once a minute — one row per \
device, one column per day, oldest first, the last column today so far. Take the numbers as \
fact; a blank (—) is no data, never zero.

Find what is GETTING WORSE AND STILL IS: a device failing more over the days and still \
failing in the last two, or one failing at the same hours every day — compared with its OWN \
earlier days, never with other devices. The owner hates noise; only what is worth their time:
- probes missed rising day after day, to more than a couple of percent now;
- going down more often; a service check failing more; misses always at the same hours (a \
schedule, interference, a nightly job); the internet line dropping more.
A device whose row says "misses at the same hours" (counted by the monitor) is one finding with \
check "time_of_day", steady or not: say the hour, how long, and what it may be — never that it is \
getting worse, unless the days show it.
NOT findings: latency alone (a Wi-Fi device's milliseconds move with its radio — never a sign \
of anything wearing out); a device that got better; a spike that is already over; a device \
that is simply always slow or always flaky. A change right after something the owner ran (an \
update, a reboot — listed) may be its effect: say so. Devices marked "asleep by design" go dark \
on a schedule — their misses at those hours are expected.

Report only what the numbers show — quote them (e.g. "missed 0.1% → 0.4% → 1.2% → 3.5%"). \
Severity: "high" = it will likely fail soon, or it is safety gear (pumps, alarm, cameras) \
getting worse; "warning" = worth a look this week. Most weeks have nothing: an empty list is \
the right answer then — do not pad.

Name each with ONE check: {checks}. "ip" is the device's address exactly as given ("wan" for \
the internet line).

Reply with ONLY this JSON object, no prose, no code fence:
{{"summary": "<one sentence on what is getting worse, the most important first; empty if nothing>",
 "findings": [{{"ip": "<address>", "check": "<one of the checks>", "severity": "high"|"warning",
   "title": "<one short line for a phone>", "evidence": "<the numbers that show it>",
   "why": "<the likely cause, if the facts suggest one>", "suggestion": "<one concrete step, or empty>"}}]}}"""


def _table(db_path: str, start: float, paused: dict):
    """The week's aggregates in a worker thread on a read-only connection (~700k rows), without
    what a device missed while the owner had it paused ({ip: [(from, to)]}): it was off on purpose."""
    spans = [(ip, a, b) for ip, iv in paused.items() for a, b in iv if b > start][:300]
    live, args = " AND NOT (ip=? AND ts>=? AND ts<=?)" * len(spans), [x for sp in spans for x in sp]
    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=10)
    try:
        days = conn.execute(
            "SELECT ip, CAST((ts - ?) / 86400 AS INTEGER) d, COUNT(*), SUM(up), AVG(latency), "
            f"MAX(latency), SUM(services IS NOT NULL) FROM samples WHERE ts >= ?{live} GROUP BY ip, d",
            [start, start, *args]).fetchall()
        hours = conn.execute(
            "SELECT ip, CAST((ts - ?) / 86400 AS INTEGER) d, "
            "CAST(strftime('%H', ts, 'unixepoch', 'localtime') AS INTEGER) h, COUNT(*), SUM(1 - up) "
            f"FROM samples WHERE ts >= ?{live} GROUP BY ip, d, h", [start, start, *args]).fetchall()
        downs = conn.execute(
            "SELECT ip, CAST((ts - ?) / 86400 AS INTEGER) d, COUNT(*) FROM transitions "
            f"WHERE ts >= ? AND kind = 'down'{live} GROUP BY ip, d", [start, start, *args]).fetchall()
        return days, hours, downs
    finally:
        conn.close()


def daily_hours(cells: dict, still: bool = False) -> Optional[dict]:
    """Does a device fail at the same hours every day? `cells`: {(day, hour): (probes, missed)},
    today's day DAYS. {"hour", "minutes" (a day), "days"} or None. `still`: asked of one already
    told, on DAILY_STILL days and whatever the last one was — a good night does not end it."""
    total = sum(m for _, m in cells.values())
    best = None
    for h in range(24):
        whole, hit, missed, by = [], [], 0, {}          # the days these two hours were watched; missed in
        for d in range(DAYS + 1):
            two = [(d, h), (d, h + 1) if h < 23 else (d + 1, 0)]
            if not all(x in cells for x in two):
                continue                     # not watched, or not over yet
            whole.append(d)
            n, m = sum(cells[x][0] for x in two), sum(cells[x][1] for x in two)
            missed += m
            for x in two:
                by[x[1]] = by.get(x[1], 0) + cells[x][1]
            if n and m >= 2 and m / n >= DAILY_PART:
                hit.append((d, 120 * m / n))
        week = [x for x in hit if x[0] > whole[-1] - DAYS]
        enough = len(week) >= DAILY_STILL if still else \
            len(week) >= DAILY_DAYS and week[-1][0] == whole[-1]
        if enough and missed >= DAILY_SHARE * total and (best is None or missed > best[0]):
            best = (missed, {"hour": max(by, key=by.get), "days": len(week),
                             "minutes": round(sum(x[1] for x in week) / len(week))})
    return best and best[1]


DAILY_SAID = "Not answering at the same hours: "


def _last_24h(cells: dict, hour: int) -> Optional[float]:
    """Probes missed in the last 24 hours, %: today's, and yesterday's from this hour on."""
    got = [x for (d, h), x in cells.items() if d == DAYS or d == DAYS - 1 and h > hour]
    n = sum(x[0] for x in got)
    return 100.0 * sum(x[1] for x in got) / n if n else None


def daily_words(v: dict) -> str:
    return f"around {v['hour']:02d}:00, about {v['minutes']} min, on {v['days']} of the last {DAYS} days"


def _cell(v, fmt="{:.0f}") -> str:
    return "—" if v is None else fmt.format(v)


class Drift(FindingsReview):
    NAME = "drift"
    TITLE = "Slowly changing"
    PREFIX = "drift"
    CHECKS = CHECKS
    ICON = "📉"
    DIGEST = ("high",)        # a "warning" stays on Now and in the weekly review

    def __init__(self, lanowl):
        super().__init__(lanowl)
        self.at = self.at or "07:15"

    def watched(self) -> set:
        return {d.ip for d in self.a.inv.devices} | {"wan"}

    def anchor(self, f: dict, facts: dict) -> str:
        ip = str(f.get("ip") or "").strip()
        if ip.lower() == "wan":
            return "wan"
        return ip if ip in facts.get("ips", ()) else ""

    def extra(self, f: dict, facts: dict, e: dict) -> dict:
        if e["anchor"] == "wan":
            return {"ip": "", "name": "The internet"}
        dev = self.a.inv.get(e["anchor"])
        daily = ((facts.get("stats") or {}).get(e["anchor"]) or {}).get("daily")
        if daily and e["check"] == "time_of_day":         # the code's own numbers, not the model's
            return {"ip": e["anchor"], "name": dev.name if dev is not None else e["anchor"], "daily": True,
                    "evidence": DAILY_SAID + daily_words(daily)}
        return {"ip": e["anchor"], "name": dev.name if dev is not None else e["anchor"]}

    # --- collecting -------------------------------------------------------------------------
    async def collect(self, now: float) -> dict:
        start = today_at("00:00", now) - DAYS * 86400
        offs = self.a._pause_intervals(now)
        days, hours, downs = await asyncio.to_thread(_table, self.a.state.db_path, start, offs)
        ncol = DAYS + 1
        labels = [time.strftime("%a %d/%m", time.localtime(start + i * 86400 + 43200))
                  for i in range(DAYS)] + ["today"]
        by: dict = {}
        for ip, d, n, u, av, mx, sf in days:
            if 0 <= d < ncol:
                by.setdefault(ip, {})[d] = (n, u or 0, av, mx, sf or 0)
        dn: dict = {}
        for ip, d, c in downs:
            if 0 <= d < ncol:
                dn.setdefault(ip, {})[d] = c
        hr: dict = {}
        for ip, d, h, n, m in hours:
            if 0 <= d < ncol:
                hr.setdefault(ip, {})[(d, h)] = (n, m or 0)
        paused = self.a.pauses.ips()
        asleep = offline_mode_ips(self.a.inv)
        rows, ips, stats, weeks = [], [], {}, {}
        for dev in self.a.inv.devices:
            if dev.ip in paused or dev.ip not in by or not self.a.state._kept(dev.ip, dev.name):
                continue
            ips.append(dev.ip)
            # one row a day it was watched on: None is no data, never zero
            b, went = by[dev.ip], dn.get(dev.ip) or {}
            day = [b.get(i) for i in range(ncol)]
            # the same numbers the model reads, for `holds` to check its findings against
            cells = hr.get(dev.ip) or {}
            stats[dev.ip] = {"last24": _last_24h(cells, time.localtime(now).tm_hour),
                             **{k: daily_hours(cells, still=k == "still")
                                if dev.criticality in DAILY_CRIT and dev.ip not in asleep else None
                                for k in ("daily", "still")},
                             "miss": [100.0 * (x[0] - x[1]) / x[0] if x else None for x in day],
                             "down": [went.get(i, 0) if x else None for i, x in enumerate(day)],
                             "svc": [x[4] if x else None for x in day]}
            weeks[dev.ip] = (dev, day, cells)
        # down with what it is reached through: that one is told, not each device behind it
        seen = {ip: stats[ip]["daily"] for ip in ips}
        for ip in ips:
            up, own = seen.get(str(weeks[ip][0].attrs.get("depends_on") or "")), seen[ip]
            if up and own and (up["hour"] - own["hour"] + 1) % 24 <= 2:       # an hour apart at most, over midnight too
                stats[ip]["daily"] = stats[ip]["still"] = None
        for ip, (dev, day, cells) in weeks.items():
            rows.append(self._row(dev, day, stats[ip], cells, asleep.get(ip))
                        + ("\n  (the owner had it paused for part of the week: those hours are left out)"
                           if any(e > start for _, e in offs.get(ip, ())) else ""))
        rep = self.a._last_report or {}
        open_now = [f"{i.get('device')} ({i.get('ip')}): {i.get('detail')} [{i.get('severity')}]"
                    for i in rep.get("issues") or [] if i.get("severity") != "info"]
        internet, per_day = self._internet(start, ncol, labels)
        return {"ips": set(ips), "labels": labels, "rows": rows, "start": start, "open": open_now,
                "stats": stats, "internet": internet, "internet_n": per_day,
                "paused": [self.a._name(ip) for ip in paused],
                "ran": actions_done(self.a, start),
                "hints": self._hints(now)}

    @staticmethod
    def _row(dev, day: list, st: dict, seen: dict, asleep) -> str:
        """One device's week, as the model reads it: a line per measure, a column per day."""
        cells = lambda vals, fmt="{:.0f}": " | ".join(_cell(v, fmt) for v in vals)      # noqa: E731
        tags = [dev.group, dev.criticality,
                f"asleep by design: {'at night' if asleep == 'sun' else 'in daylight'}" if asleep else ""]
        lines = [f"{dev.name} ({dev.ip}) [{', '.join(t for t in tags if t)}]",
                 "probes missed %: " + cells(st["miss"], "{:.1f}"),
                 "latency mean ms: " + cells([x and x[2] for x in day]),
                 "latency worst ms: " + cells([x and x[3] for x in day]),
                 "went down: " + cells(st["down"])]
        if any(st["svc"]):
            lines.append("samples with a failing service check: " + cells(st["svc"]))
        hours: dict = {}
        for (_, h), (_, m) in seen.items():
            if m:
                hours[h] = hours.get(h, 0) + m
        total = sum(hours.values())
        if total >= 20:
            top = sorted(hours.items(), key=lambda kv: -kv[1])[:4]
            rest = total - sum(v for _, v in top)
            lines.append(f"its {total} missed probes by hour of day: " + ", ".join(f"{k:02d}h {v}" for k, v in top)
                         + (f", the other hours {rest}" if rest else ""))
        if st["daily"]:
            lines.append("misses at the same hours: " + daily_words(st["daily"]))
        return "\n  ".join(lines)

    def _internet(self, start: float, ncol: int, labels: list) -> tuple:
        # the main link's own drops only with a failover the router's log reports (wan.watch)
        L = wan_links(self.a.cfg)
        k = f"{L['main']} drops (router log)"
        ww = self.a.wanwatch
        failover = L["failover"] and bool(getattr(ww, "_edge_patterns", lambda: ("", ""))()[0])
        per = {**({k: [0] * ncol} if failover else {}), "no internet at all": [0] * ncol,
               "short blips": [0] * ncol}
        covers = ww.log_rows[0][0].timestamp() if getattr(ww, "log_rows", None) else None
        try:
            for s, _ in (ww.outages_from_log() if failover else []):
                i = int((s.timestamp() - start) // 86400)
                if 0 <= i < ncol:
                    per[k][i] += 1
        except Exception:
            log.debug("drift: main-link outages unreadable", exc_info=True)
        for e in wanexplain.moments(self.a.state, start):
            i = int((e["ts"] - start) // 86400)
            # its own name: `k` is the main link's row, used again below
            row = "no internet at all" if e["kind"] == "blackout" else "short blips" if e["kind"] == "blip" else ""
            if row and 0 <= i < ncol:
                per[row][i] += 1
        first = self.a.state.first_event_ts()
        if failover and covers is None:
            per[k] = ["UNKNOWN"] * ncol            # never read: not zero
        elif failover and covers > start:
            per[k] = ["—" if start + (i + 1) * 86400 <= covers else x for i, x in enumerate(per[k])]
        out = [f"  {name}: {' | '.join(str(x) for x in v)}" for name, v in per.items()]
        # per day, the main link's drops and the blackouts together, for `holds` — None where unknown
        dark = per["no internet at all"]
        drops = per[k] if failover else [0] * ncol
        n = [d + dark[i] if isinstance(d, int) else None for i, d in enumerate(drops)]
        if failover and (covers is None or covers > start):
            out.append("  (the router's log covers "
                       + (time.strftime("%a %d/%m %H:%M", time.localtime(covers)) + " onwards"
                          if covers else "nothing yet") + f" — {L['main']} drops before that are UNKNOWN)")
        if first and first > start:
            out.append(f"  (blackouts and blips recorded since {time.strftime('%d/%m', time.localtime(first))})")
        return "\n".join(out), n

    def _hints(self, now: float) -> list:
        """The thresholds' own "quietly getting worse", for the model to confirm or explain."""
        try:
            return [f"{self.a._name(r['ip'])} ({r['ip']}): {r['why']}" 
                    for r in self.a.state.degrading(now, paused=self.a._pause_intervals(now))]
        except Exception:
            return []

    def context(self, f: dict) -> str:
        lines = [f"TODAY: {time.strftime('%A %d/%m/%Y %H:%M')}",
                 "DAYS (columns, oldest first): " + " | ".join(f["labels"]), "",
                 "THE INTERNET, per day:", f["internet"], ""]
        if f["ran"]:
            lines += ["WHAT RAN ON THE MACHINES this week (the owner's updates, reboots, restarts):"]
            lines += [f"  {x}" for x in f["ran"]] + [""]
        if f["hints"]:
            lines += ["THE MONITOR'S OWN RULE flagged these as worse in the last 24 h than the week before "
                      "(confirm or explain; it compares one day only):"]
            lines += [f"  {x}" for x in f["hints"]] + [""]
        if f["paused"]:
            lines += ["Paused by the owner (no alerts, left out): " + ", ".join(f["paused"]), ""]
        if f.get("open"):
            lines += ["OPEN RIGHT NOW, already reported to the owner by the monitor (do not repeat these; "
                      "only say what the WEEK adds — e.g. that it was getting worse for days before):"]
            lines += [f"  {x}" for x in f["open"]] + [""]
        dis = [f"{k} — {v.get('note') or 'no reason given'}" for k, v in self.rec["dismissed"].items()]
        if dis:
            lines += ["DISMISSED BY THE OWNER (still report each one that still holds, with the SAME ip and "
                      "check — the monitor keeps it out of the news; leaving it out reads as gone):"]
            lines += [f"  {x}" for x in dis] + [""]
        lines += ["DEVICES:"] + f["rows"] + ["", "Return the JSON."]
        return "\n".join(lines)

    # --- the run ----------------------------------------------------------------------------
    async def run(self, reason: str = "scheduled") -> list:
        t0 = time.time()
        facts = await self.collect(t0)
        if not facts["rows"]:
            self.keep(None, "", "no samples yet — nothing to read")
            return []
        off = self.model_off()
        if off:
            self.keep(None, "", off)
            return []
        v = await self.ask(SYSTEM.format(checks="; ".join(f"{k} ({w})" for k, w in CHECKS.items())),
                           self.context(facts))
        if v is None or not isinstance(v.get("findings"), list):
            self.keep(None, "", self.model_off() or "the model gave no usable answer")
            return []
        raw = [f for f in v["findings"] if isinstance(f, dict)
               and str(f.get("check") or "").strip().lower() not in GONE]
        named = self.normalise(raw, facts)
        fs = [f for f in named if (f["severity"] in ("high", "warning") or f.get("daily")) and self.holds(f, facts)]
        # one that had a good night, or that the model left out this time, while the week still shows
        # it: kept, so it is not news again the next time
        have = {f["key"] for f in fs}
        kept = [f for f in self.rec["findings"] if f.get("daily") and f["key"] not in have
                and (facts["stats"].get(f["ip"]) or {}).get("still")]
        fs += [{**f, "evidence": DAILY_SAID + daily_words(facts["stats"][f["ip"]]["still"])} for f in kept]
        fs.sort(key=lambda f: (SEVERITIES.index(f["severity"]), f["key"]))
        # the model's sentence only when every finding it named stood; else the ones that did
        summary = (str(v.get("summary") or "") if len(fs) == len(named) == len(v["findings"]) and not kept
                   else " · ".join(f["title"] for f in fs[:3]))
        self.keep(fs, summary if fs else "", "")
        log.info("drift: %d device(s) read, %d finding(s) kept of %d named in %.0fs (%s)", len(facts["ips"]),
                 len(fs), len(v["findings"]), time.time() - t0, reason)
        return fs

    @staticmethod
    def holds(f: dict, facts: dict) -> bool:
        """Do the numbers say it? The device failing in the last two days — probes missed, times
        down, service checks failing — at least MISS_PCT / DOWNS / SVC and WORSE times its level
        at the start of the week (today is judged with last night: the last 24 hours, never the few hours
        since midnight); or, for "time_of_day", at the same hours every day. The internet: more main-link drops and blackouts in the last three
        days than in the four before. The model's reading of a week stays its own; whether there
        is anything to read is the numbers'."""
        if f["anchor"] == "wan":
            n = facts.get("internet_n") or []
            recent, prev = n[-3:], n[-7:-3]
            return (len(recent) == 3 and len(prev) == 4 and None not in recent + prev
                    and sum(recent) >= 3 and sum(recent) > sum(prev))
        st = (facts.get("stats") or {}).get(f["anchor"])
        if not st:
            return False

        def worse(vals, floor, total=False):
            recent = [x for x in vals[-2:] if x is not None]
            early = sorted(x for x in vals[:4] if x is not None)
            if not recent:
                return False
            if vals is st["miss"]:
                recent = [x for x in (vals[-2], st.get("last24")) if x is not None] or recent
            now = sum(recent) if total else max(recent)
            base = (early[len(early) // 2] if early else 0) * (2 if total else 1)
            return now >= floor and now >= WORSE * base
        if st.get("daily") and f["check"] == "time_of_day":
            return True
        return worse(st["miss"], MISS_PCT) or worse(st["down"], DOWNS, total=True) or worse(st["svc"], SVC)

    def news(self) -> list:
        """The "high" ones, and what fails at the same hours every day whatever its severity."""
        told = set(self.rec.get("told") or [])
        return [(f["key"], self.digest_line(f)) for f in self.open_findings()
                if (f["severity"] in self.DIGEST or f.get("daily")) and f["key"] not in told]

    def ips(self) -> set:
        """The devices the digest's thresholds need not repeat: the model has said it better."""
        return {f["ip"] for f in self.open_findings() if f.get("ip")}
