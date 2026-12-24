"""Devices that went off in the same minute: one event, one message, one word when it is over.

A power cut, an access point or a switch takes out gear that shares nothing in the inventory: a
plug, a camera, a TV. Each is a small incident of its own, so the digest lists them up to an hour
later, one by one, and the owl looks for a fault in each. What the code can see at once is that
they stopped answering together while the router went on answering: that is told straight away.

Pure logic, no I/O: main feeds it each sweep and sends what it returns. The alert gate
(alerts.py) still owns every device's own incident; this only decides which of them are one
event. Said only when it is sure of its facts:

  - at least MIN_DEVICES devices of at least MIN_GROUPS groups, on one site, each seen answering
    shortly before, all gone within WINDOW_S;
  - the site's router answered all along. With it gone too, the observer check, `depends_on` or
    the internet's own alert has the better explanation;
  - lanowl was not restarting anything on that site.
"""
from __future__ import annotations

import logging
import math
import re
from dataclasses import asdict, dataclass, field, fields
from typing import Callable, Optional

log = logging.getLogger("lanowl.together")

MIN_DEVICES = 4
MIN_GROUPS = 3
WINDOW_S = 60.0         # "the same minute": first misses this close are one drop
SEEN_S = 300.0          # each device answered this shortly before: not one that was off all along
ROUTER_S = 120.0        # the router (and lanowl's own reboots) quiet for this long before the drop
PARTIAL_S = 600.0       # most are back for good: the last ones are waited for this much longer
RESUME_GRACE_S = 300.0  # after a restart, what looks back for a sweep or two never came back
KEEP_S = 6 * 3600.0     # an event that is over is still told to the owl for this long


@dataclass
class Member:
    key: str                # the gate's key of its incident
    ip: str
    name: str
    group: str
    severity: str
    told: bool = True       # named in the message (one that went off a moment later is not)
    owed: bool = True       # said to be off, by the message or by its own alert: a word is due when it is back
    clear: float = 0.0      # since when it answers again; 0 while it is off


@dataclass
class Event:
    site: str
    at: float                                       # the first of them stopped answering
    members: list = field(default_factory=list)
    rounds: list = field(default_factory=list)      # [[off, back or 0], ...]
    also: list = field(default_factory=list)        # keys of what the message said with them (a group's majority)
    most_back: float = 0.0      # this round: since when less than half of them are off
    waiting: float = 0.0        # since when most are back for good, the last ones waited for
    restarts: dict = field(default_factory=dict)    # ip -> boot time (0: not known)
    over: float = 0.0

    def member(self, ip: str) -> Optional[Member]:
        return next((m for m in self.members if m.ip == ip), None)

    @property
    def told(self) -> list:
        return [m for m in self.members if m.told]


def _need(n: int) -> int:
    """How many of `n` off at once are the event again, not one of them flapping."""
    return max(2, math.ceil(n / 2))


class Together:
    def __init__(self):
        self.open: list = []
        self.past: list = []
        self._up: dict = {}             # ip -> when it last answered
        self._unsure: dict = {}         # site -> when its router missed, or lanowl restarted something there
        self._resumed_at = 0.0

    # --- each sweep ------------------------------------------------------------------------
    def saw(self, devices: list, now: float, router_of: Callable, site_of: Callable, held: Callable):
        """What answered in this sweep. `held(ip)`: lanowl is restarting it."""
        for d in devices:
            if d.up:
                self._up[d.ip] = now
            if held(d.ip) or (not d.up and d.ip == router_of(site_of(d.ip))):
                self._unsure[site_of(d.ip)] = now
        known = {d.ip for d in devices}
        self._up = {ip: t for ip, t in self._up.items() if ip in known}

    def form(self, issues: dict, fresh: set, now: float, site_of: Callable, router_of: Callable,
             announced: set = frozenset()) -> list:
        """New events among the open `down` issues ({key: issue}); `fresh`: the keys the gate
        announces in this sweep, one of which each event needs; `announced`: all it has told as off
        and not yet as back. A device that went off with an
        event already told joins it unsaid: its own way (page or digest) still tells it."""
        for m in (m for e in self.open for m in e.members):
            m.owed = m.owed or m.key in announced
        taken = {m.key for e in self.open for m in e.members}
        free: dict = {}
        for k, i in issues.items():
            since, ip = float(i.get("since") or 0), str(i.get("ip") or "")
            if i.get("kind") != "down" or not since or k in taken:
                continue
            if not 0 <= since - self._up.get(ip, 0.0) <= SEEN_S:
                continue
            site = site_of(ip)
            e = next((e for e in self.open if e.site == site and e.rounds
                      and abs(since - e.rounds[-1][0]) <= WINDOW_S), None)
            if e is not None:
                e.members.append(self._member(k, i, told=False))
                e.members[-1].owed = k in announced
            else:
                free.setdefault(site, []).append((since, k, i))
        out = []
        for site, rows in free.items():
            e = self._cluster(site, sorted(rows, key=lambda r: r[0]), fresh, now, router_of(site))
            if e is not None:
                self.open.append(e)
                out.append(e)
        return out

    @staticmethod
    def _member(key: str, issue: dict, told: bool = True) -> Member:
        return Member(key, str(issue.get("ip") or ""), str(issue.get("device") or ""),
                      str(issue.get("group") or ""), str(issue.get("severity") or "info"), told, told)

    def _cluster(self, site: str, rows: list, fresh: set, now: float, router: str) -> Optional[Event]:
        best: list = []
        for since, _, _ in rows:
            near = [r for r in rows if since <= r[0] <= since + WINDOW_S]
            if len(near) > len(best) and any(k in fresh for _, k, _ in near):
                best = near
        if len(best) < MIN_DEVICES or len({i.get("group") for _, _, i in best}) < MIN_GROUPS:
            return None
        at = best[0][0]
        if self._unsure.get(site, 0.0) >= at - ROUTER_S:
            return None
        # The router must have been seen answering in this very drop. Nothing to ask (no router
        # configured, or not in the inventory): on another site that could be the way there
        if not router or now - self._up.get(router, 0.0) > SEEN_S:
            return None
        return Event(site, at, [self._member(k, i) for _, k, i in best], [[at, 0.0]])

    def step(self, current: dict, now: float, confirm_s: float) -> tuple:
        """(events that are over, [ips back since this sweep], [(key, boot time or None) let go]).
        `current`: the gate's open issues by key. Over = every device has answered for `confirm_s` in a row, or most have
        and the others were waited for PARTIAL_S more. Let go = back for as long while most stay off:
        its own recovery is told, it does not wait for hours for theirs."""
        over, back, loose = [], [], []
        for e in self.open:
            off = 0
            for m in e.members:
                if m.key in current:
                    m.clear, off = 0.0, off + 1
                elif not m.clear:
                    m.clear = now
                    back.append(m.ip)
            self._rounds(e, current, off, now)
            if self._is_over(e, now, confirm_s):
                e.over = now
                over.append(e)
            elif not e.waiting:
                gone = [m for m in e.members if m.clear and now - m.clear >= confirm_s + PARTIAL_S]
                loose += [(m.key, e.restarts.get(m.ip)) for m in gone if m.owed or m.ip in e.restarts]
                e.members = [m for m in e.members if m not in gone]
        self.open = [e for e in self.open if not e.over and e.members]
        self.past = [e for e in self.past + over if now - e.over < KEEP_S]
        return over, back, loose

    def _resuming(self, t: float) -> bool:
        return bool(self._resumed_at) and self._resumed_at <= t < self._resumed_at + RESUME_GRACE_S

    def _rounds(self, e: Event, current: dict, off: int, now: float):
        r, many = e.rounds[-1], off >= _need(len(e.members))
        ended = r[1] or e.most_back
        if many and ended:
            if self._resuming(ended):
                r[1] = 0.0
            else:
                r[1] = ended
                since = [float(current[m.key].get("since") or now) for m in e.members if m.key in current]
                e.rounds.append([max(ended, min(since)), 0.0])
            e.most_back = 0.0
        elif not many and not r[1]:
            e.most_back = e.most_back or now
            if not off:
                r[1], e.most_back = max(m.clear for m in e.members), 0.0

    def _is_over(self, e: Event, now: float, confirm_s: float) -> bool:
        sure = [m for m in e.members if m.clear and now - m.clear >= confirm_s]
        if len(sure) == len(e.members):
            return True
        if len(sure) * 2 < len(e.members):
            e.waiting = 0.0
            return False
        e.waiting = e.waiting or now
        return now - e.waiting >= PARTIAL_S

    # --- the owner's changes ---------------------------------------------------------------
    def forget(self, keys):
        """Devices paused, removed, or restarted by lanowl: no longer part of an event."""
        keys = set(keys)
        for e in self.open:
            e.members = [m for m in e.members if m.key not in keys]
        self.open = [e for e in self.open if e.members]

    def rekey(self, fn: Callable):
        for e in self.open + self.past:
            e.also = [fn(k) for k in e.also]
        for m in (m for e in self.open + self.past for m in e.members):
            k = fn(m.key)
            if k != m.key:
                m.key, m.name = k, k.split(":", 3)[-1]

    # --- what others ask ---------------------------------------------------------------------
    def of(self, ip: str) -> Optional[Event]:
        return next((e for e in self.open if e.member(ip)), None)

    def of_key(self, key: str) -> Optional[Event]:
        return next((e for e in self.open for m in e.members if m.key == key), None)

    def tells(self, key: str) -> bool:
        """The message about an open event named this incident: no digest has to."""
        return any(key in e.also or any(m.told and m.key == key for m in e.members) for e in self.open)

    def covers(self, key: str, clear_since: float) -> bool:
        """This incident's recovery is told by its event's: one still open, or one already told
        over when it had come back (a gate confirms the last ones after the message). A group's
        majority only once most of the event is back: nothing else would let it go."""
        def has(e):
            return any(m.key == key for m in e.members)
        return (any(has(e) or (key in e.also and (e.most_back or e.rounds[-1][1])) for e in self.open)
                or any((has(e) or key in e.also) and 0 < clear_since <= e.over for e in self.past))

    def restarted(self, ip: str, boot: float, now: float) -> bool:
        """A device of an open event started again (devwatch.py read it): the message that says
        they are back names it. False when it is none of this event's: a boot before it, or one after
        the device was back (`boot` 0, not known: one read long after)."""
        e = self.of(ip)
        if e is None or (boot and boot < e.at - WINDOW_S):
            return False
        back = e.member(ip).clear
        if back and (boot > back + WINDOW_S or (not boot and now > back + PARTIAL_S)):
            return False
        e.restarts[ip] = boot
        return True

    def recent(self) -> list:
        return self.past + self.open

    # --- across restarts ---------------------------------------------------------------------
    def dump(self) -> dict:
        return {"open": [asdict(e) for e in self.open], "past": [asdict(e) for e in self.past]}

    def restore(self, data: Optional[dict], now: float):
        self._resumed_at = now
        for name in ("open", "past"):
            rows = (data or {}).get(name) if isinstance(data, dict) else None
            out = []
            for raw in rows if isinstance(rows, list) else []:
                try:
                    e = Event(**{k: v for k, v in raw.items() if k in _EVENT})
                    e.members = [Member(**{k: v for k, v in m.items() if k in _MEMBER}) for m in e.members]
                    if e.members and e.rounds:
                        out.append(e)
                except (TypeError, AttributeError):
                    log.warning("dropping an unreadable event from the saved record")
            setattr(self, name, out)


_EVENT = {f.name for f in fields(Event)}
_MEMBER = {f.name for f in fields(Member)}


# --- the owl's words -------------------------------------------------------------------------------
# a cause that says others went with it, or names what they share...
_SHARED = re.compile(r"\btogether\b|\bwith (?:the )?(?:\w+ ){0,2}others?\b|\bpower (?:cut|blip|loss|outage|failure|dip)"
                     r"|\bblackout\b|\baccess point\b|\bAP\b|\bswitch\b", re.I)
# ...and one that denies it all the same ("specific to it: the others being up rules that out")
_ALONE = re.compile(r"\brul\w+ out\b|\bspecific to\b|\bonly this\b|\bthis (?:device|camera|plug) (?:alone|only)\b", re.I)


# ...or finds it in the device itself, for no more than its silence. Anything else (a login, a disk) is
# a finding of its own
_ITS_OWN = re.compile(r"\bjust off\b|\bpower|\bwi-?fi\b|\bsignal\b|\bunplugged\b|\b(?:switched|turned|powered) off\b"
                      r"|\basleep\b|\bsleep|\boffline\b|\bunreachable\b|\bnot (?:answering|responding)\b|\bcable\b", re.I)
_FINDING = re.compile(r"\blog ?ins?\b|\blogged in\b|\bpasswords?\b|\bbrute|\bssh\b|\battack|\bintru|\bunauthori[sz]ed\b"
                      r"|\bdisk\b|\bstorage\b|\bfilesystem\b|\bmemory\b|\btemperature\b|\bupdate|\bupgrade", re.I)


def shared_cause(text: str) -> bool:
    return bool(_SHARED.search(text)) and not _ALONE.search(text)


def own_silence(text: str) -> bool:
    """The model explains the device's silence by the device alone, or not at all: nothing in its
    words is worth more than the code's own count of who went with it."""
    if _FINDING.search(text):
        return False
    return not text.strip() or not says_cause(text) or bool(_ALONE.search(text) or _ITS_OWN.search(text))


# "unknown", in the words the model has for it: not a cause
_NO_CAUSE = re.compile(r"\bunknown\b|\bunclear\b|\bundetermined\b|\bno (?:known |clear |obvious )?cause\b"
                       r"|\bnot (?:known|established|determined|clear)\b|\b(?:could|can) ?(?:not|n't)\b|\bcannot\b", re.I)


def says_cause(text) -> bool:
    """The model named a cause, not that it has none."""
    return isinstance(text, str) and bool(text.strip()) and not _NO_CAUSE.search(text)
