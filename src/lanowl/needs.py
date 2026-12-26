"""What the owner dismissed from Now's "Needs you": off that list, and nothing else.

Accept (updates.py, exposure.py) decides a finding everywhere and Handled closes a security event;
a dismissal only clears the card. The finding stays open in its own place, its alerts, the digest
and the owl do not know of it, and the card comes back when there is something new to say: what it
stood for grew (a package, a version, a vulnerability, a wider door), or it got worse, or a
security event happened again on another day. Kept across restarts, the same on every browser.

A key names one thing a card stands for (a card may stand for several):
  f:<finding key>       the update check's or the security review's finding
  s:<id>                a security event the logs showed
  d:<site>:<mac>        a device new on a site's network
What waits for a decision only the owner can take there (an approval, a changed ssh host key) and
a failed check of lanowl's own isolation have no key: they stay until settled."""
from __future__ import annotations

import logging
import time
from typing import Optional

from .exposure import KEY

log = logging.getLogger("lanowl.needs")

RECORD = "needs_dismissed"
KEEP = 500                   # more than any house shows; the oldest go first
ONE_CARD = 300               # things one card may stand for
GONE_S = 3 * 86400           # the review may leave a finding out once, a scan miss a port: only one
                             # gone this long is forgotten, and would be new if it came back
_LEVELS = ("info", "warning", "high", "critical")


def _upto(sev) -> set:
    """A severity as what it includes: a worse one holds something new, a milder one does not."""
    sev = str(sev or "").lower()
    return {f"sev:{x}" for x in _LEVELS[:_LEVELS.index(sev) + 1 if sev in _LEVELS else 1]}


class Needs:
    def __init__(self, a):
        self.a = a
        rec = a.state.load_record(RECORD)
        items = rec.get("items") if isinstance(rec, dict) else None
        self.items = {str(k): {**v, "fp": [str(x) for x in v.get("fp") or []]}
                      for k, v in (items if isinstance(items, dict) else {}).items()
                      if isinstance(v, dict) and isinstance(v.get("fp") or [], list)
                      and isinstance(v.get("ts"), (int, float))}

    def _save(self):
        self.a.state.save_record(RECORD, {"items": self.items})

    # --- what there is now ------------------------------------------------------------------
    def _now(self) -> dict:
        """{key: what it says now} of every finding and open security event."""
        out = {}
        for f in self.a.updates.findings():
            out["f:" + f["key"]] = {str(x) for x in f.get("fp") or []} | ({"page"} if f.get("page") else set())
        for f in self.a.exposure.rec["findings"]:
            out["f:" + f["key"]] = _upto(f.get("severity"))
        for x in self.a.seclog.view()["open"]:
            day = time.strftime("%Y-%m-%d", time.localtime(x.get("last") or x["ts"]))
            out["s:" + str(x["id"])] = _upto(x.get("sev")) | {"day:" + day}
        return out

    def _new_device(self, key: str) -> bool:
        """Is d:<site>:<mac> still a new device there?"""
        site, _, mac = key[2:].partition(":")
        return bool((self.a.sites.info(site, [mac]).get(mac.lower()) or {}).get("new"))

    def _door(self, key: str) -> Optional[dict]:
        """What a finding about a way in stands for (exposure.py's print of that door)."""
        m = KEY.match(key[2:])
        x = self.a.exposure
        return x._door_print(m.group(1)) if m and m.group(2) in x.DOOR_CHECKS else None

    # --- the owner --------------------------------------------------------------------------
    def view(self) -> list:
        return sorted(self.items)

    def dismiss(self, keys) -> dict:
        now, cur, done = time.time(), self._now(), {}
        for k in dict.fromkeys(str(x) for x in keys[:ONE_CARD]):
            if k in cur:
                door = self._door(k)
                done[k] = {"ts": now, "fp": sorted(cur[k]), **({"print": door} if door is not None else {})}
            elif k.startswith("d:") and self._new_device(k):
                done[k] = {"ts": now, "fp": []}
        if not done:
            return {"ok": False, "error": "that is not there any more"}
        self.items.update(done)
        for k in sorted(self.items, key=lambda k: self.items[k]["ts"])[:-KEEP]:
            del self.items[k]
        self._save()
        log.info("needs you: dismissed by the owner: %s", ", ".join(done)[:300])
        return {"ok": True, "keys": sorted(done)}

    def restore(self, keys) -> dict:
        back = [k for k in dict.fromkeys(str(x) for x in keys) if self.items.pop(k, None) is not None]
        if back:
            self._save()
            log.info("needs you: put back by the owner: %s", ", ".join(back)[:300])
        return {"ok": True, "keys": back}

    # --- something new ----------------------------------------------------------------------
    def _news(self, key: str, d: dict, says: set) -> str:
        """What is there now that was not when it was dismissed ("" = nothing)."""
        new = sorted(says - set(d["fp"]))
        if new:
            return ", ".join(new)
        was, door = d.get("print"), self._door(key)
        if isinstance(was, dict) and door is not None:
            wider = self.a.exposure._door_changes(was, door)
            if wider:
                return "; ".join(wider)
            d["print"] = self.a.exposure._door_merge(was, door)
        return ""

    def _gone(self, key: str, d: dict, now: float) -> bool:
        """Not there now: gone for good, or only not read, or left out this once?"""
        if key.startswith("s:"):
            return True
        k = key[2:]
        if k.startswith(("exp:", "port:")):
            return now - d.setdefault("gone", now) > GONE_S
        return not self.a.updates._unsure(k)

    def look(self, now: Optional[float] = None):
        """Every sweep: a card with something new to say is back, one whose matter is over is
        forgotten (it would be new if it came back)."""
        if not self.items:
            return
        now, cur = now or time.time(), self._now()
        for k, d in list(self.items.items()):
            if k.startswith("d:"):
                if not self._new_device(k):
                    del self.items[k]
            elif k not in cur:
                if self._gone(k, d, now):
                    del self.items[k]
            else:
                d.pop("gone", None)
                why = self._news(k, d, cur[k])
                if why:
                    del self.items[k]
                    log.info("needs you: %s is back — something new: %s", k, why[:200])
        self._save()
