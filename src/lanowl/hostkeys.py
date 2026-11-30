"""A device's ssh host key that changed: said once, and replaced only on the owner's Accept.

ssh refuses a key that is not the one it knows, and rightly: that is what a man in the middle
looks like. It is also what a device does when a firmware update, a reset or a reinstall gives it
a new key. lanowl cannot tell the two apart; the owner can. So:

  - every login lanowl makes tells this module whether the device's key was refused
    (access.py for the logins with a password, hostlog.py for lanowl's own key);
  - at the first refusal of a key, the keys the device offers now are read WITHOUT logging in
    (ssh-keyscan) and put next to the ones lanowl knew, and the owner gets ONE message — none
    when an update of RouterOS that lanowl is running on that device says it in its result;
  - the dashboard lists it under Needs you, with an Accept: the owner reads the fingerprints
    and accepts; the keys are read again, and only when they are exactly the ones shown are
    they written in place of the old ones (lanowl's known_hosts files);
  - a login that goes through again with the key lanowl knows (the device came back as it was)
    takes the item away: the old key was the right one.

Nothing here sends a password to a key the owner has not accepted: ssh-keyscan stops before
any login. Record `hostkeys`: {"changed": {ip: item}, "accepted": [the last ACCEPTED_KEEP]}.
"""
from __future__ import annotations

import asyncio
import logging
import time
from typing import Optional

from . import access
from .report import _html, blabel

log = logging.getLogger("lanowl.hostkeys")

RECORD = "hostkeys"
ACCEPTED_KEEP = 50
RELOOK_S = 600            # keys that could not be read, read again on the next refusal after this
RETELL_S = 12 * 3600      # one device's key changes told at most once in this long (a device, or
                          # someone in the middle, showing a new key at every connection)
# an update lanowl runs that says a changed key in its own result (updates.py, _ros_package)
SAID_BY = ("routeros_upgrade",)


def _who_words(who) -> str:
    """'192.168.10.40, Chrome on Mac, login 3f2a1b' — which browser accepted it."""
    if not isinstance(who, dict):
        return ""
    return ", ".join(x for x in (str(who.get("addr") or ""), str(who.get("agent") or ""),
                                 f"login {who['browser']}" if who.get("browser") else "") if x)


def _keys(ks) -> str:
    return " · ".join(f"{k['type']} {k['fp']}" for k in ks or []) or "?"


class HostKeys:
    def __init__(self, a):
        self.a = a
        rec = a.state.load_record(RECORD) or {}
        self.changed = {str(k): v for k, v in (rec.get("changed") or {}).items() if isinstance(v, dict)}
        # when each device's change was last told (kept past the item: the next one waits RETELL_S)
        self.told = {str(k): float(v) for k, v in (rec.get("told") or {}).items()
                     if isinstance(v, (int, float))}
        self.accepted = [x for x in rec.get("accepted") or [] if isinstance(x, dict)][-ACCEPTED_KEEP:]
        self._tasks: set = set()
        self._busy: set = set()

    def _save(self):
        now = time.time()
        self.told = {k: v for k, v in self.told.items() if now - v < RETELL_S}
        self.a.state.save_record(RECORD, {"changed": self.changed, "accepted": self.accepted,
                                          "told": self.told})

    def _spawn(self, coro):
        try:
            t = asyncio.ensure_future(coro)
        except RuntimeError:            # no loop (a test calling heard() alone): nothing to run
            coro.close()
            return
        self._tasks.add(t)
        t.add_done_callback(self._tasks.discard)

    def _name(self, ip: str) -> str:
        d = self.a.inv.get(ip)
        return d.name if d is not None else ip

    # --- what every login tells ---------------------------------------------------------------
    def heard(self, ip: str, hk: Optional[dict], src: str = "access"):
        """A login's host key: `hk` = ssh's refusal of a key that changed, None = the login went
        through with the key lanowl knows. `src`: which of lanowl's ssh said it — "access" (the
        logins with a password, its own known_hosts) or "hostlog" (lanowl's key, the user's
        known_hosts); only a login of the same kind takes an item away, as each has its own file."""
        ip = str(ip)
        it = self.changed.get(ip)
        if hk is None:
            if it is not None and it.get("src", "access") == src:
                self.changed.pop(ip, None)
                self._save()
                log.info("hostkeys: %s logs in again with the key lanowl knows — nothing to accept", ip)
            return
        if it is not None and (not hk.get("fp") or hk["fp"] == it.get("fp")):
            # the same change, heard again: said once. Keys that could not be read are read
            # again, at most every RELOOK_S, so the Accept comes when the device answers
            if (it.get("why") or not it.get("new")) and time.time() - (it.get("looked") or 0) > RELOOK_S:
                self._spawn(self._look(ip))
            return
        now = time.time()
        self.changed[ip] = {"ts": now, "type": hk.get("type") or "", "fp": hk.get("fp") or "",
                            "said": hk.get("said") or "", "old": [], "new": [], "why": "",
                            "looked": 0, "told": 0, "by": "", "src": src}
        self._save()
        log.warning("hostkeys: %s's ssh host key changed (%s %s); lanowl does not log in to it "
                    "until the owner accepts the new key", ip, hk.get("type") or "?", hk.get("fp") or "?")
        self._spawn(self._look(ip, tell=True))

    def _said_by(self, ip: str) -> str:
        """The update lanowl is running on `ip` right now that says the change in its own result."""
        for p in getattr(getattr(self.a, "actions", None), "items", None) or []:
            if p.get("ip") == ip and p.get("action") in SAID_BY and p.get("status") == "running":
                return f"#{p['id']}"
        return ""

    async def _look(self, ip: str, tell: bool = False):
        """The keys lanowl knew and the ones the device offers now, read without logging in."""
        if ip in self._busy:
            return
        self._busy.add(ip)
        try:
            old = []
            for p in access.lanowl_known_hosts(self.a.cfg):
                for k in await asyncio.to_thread(access.known_fingerprints, p, ip):
                    if all(k["fp"] != o["fp"] for o in old):
                        old.append(k)
            keys, why = await access.keyscan(ip)
            it = self.changed.get(ip)
            if it is None:
                return
            fps = {k["fp"] for k in keys}
            if keys and it["fp"] and it["fp"] not in fps:
                why = (f"the device now offers other keys than the one ssh was shown "
                       f"({it['type']} {it['fp']})")
            it.update(old=old, new=keys, why="" if keys and not why else (why or "it offered no key"),
                      looked=time.time())
            if tell and not it.get("told"):
                it["by"] = self._said_by(ip)
                if not it["by"] and time.time() - self.told.get(ip, 0) >= RETELL_S:
                    self.a._emit_telegram("critical", self.text(ip), event={"category": "security"})
                    self.told[ip] = time.time()
                it["told"] = time.time()
            self._save()
        except Exception:
            log.exception("hostkeys: reading %s's keys failed", ip)
        finally:
            self._busy.discard(ip)

    def text(self, ip: str) -> str:
        """The one message about a key that changed."""
        it = self.changed.get(ip) or {}
        now = (_keys(it.get("new")) if it.get("new") else
               f"{it.get('type')} {it.get('fp')}" if it.get("fp") else "not read")
        lines = [f"🔑 <b>SSH HOST KEY CHANGED</b> — {blabel(self._name(ip), ip)}",
                 "Its ssh key is not the one lanowl knows, so lanowl stopped logging in to it: no "
                 "reads, backups or updates until you accept the new key.",
                 f"Was: {_html(_keys(it.get('old')) if it.get('old') else 'not on file')}",
                 f"Now: {_html(now)}"]
        if it.get("why"):
            lines.append(f"Not acceptable as it is: {_html(it['why'])}")
        lines.append(f"ssh said: “{_html(it.get('said') or access._HK_VERDICT)}”")
        return ("\n".join(lines) + "\n\n<i>A firmware update or a reset gives a device a new key. If "
                "nothing like that happened to it, someone may be in the middle: do not accept it.</i>"
                "\n→ Accept it on the dashboard, under Needs you.")

    # --- what others read ---------------------------------------------------------------------
    def get(self, ip: str) -> Optional[dict]:
        return self.changed.get(str(ip))

    def words(self, ip: str) -> str:
        """One line for an action's result: the key that changed and what to do."""
        it = self.changed.get(str(ip))
        if it is None:
            return ""
        now = _keys(it.get("new")) if it.get("new") else f"{it.get('type')} {it.get('fp')}".strip()
        return (f"lanowl can no longer log in to it: its ssh host key changed (now {now or '?'}) — "
                "accept the new key on the dashboard, under Needs you")

    def view(self) -> list:
        """The dashboard's Needs you items: one per device whose key changed, still in the inventory."""
        out = []
        for ip, it in sorted(self.changed.items(), key=lambda kv: kv[1].get("ts") or 0):
            if self.a.inv.get(ip) is None:
                continue
            new = [{"type": k["type"], "fp": k["fp"]} for k in it.get("new") or []]
            out.append({"ip": ip, "name": self._name(ip), "ts": it.get("ts"), "type": it.get("type"),
                        "fp": it.get("fp"), "said": it.get("said"), "old": it.get("old") or [],
                        "new": new, "why": it.get("why") or ("" if it.get("looked") else "still reading its keys"),
                        "can": bool(new) and not it.get("why"), "by": it.get("by") or ""})
        return out

    # --- the owner's Accept ---------------------------------------------------------------------
    async def accept(self, ip: str, fps, who=None) -> dict:
        """The dashboard's Accept, with the fingerprints the page showed. The keys are read again;
        exactly those, and the key ssh was shown among them, or nothing is written."""
        ip = str(ip or "")
        it = self.changed.get(ip)
        if it is None or self.a.inv.get(ip) is None:
            return {"ok": False, "error": "no changed key is waiting for that device"}
        if ip in self._busy:
            return {"ok": False, "error": "its keys are being read right now — try again in a moment"}
        shown = sorted({k["fp"] for k in it.get("new") or []})
        asked = sorted({str(x) for x in fps or []}) if isinstance(fps, list) else []
        if not shown or it.get("why"):
            return {"ok": False, "error": it.get("why") or "its keys could not be read"}
        if asked != shown:
            return {"ok": False, "error": "those are not the keys waiting for it — reload the page"}
        self._busy.add(ip)
        try:
            keys, why = await access.keyscan(ip)
            if not keys:
                # not answering right now: nothing written, and the Accept stays for later
                return {"ok": False, "error": f"its keys could not be read just now ({why or 'no answer'}) "
                                              "— nothing was written; try again in a moment"}
            now = sorted({k["fp"] for k in keys})
            if now != shown or (it.get("fp") and it["fp"] not in now):
                it.update(new=keys, why="", looked=time.time())
                if it.get("fp") and it["fp"] not in now:
                    it["why"] = (f"the device now offers other keys than the one ssh was shown "
                                 f"({it['type']} {it['fp']})")
                self._save()
                return {"ok": False, "error": "the device offers other keys now than the ones you saw "
                                              "— look at them again"}
            try:
                files = await asyncio.to_thread(access.replace_hostkey, access.lanowl_known_hosts(self.a.cfg),
                                                ip, [k["line"] for k in keys])
            except (OSError, ValueError) as e:
                log.warning("hostkeys: %s's new key was not written: %s", ip, e)
                return {"ok": False, "error": f"the key could not be written: {e}"}
        finally:
            self._busy.discard(ip)
        name = self._name(ip)
        rec = {"ip": ip, "name": name, "ts": time.time(), "seen": it.get("ts"), "who": who or {},
               "old": it.get("old") or [], "new": [{"type": k["type"], "fp": k["fp"]} for k in keys]}
        self.accepted = (self.accepted + [rec])[-ACCEPTED_KEEP:]
        self.changed.pop(ip, None)
        self.told.pop(ip, None)          # a next change of this device is news again
        self._save()
        src = _who_words(who)
        log.warning("hostkeys: %s's new ssh host key ACCEPTED on the dashboard (%s): %s; written to %s",
                    ip, src or "?", _keys(rec["new"]), ", ".join(files))
        self.a._emit_telegram("digest", (
            f"🔑 <b>New ssh host key accepted on the dashboard</b> — {blabel(name, ip)}"
            + (f"\n<i>from {_html(src)}</i>" if src else "")
            + f"\n\nNow: {_html(_keys(rec['new']))}\nWas: {_html(_keys(rec['old']) if rec['old'] else 'not on file')}"
            + "\nlanowl logs in to it again from its next read."), event={"category": "security"})
        return {"ok": True}
