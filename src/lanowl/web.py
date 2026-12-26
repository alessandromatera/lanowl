"""lanowl's own dashboard, served from lanowl itself.

The process that knows the answers draws the page. `GET /` is one self-contained HTML
file (no CDN, no fonts from the internet — it has to work precisely when the internet is
down), which polls `GET /api/state`: the live report, the WAN watcher, the host logs, the
last model assessment with its diagnosis, the logbook and what Telegram was told. Four
things can be done from it: Check now, Ask — a conversation with the model, streamed and
stoppable (conversations.py, `GET /api/chat`) — pausing the monitoring of a
device switched off on purpose (pause.py), answering what the model proposes
(actions.py): Reject freely, Approve after a confirm that says what runs — and reading
and editing the model's memory (memory.py, More).

What cannot live here is the watchdog that notices lanowl itself dying: that one has to run
on another machine, reading the retained heartbeat.

Safety, for a page on the LAN:
  - it is closed until you log in (login.py): one password, from config.yaml's
    `web.password_hash` or /password on Telegram, and each browser remembered for 30 days.
    Logged out, every address answers with the login page and every /api call with 401,
    except the login itself and the home-screen icon and manifest. `web.login: false`
    opens it, for a page that sits behind a login of its own;
  - it can only READ, plus start an audit or a question — the same model, the same
    read-only tools and whitelist as Telegram — and pause or resume a device, which is the
    one thing it changes: every pause and resume made here is also said on Telegram, so
    nobody on the LAN can quietly stop the monitor watching the alarm; and the model's memory,
    which changes what the model knows (and so how it reads a log), never what is watched;
  - approving a proposed action is a second step on the page: a sheet that names what runs,
    where, and the risk, so a stray tap cannot approve anything;
  - POSTs must be JSON, so a web page elsewhere cannot fire them with a plain form
    (a cross-origin JSON POST needs a CORS preflight this server never grants);
  - the Host header must be an IP address (or a name in `web.allowed_hosts`), which is
    what defeats DNS rebinding — a hostile page cannot borrow a name that points here.
"""
from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import os
import sqlite3
import time
from typing import Optional

from . import timeline, wanexplain
from .conversations import Conversations
from .discovery import held
from .login import COOKIE, SESSION_S, verify
from .model import Device, model_name, num, router_host, scan_state, wan_links
from .report import label, match_diagnosis
from .reviews import times
from .settingsweb import SettingsRoutes
from .sinks import _as_list

log = logging.getLogger("lanowl.web")

try:
    from aiohttp import web  # type: ignore
except Exception:  # pragma: no cover
    web = None

_HERE = os.path.dirname(os.path.abspath(__file__))
INDEX = os.path.join(_HERE, "web", "index.html")
LOGIN = os.path.join(_HERE, "web", "login.html")
LLM_FRESH_S = 90 * 60      # an assessment older than this is shown, but as stale
# What the page may load besides itself: the home-screen icon and manifest, so that "Add to
# Home Screen" on a phone gives an app, not a screenshot. Named one by one — never a
# directory listing, never a path from the request.
STATIC = {"/manifest.webmanifest": ("manifest.webmanifest", "application/manifest+json"),
          "/icon.svg": ("icon.svg", "image/svg+xml"),
          "/apple-touch-icon.png": ("apple-touch-icon.png", "image/png")}
# What a browser that is not logged in may reach: the login itself, the home-screen icon, and
# the first-run setup's claim (the setup code and the first password; only while there is none).
OPEN = set(STATIC) | {"/api/login", "/api/setup/claim"}
# every address, and the method that answers it (Settings has its own: settingsweb.py)
GETS = {"/": "index", "/api/state": "api_state", "/api/device": "api_device", "/api/history": "api_history",
        "/api/timeline": "api_timeline", "/api/wan_event": "api_wan_event", "/api/stream": "api_stream",
        "/api/seen": "api_seen", "/api/chat": "api_chat", "/api/login": "api_login_state"}
GETS.update(dict.fromkeys(STATIC, "static"))
POSTS = {"/api/login": "api_login", "/api/logout": "api_logout", "/api/check": "api_check", "/api/ask": "api_ask",
         "/api/ask/stop": "api_ask_stop", "/api/ask/retry": "api_ask_retry", "/api/chat/delete": "api_chat_delete",
         "/api/pause": "api_pause", "/api/model": "api_model", "/api/action": "api_action", "/api/reboot": "api_reboot",
         "/api/upgrade": "api_reboot", "/api/updates": "api_updates", "/api/backups": "api_backups",
         "/api/sites": "api_sites", "/api/security": "api_security", "/api/hostkey": "api_hostkey",
         "/api/memory": "api_memory", "/api/rename": "api_rename", "/api/ports": "api_ports",
         "/api/routine": "api_routine", "/api/reviews": "api_reviews", "/api/fix": "api_fix",
         "/api/scorecard": "api_scorecard", "/api/needs": "api_needs"}


_broken: dict = {}               # a feature's view that raised -> when it was last logged


def _view(name: str, fn, none):
    """A feature's part of the page; `none` when it breaks (an odd record of its own): the rest of
    the page is still there. Written to the log once an hour."""
    try:
        return fn()
    except Exception:
        if time.time() - _broken.get(name, 0.0) > 3600:
            _broken[name] = time.time()
            log.exception("dashboard: %s could not be shown", name)
        return none


def _about(a) -> dict:
    cad = a.cfg.get("cadence") or {}
    return {"model": model_name(a.cfg), "llm_mode": cad.get("llm_mode", "interval"),
            "llm_every_s": cad.get("llm_interval_s", 3600), "llm_times": times(cad.get("llm_times")),
            "llm_incident": bool(cad.get("llm_on_incident", True))}


def _llm_state(a, now: float) -> tuple:
    """(the owl's last assessment as the page shows it, its issues when they are still fresh)"""
    llm_rep = a._last_llm_report or {}
    llm = llm_rep.get("llm") if llm_rep else None
    llm_at = getattr(a, "_last_llm_at", 0.0) or 0.0
    # a scheduled audit that found nothing changed (main._audit_unchanged) is a look at the
    # network too: the words still stand, and are as fresh as that look
    unchanged = getattr(a, "_audit_skipped_at", 0.0) or 0.0
    unchanged = unchanged if unchanged > llm_at else 0.0
    fresh = bool(llm) and (now - max(llm_at, unchanged)) <= LLM_FRESH_S
    audit = a._audit_task
    auditing = audit is not None and not audit.done()
    # asked but not started yet: the loop sweeps first. Older than 5 min = the loop is stuck,
    # and a spinner forever would hide that
    asked = bool(a._check_asked) and now - a._check_asked < 300
    return {"health": llm_rep.get("overall_health") if llm else None,
            "summary": (llm or {}).get("summary"), "at": llm_at or None,
            "unchanged_at": unchanged or None, "fresh": fresh,
            "running": auditing or asked, "queued": asked and not auditing,
            "busy": bool(a._llm_busy)}, list((llm or {}).get("issues") or []) if fresh else []


def state_payload(a, now: float = 0.0) -> dict:
    """Everything the page draws, from what lanowl already holds in memory."""
    now = now or time.time()
    rep = dict(a._last_report or {})
    llm, llm_issues = _llm_state(a, now)
    issues, llm["also"] = _diagnosed(rep.get("issues") or [], llm_issues)
    st = _stories(a, now)            # before the WAN's moments: those say which are lanowl's own gaps

    # The WAN's own history (events start ts, value seconds). The page is told when the
    # record begins and draws the time before it as "no record", not as a clean line.
    # One per moment (wanexplain.merge); the last few with the code's reading of where it
    # broke, for the Internet card's list.
    wan_events, events_since = wan_moments(a, now)
    worse_at, worse = getattr(a, "_trends_shown", None) or (0, [])
    return {
        "now": now,
        "sweep": {"ts": rep.get("ts"), "sweeps": a._sweeps, "started": a._started},
        "about": _about(a),
        "health": rep.get("overall_health"), "counts": rep.get("counts") or {},
        "summary": rep.get("summary"),
        "wan": {"state": rep.get("wan_state"), "ok": rep.get("wan_ok"),
                "path": rep.get("wan_path") or {}, "watch": rep.get("wan_watch") or {},
                "events": wan_events,
                "events_since": events_since,
                "links": wan_links(a.cfg)},
        "issues": issues,
        "llm": llm,
        # each device with its site (sites.py), and the sites themselves; a router that could
        # be a site of its own says so (its page offers "Make it a site")
        "devices": [{**x, "site": a.sites.of(x.get("ip")), **_listed(a, x.get("ip")), **_inv_ip(a, x.get("ip")),
                     **({"can_site": True} if a.sites.offer(x.get("ip")) else {})}
                    for x in rep.get("devices") or []],
        "sites": a.sites.view(rep)["sites"],
        "paused": rep.get("paused") or [],
        "pause": {"self_ip": a._self_ip},
        "model_switch": a.model_view(),
        "services": rep.get("services") or [],
        "shadowed": rep.get("shadowed") or {},
        "host_logs": rep.get("host_logs") or {},
        # the log checks of 48 hours from the state DB, as the Timeline reads them: the
        # watchers' own lists start empty after a restart and keep 30 (10-08)
        "findings": log_checks(a, now, 48),
        "router_ip": router_host(a.cfg),
        "discovery": {k: v for k, v in (a._discovery or {}).items()
                      if k in ("unknown", "unknown_count", "ignored", "new", "recent_new", "moved", "ts")},
        "logbook": (a._logbook_cache or {}).get("entries", [])[:200],
        "sent": list(reversed(a._sent_log[-60:])),
        "weekly_last": a._weekly_last or None,
        # what the model may do and did, the updates, the reviews, the backups...
        **{name: _view(name, getattr(a, name).view, {}) for name in (
            "memory", "shell", "shell_audit", "updates", "exposure", "backups", "drift", "configwatch",
            "fixes", "scorecard")},
        "actions": _view("actions", lambda: a.actions.view(now), {}),
        # ...what the logs showed about access, until the owner marks it handled (seclog.py), and a
        # device whose ssh host key changed, waiting for the owner's Accept (hostkeys.py)
        "seclog": _view("seclog", lambda: a.seclog.view(now), {}),
        "hostkeys": _view("hostkeys", a.hostkeys.view, []) if getattr(a, "hostkeys", None) is not None else [],
        # what the owner dismissed from Needs you (needs.py): the keys of what a card stands for
        "needs_off": _view("needs", a.needs.view, []) if getattr(a, "needs", None) is not None else [],
        # saved in Settings and not running yet: the dot on the gear
        "settings": {"pending": bool(a.settings.pending()) if getattr(a, "settings", None) else False},
        "login": a.login.view() if getattr(a, "login", None) is not None else {"on": False},
        "stories": st if isinstance(st, dict) else {},
        # Now's owl card: what is quietly getting worse (the digest's list), and its last changes of mind
        "trends": {"ts": worse_at, "items": worse,
                   # gear dark on schedule: its "getting worse" is the schedule, the owl's too
                   "asleep": [d.ip for d in a.inv.devices if d.attrs.get("expect_offline")]},
        "owl_history": owl_history(a, now),
    }


def _diagnosed(issues: list, llm_issues: list) -> tuple:
    """(the issues, each with the owl's diagnosis of it; what the owl says beside them, 5 at most)."""
    out, used = [], set()
    for i in issues:
        i = dict(i, label=label(i.get("device"), i.get("ip")))
        d = match_diagnosis(i, llm_issues) if llm_issues and i.get("severity") != "info" else None
        if d:
            used.add(id(d))
            i["diag"] = {"cause": d.get("root_cause"), "rec": d.get("recommendation")}
        out.append(i)
    return out, [{"label": label(d.get("device"), d.get("ip")), "severity": d.get("severity"),
                  "cause": d.get("root_cause"), "rec": d.get("recommendation")}
                 for d in llm_issues if id(d) not in used
                 and d.get("severity") in ("critical", "high", "warning")][:5]


def _stories(a, now: float):
    """What each config change is part of (timeline.story_index): built with the Timeline, and
    here at most every 5 minutes when nobody has the Timeline open."""
    st = getattr(a, "stories", None)
    if not isinstance(st, dict) or now - float(st.get("ts") or 0) > 300:
        try:
            timeline.build(a, now)
        except Exception:
            log.debug("stories unavailable", exc_info=True)
        st = getattr(a, "stories", None)
    return st


def log_checks(a, now: float, hours: float) -> list:
    """Every log check's verdict of the last `hours`, newest first, with the lines it read."""
    out = []
    try:
        for e in a.state.events(now - hours * 3600, kind="finding", limit=500):
            try:
                f = json.loads(e.get("detail") or "{}")
            except ValueError:
                continue
            out.append({**f, "ts": e["ts"], "at": time.strftime("%d/%m %H:%M", time.localtime(e["ts"]))})
    except Exception:
        log.debug("log checks unavailable", exc_info=True)
        return a.executor._findings(hours, lines=True)
    return out


def owl_history(a, now: float) -> list:
    """The owl's verdict each time it changed in the last day, newest first (timeline.owl_items):
    what it said before, one tap away on Now."""
    try:
        aud = [{"ts": e["ts"], **json.loads(e.get("detail") or "{}")}
               for e in a.state.events(now - 2 * 86400, kind="audit", limit=60)]
        tg = []
        for e in a.state.events(now - 86400, kind="telegram", limit=200):
            x = json.loads(e.get("detail") or "{}")
            to = timeline.to_of(x)
            tg.append({"ts": e["ts"], "channel": x.get("channel"), "text": x.get("text") or "",
                       **({"to": to} if to is not None else {})})
        out = timeline.owl_items(aud, tg, now - 86400)
    except Exception:
        log.debug("owl history unavailable", exc_info=True)
        return []
    rows = []
    for o in reversed(out):
        to = timeline.to_all(o["told"])              # where the digest went; none: an old record
        rows.append({"ts": o["ts"], "health": o["health"], "summary": o["summary"], "changed": o["changed"],
                     "told": [t["text"] for t in o["told"]], **({"to": to} if to is not None else {})})
    return rows[:8]


def wan_moments(a, now: float) -> tuple:
    """The internet's week for the Internet card: (its events, when the record begins).

    The start is read first and on its own. Without it the page draws the whole week as "no
    record", and the explanation of the last events below is the part that can fail: it once
    looked three events back in a week that held two, and every week with fewer than three
    blips was drawn as never recorded."""
    events, since = [], None
    try:
        since = a.state.first_event_ts()
        # one per drop, as on the Timeline: a blip and the main link's drop that overlap are one
        # drop seen twice, the blip riding on it as `also`, never two rows for one drop
        events = timeline.one_drop(wanexplain.moments(a.state, now - 7 * 86400))
    except Exception:
        log.debug("wan events unavailable", exc_info=True)
        return events, since
    # lanowl's own gaps (timeline.story_index "wan"): its view of the internet dropped, or the
    # router was restarting for the owner's action. Drawn, never counted as the internet's drops.
    st = getattr(a, "stories", None)
    own = (st.get("wan") if isinstance(st, dict) else None) or []
    for e in events:
        o = next((w for w in own if w["ts"] <= timeline._end(e) and e["ts"] <= w["end"]), None)
        if o:
            e["own"] = {k: o[k] for k in ("id", "title", "label", "where") if o.get(k) is not None}
    try:
        last = events[-3:]
        evs = wanexplain.evidence(a.state, last[0]["ts"] - 60) if last else {}
        nw = getattr(a.wanwatch, "netwatch", None)
        for e in last:
            v = wanexplain.verdict(e, wanexplain.find(evs, e["ts"]), nw, links=wan_links(a.cfg))
            e.update(where=v["where"], why=v["short"])
    except Exception:
        log.debug("wan events: where they broke is unavailable", exc_info=True)
    return events, since


REBOOT_WAYS = {"routeros": "over ssh (RouterOS)", "ssh": "over ssh", "ssh_key": "over ssh, with lanowl's key",
               "reolink": "through its own web API", "homeassistant": "through Home Assistant's API",
               "ha_button": "through Home Assistant's restart button"}
BACKUP_WAYS = {"routeros": "its configuration export and binary backup",
               "homeassistant": "a full Home Assistant backup", "vps": "its keys and VPN configuration",
               "store": "its own files, tarred onto its disk", "files": "its configuration files",
               "esxi": "the host's configuration bundle and every VM's settings",
               "shellies": "every Shelly's settings"}


def device_info(a, ip: str) -> dict:
    """Everything lanowl knows about one machine, for its sheet: what it depends on, its
    checks, its history, its notes. Never a login: only whether one is known."""
    out: dict = {"ip": ip}
    dev = a.inv.get(ip)
    if dev is not None:
        at = dev.attrs
        out.update(name=dev.name, group=dev.group, criticality=dev.criticality,
                   note=dev.note or "", role=at.get("role") or "", mac=at.get("mac") or "",
                   dhcp=at.get("dhcp"), expect_offline=at.get("expect_offline") or "",
                   debounce_fails=at.get("debounce_fails"),
                   router_api=bool(at.get("mikrotik_rest")))
        out["checks"] = [{k: c.get(k) for k in ("type", "port", "name", "timeout_ms", "count", "iface")
                          if c.get(k) is not None} for c in dev.checks]
        parent = at.get("depends_on")
        if parent:
            out["depends_on"] = {"ip": parent, "name": "the internet" if parent == "wan"
                                 else a._name(parent, parent)}
        out["behind"] = [{"ip": d.ip, "name": d.name} for d in a.inv.devices
                         if d.attrs.get("depends_on") == ip]
    snap = a.executor.snapshot
    ds = snap.by_ip(ip) if snap is not None else None
    if ds is not None:
        out["now"] = [{"label": c.label(), "type": c.type, "port": c.port, "ok": c.ok,
                       "detail": c.detail, "latency_ms": c.latency_ms} for c in ds.checks]
        out["swept"] = snap.ts
    lease = next((l for l in (getattr(a.executor, "leases", None) or [])
                  if held(l)[0] == ip), None)
    if lease:
        out["lease"] = {k: lease.get(k) for k in ("mac-address", "host-name", "status", "dynamic",
                                                   "comment", "expires-after", "last-seen")
                        if lease.get(k) not in (None, "")}
    rep_ = a._last_report or {}
    out["services"] = [x for x in rep_.get("services") or [] if x.get("ip") == ip]
    out["issues"] = [{k: i.get(k) for k in ("severity", "detail", "kind", "since")}
                     for i in rep_.get("issues") or [] if i.get("ip") == ip]
    ac = a.actions
    rb = ac.reboot.devices.get(ip)
    out["reboot"] = (REBOOT_WAYS.get(rb.get("via"), rb.get("via")) if rb else
                     "the Shelly's own restart (refused if a relay would change)"
                     if dev is not None and dev.name.lower().startswith("shelly") else "")
    uh = next((h for h in a.updates.hosts if h["ip"] == ip), None)
    out["update_check"] = bool(uh)
    out["update_here"] = ("RouterOS and its firmware" if ip in a.updates.ros_upgradable() else
                          "its apt packages" if ip in a.updates.upgradable() else "")
    bm = a.backups.machine(ip) if a.backups.enabled else None
    out["backup"] = ({"what": BACKUP_WAYS.get(bm["via"], bm["via"]), "snapshot": bm.get("snapshot") or ""}
                     if bm else None)
    on, why = scan_state(a.cfg, dev if dev is not None else Device(ip, ip))
    out["scan"] = "in the monthly vulnerability scan" if on else f"not scanned: {why}"
    out["host_log"] = any(h.ip == ip for h in (getattr(a.hostlog, "watched", None) or []))
    dw = getattr(a, "devwatch", None)            # devwatch.py: its ports, its log, hourly
    if dw is not None:
        out["ports"] = dw.ports_of(ip)
        out["devlog"] = dw.log_of(ip)
    out["login_known"] = a.access.login(ip) is not None
    out["actions"] = [{"id": p.get("id"), "title": ac.public(p)["title"], "status": p.get("status"),
                       "ts": p.get("done_ts") or p.get("ts"), "words": ac._status_words(p)}
                      for p in ac.items if p.get("ip") == ip][-6:][::-1]
    return out


class Dashboard:
    def __init__(self, lanowl):
        self.a = lanowl
        w = lanowl.cfg.get("web") or {}
        self.enabled = bool(w.get("enabled", False)) and web is not None
        self.host = str(w.get("host", "0.0.0.0"))
        self.port = num(w.get("port"), 8088, int)
        self.allowed_hosts = {str(h).lower() for h in _as_list(w.get("allowed_hosts"))}
        self.login = getattr(lanowl, "login", None)     # login.py; None only in tests
        self._login_lock = asyncio.Lock()
        self._runner = None
        self.chats = Conversations(lanowl)
        self.settings_routes = SettingsRoutes(self)     # Settings, devices, the first run
        self._hist = (0.0, None)     # the Devices table's history: (when, body)
        self._hist_lock = asyncio.Lock()
        self._tl = (0.0, None)       # the Timeline: (when, body)
        self._streams: set = set()   # one queue per page listening on /api/stream
        self._push_task = None
        self._u7 = (0.0, {}, {})     # each device's 7 days: (when, {ip: answered %}, {ip: first sample})

    # --- guards -------------------------------------------------------------
    def _host_ok(self, request) -> bool:
        host = host_name(request)
        if host in ("localhost",) or host in self.allowed_hosts:
            return True
        try:
            ipaddress.ip_address(host)
            return True
        except ValueError:
            return False

    @staticmethod
    def _json_ok(request) -> bool:
        return (request.content_type or "").lower() == "application/json"

    def _let_in(self, request) -> bool:
        lg = self.login
        if lg is None or not lg.on or request.path in OPEN:
            return True
        return lg.check(request.cookies.get(COOKIE, ""))

    async def _guard(self, request, handler):
        if not self._host_ok(request):
            return web.Response(status=421, text="use the address, not a name")
        if request.method == "POST" and not self._json_ok(request):
            return web.Response(status=415, text="JSON only")
        if self._let_in(request):
            try:
                resp = await handler(request)
            except web.HTTPException:
                raise
            except Exception as e:
                if not request.path.startswith("/api/") or request.path == "/api/stream":
                    raise
                log.exception("dashboard: %s", request.path)       # the page shows an answer, never a blank
                resp = web.json_response({"ok": False, "error": f"lanowl could not do that ({type(e).__name__}): "
                                          "its log says why"}, status=500)
        elif request.path.startswith("/api/"):
            # the page reloads on this, and the reload is the login page
            resp = web.json_response({"ok": False, "login": self._login_state()["state"]}, status=401)
        else:
            resp = self._login_page(request)
        if resp.prepared:            # a stream (/api/stream) sent its own headers
            return resp
        resp.headers["Cache-Control"] = "no-store"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["X-Content-Type-Options"] = "nosniff"
        return resp

    # --- routes -------------------------------------------------------------
    async def index(self, request):
        try:
            with open(INDEX, "rb") as f:
                body = f.read()
        except OSError:
            return web.Response(status=500, text="dashboard page missing from the image")
        return web.Response(body=body, content_type="text/html", charset="utf-8")

    async def api_state(self, request):
        return web.json_response(state_payload(self.a), dumps=_dumps)

    # --- the login (login.py) ---------------------------------------------------------------
    def _login_state(self, request=None) -> dict:
        """What the login page shows: "login", "locked" (until), "none" (no password yet:
        how to set one), "in" (this browser is logged in) or "off" (web.login: false)."""
        lg = self.login
        if lg is None or not lg.on:
            return {"state": "off"}
        out = {"tg": lg._telegram(), "chat": lg._chat(), "cfg": bool(lg.cfg_raw),
               "cfg_bad": bool(lg.cfg_raw and not lg.cfg_hash)}
        if not lg.hash:                  # five wrong setup codes lock it too: said here, or the form came back
            until = lg.locked()
            return {**out, "state": "locked" if until else "none", "code": bool(lg.setup_code), **({"until": until} if until else {})}
        if request is not None and lg.check(request.cookies.get(COOKIE, "")):
            return {**out, "state": "in"}
        until = lg.locked()
        return {**out, "state": "locked", "until": until} if until else {**out, "state": "login"}

    def _login_page(self, request):
        try:
            with open(LOGIN, encoding="utf-8") as f:
                page = f.read()
        except OSError:
            return web.Response(status=500, text="login page missing from the image")
        boot = {**self._login_state(), "where": _bare(request.host)}
        page = page.replace("{{BOOT}}", json.dumps(boot).replace("<", "\\u003c"))
        return web.Response(text=page, content_type="text/html", charset="utf-8")

    async def api_login_state(self, request):
        """GET /api/login: the login page asks every few seconds, so that a password set on
        Telegram, or a lock running out, shows without a reload."""
        return web.json_response(self._login_state(request))

    async def api_login(self, request):
        """POST /api/login {"password"}: a cookie on the right one. scrypt runs in a thread,
        and not at all while the login is locked."""
        lg = self.login
        if lg is None or not lg.on:
            return web.json_response({"ok": True})
        try:
            pw = str((await request.json()).get("password") or "")
        except Exception:
            return web.json_response({"ok": False, "why": "bad"}, status=400)
        if not lg.hash:
            return web.json_response({"ok": False, "why": "none"}, status=401)
        if not pw:                   # an empty field is not a guess
            return web.json_response({"ok": False, "why": "empty"}, status=400)
        async with self._login_lock:     # one try at a time: five wrong ones are five
            until = lg.locked()
            if until:
                return web.json_response({"ok": False, "why": "locked", "until": until}, status=401)
            ok = await asyncio.get_running_loop().run_in_executor(None, verify, pw[:1024], lg.hash)
            r = lg.attempt(ok, request.remote or "")
        if not r.get("ok"):
            return web.json_response(r, status=401)
        resp = web.json_response({"ok": True})
        resp.set_cookie(COOKIE, r["token"], max_age=SESSION_S, path="/", httponly=True,
                        samesite="Lax", secure=_https(request))
        return resp

    async def api_logout(self, request):
        """POST /api/logout {"everywhere": bool}: this browser, or every one."""
        body = await self._body(request) or {}
        if self.login is not None:
            self.login.logout(request.cookies.get(COOKIE, ""), everywhere=bool(body.get("everywhere")))
        resp = web.json_response({"ok": True})
        resp.del_cookie(COOKIE, path="/")
        return resp

    # --- live updates --------------------------------------------------------------------
    # Polling the whole state every 5 s costs ~150 KB each time, whether anything changed or
    # not. So the page listens here: the state is sent when it changes — a sweep, an
    # action's step, an audit starting — within 2 s, and a ping every 15 s says the line is
    # alive. The page still polls whenever this goes quiet (an old browser, a proxy, a drop).
    async def api_stream(self, request):
        resp = web.StreamResponse(headers={"Content-Type": "text/event-stream", "Cache-Control": "no-store",
                                           "X-Accel-Buffering": "no", "X-Content-Type-Options": "nosniff"})
        await resp.prepare(request)
        q: asyncio.Queue = asyncio.Queue(maxsize=2)
        self._streams.add(q)
        if self._push_task is None or self._push_task.done():
            self._push_task = asyncio.create_task(self._pusher())
        try:
            await resp.write(b"retry: 5000\n\n" + _sse("state", state_payload(self.a)))
            while True:
                try:
                    msg = await asyncio.wait_for(q.get(), timeout=15)
                except asyncio.TimeoutError:
                    msg = b"event: ping\ndata: 1\n\n"
                if msg is None or not self._let_in(request):     # lanowl stopping (a restart: the page
                    break                                        # reconnects), or this browser logged out
                await resp.write(msg)
        except (ConnectionError, RuntimeError):
            pass                     # the page went away
        finally:
            self._streams.discard(q)
        return resp

    async def _pusher(self):
        """While a page listens: every 2 s, the state if it changed since the last push —
        leaving out what changes on every read (the time, the package lists' ages). It
        starts from the state a page has just been sent on connecting."""
        try:
            last = _fingerprint(state_payload(self.a))
        except Exception:
            last = None
        while self._streams:
            await asyncio.sleep(2)
            try:
                body = state_payload(self.a)
                fp = _fingerprint(body)
            except Exception:
                log.exception("state push")
                continue
            if fp == last:
                continue
            last, msg = fp, _sse("state", body)
            for q in list(self._streams):
                if q.full():             # a slow page gets the newest state, not a backlog
                    try:
                        q.get_nowait()
                    except asyncio.QueueEmpty:
                        pass
                q.put_nowait(msg)

    async def api_seen(self, request):
        """Every device ever seen on every site, newest first — the Logbook's New devices."""
        try:
            return web.json_response({"ok": True, "rows": self.a.sites.seen()})
        except Exception as e:
            log.warning("seen devices not read: %s", e)
            return web.json_response({"ok": False, "error": str(e)}, status=500)

    async def api_device(self, request):
        """One device's last 24h in 15-minute buckets, for the page's detail sheet. Only an
        address the sweep already knows — the query is parameterised anyway, but the page has
        no business asking about anything else."""
        ip = str(request.query.get("ip", ""))
        a = self.a
        known = {d.get("ip") for d in (a._last_report or {}).get("devices") or []}
        # machines the update check or the backups know without watching them
        known |= {h["ip"] for h in a.updates.hosts} | {m["ip"] for m in a.backups.machines}
        if ip not in known:
            return web.json_response({"ok": False, "error": "unknown device"}, status=404)
        now = time.time()
        try:
            info = device_info(a, ip)
        except Exception:
            log.exception("device info for %s", ip)
            info = {"ip": ip}
        return web.json_response({
            "ok": True, "ip": ip, "now": now, "bucket_s": 900, "since": now - 86400,
            "buckets": a.state.device_history(ip, now - 86400, 900),
            "uptime_7d": a.state.uptime_pct(ip, now - 7 * 86400),
            "first_7d": a.state.first_sample(ip, now - 7 * 86400),
            "last_up": a.state.last_up(ip),          # its last answer: the sheet's Last seen
            "info": info,
        }, dumps=_dumps)

    async def api_history(self, request):
        """Every watched device's last 24h in 15-minute buckets and its answered share over 7
        days, in one answer: the Devices table draws a sparkline and a percentage per row.
        Measured with ~60 devices: the 7-day shares take ~1 s, the buckets ~0.2 s — too long
        for the loop the sweep runs on. So they run in a thread on
        a read-only connection of their own (the database is WAL: a reader never blocks the
        sweep's writes), one at a time, cached: the buckets a minute, the shares ten minutes."""
        a, now = self.a, time.time()
        ips = [d.get("ip") for d in (a._last_report or {}).get("devices") or [] if d.get("ip")]
        if self._hist[1] is not None and set(self._hist[1]["devices"]) != set(ips):
            self._hist = (0.0, None)        # a device watched or dropped since: not a minute late
        if self._hist[1] is not None and now - self._hist[0] < 60:
            return web.json_response(self._hist[1], dumps=_dumps)
        want_u7 = now - self._u7[0] >= 600 or bool(set(ips) - set(self._u7[1]))
        try:
            async with self._hist_lock:
                if self._hist[1] is not None and time.time() - self._hist[0] < 60:
                    return web.json_response(self._hist[1], dumps=_dumps)
                buckets, u7 = await asyncio.to_thread(_histories, a.state.db_path, ips, now, want_u7)
        except Exception as e:
            log.exception("device histories")
            return web.json_response({"ok": False, "error": str(e)}, status=500)
        if u7 is not None:
            self._u7 = (now, *u7)
        since = now - 86400
        body = {"ok": True, "now": now, "since": since, "bucket_s": 900,
                "devices": {ip: {"b": buckets.get(ip, []), "u7": self._u7[1].get(ip),
                                 "f7": self._u7[2].get(ip)} for ip in ips}}
        if ips:     # not before the first sweep: an empty answer would stick for a minute
            self._hist = (now, body)
        return web.json_response(body, dumps=_dumps)

    async def api_timeline(self, request):
        """Seven days as one stream (timeline.py): incidents grouped the way the alert
        gate groups them, the internet, Telegram, security, actions, new devices, log checks.
        Cached 30 s: every open page asks once a minute."""
        now = time.time()
        if self._tl[1] is not None and now - self._tl[0] < 30:
            return web.json_response(self._tl[1], dumps=_dumps)
        try:
            body = {"ok": True, **timeline.build(self.a, now)}
        except Exception as e:
            log.exception("timeline")
            return web.json_response({"ok": False, "error": str(e)}, status=500)
        self._tl = (now, body)
        return web.json_response(body, dumps=_dumps)

    async def api_wan_event(self, request):
        """One internet event, explained from what was kept (wanexplain.py): the
        Timeline's and the Internet card's rows open it."""
        try:
            ts = float(request.query.get("ts", ""))
        except ValueError:
            return web.json_response({"ok": False, "error": "bad ts"}, status=400)
        try:
            x = wanexplain.explain(self.a, ts)      # a few small queries: on the loop, like the rest
        except Exception as e:
            log.exception("wan event %s", ts)
            return web.json_response({"ok": False, "error": str(e)}, status=500)
        if x is None:
            return web.json_response({"ok": False, "error": "no such event"}, status=404)
        return web.json_response({"ok": True, **x}, dumps=_dumps)

    async def static(self, request):
        name, ctype = STATIC[request.path]
        try:
            with open(os.path.join(_HERE, "web", name), "rb") as f:
                body = f.read()
        except OSError:
            return web.Response(status=404)
        return web.Response(body=body, content_type=ctype)

    async def api_check(self, request):
        self.a.request_check()
        log.info("dashboard: Check now")
        return web.json_response({"ok": True})

    async def api_pause(self, request):
        """{"ip": ..., "paused": true|false} — the switch in a device's sheet."""
        body = await self._body(request) or {}
        ip = str(body.get("ip") or "")
        if not isinstance(body.get("paused"), bool) or self.a.inv.get(ip) is None:
            return web.json_response({"ok": False, "error": "unknown device"}, status=400)
        r = self.a.set_paused(ip, body["paused"], "dashboard")
        return web.json_response(r, status=200 if r["ok"] else 409)

    async def api_model(self, request):
        """{"on": true|false} — the local model's switch, at the bottom of Now and on Ask."""
        body = await self._body(request)
        if body is None or not isinstance(body.get("on"), bool):
            return web.json_response({"ok": False, "error": "bad JSON"}, status=400)
        r = self.a.set_model(body["on"], "dashboard")
        return web.json_response(r, status=200 if r["ok"] else 409)

    def _who(self, request) -> Optional[dict]:
        """Which browser approves or accepts something (login.py)."""
        return None if self.login is None else self.login.who(
            request.cookies.get(COOKIE, ""), request.remote or "", request.headers.get("User-Agent", ""))

    async def api_action(self, request):
        """{"id", "approve": true|false} — a proposal's buttons on the page, from a logged-in
        browser; the page asks for the confirm before it sends an approval. {"id", "end": true}
        closes an open investigation session; {"id", "cancel": true} takes an approved action
        out of the queue before its turn."""
        body = await self._body(request)
        if body is not None and (body.get("end") is True or body.get("cancel") is True):
            # End and Cancel: like Reject, they can only stop something
            act = self.a.actions.end if body.get("end") is True else self.a.actions.cancel
            r = act(body.get("id"), "dashboard")
            return web.json_response(r, status=200 if r.get("ok") else 409)
        if body is None or not isinstance(body.get("approve"), bool):
            return web.json_response({"ok": False, "error": "bad request"}, status=400)
        r = self.a.actions.decide(body.get("id"), body["approve"], "dashboard", who=self._who(request))
        return web.json_response(r, status=200 if r.get("ok") else 409)

    async def api_reboot(self, request):
        """{"ip"} — the Reboot button in a device's sheet (and /api/upgrade: Install on the
        Updates card; with {"container"}: that Docker container's Update). Only PROPOSES it,
        with the same rules and check as the model's proposals; the page then asks for the
        confirm like any other (api_action).
        {"ok", "id"} or {"ok": false, "error": why not}."""
        body = await self._body(request)
        ip = str((body or {}).get("ip") or "")
        if not ip or self.a.inv.get(ip) is None:
            return web.json_response({"ok": False, "error": "unknown device"}, status=400)
        action = "reboot"
        if request.path == "/api/upgrade":
            action = ("routeros_upgrade" if ip in self.a.updates.ros_upgradable()
                      else "apt_upgrade")
        container = ""
        if request.path == "/api/upgrade" and (body or {}).get("container"):
            action, container = "container_update", str(body["container"])      # one Docker container
        r = await self.a.actions.ask(action, ip, "dashboard", container=container)
        if r.get("refused"):
            return web.json_response({"ok": False, "error": r["refused"]}, status=409)
        p = self.a.actions._get(r.get("proposal"))
        return web.json_response({"ok": True, "id": r.get("proposal"),
                                  "proposal": self.a.actions.public(p) if p else None})

    async def api_updates(self, request):
        """{"scan": false} — the update check now; {"scan": true} — the vulnerability scan now.
        Both read-only, like 'Run a full audit now'. {"dismiss": key, "note"} and
        {"undismiss": key}: the owner's dismissal of one thing that matters,
        like pausing a device (LAN-only page, every change in the log)."""
        body = await self._body(request)
        if body is None:
            return web.json_response({"ok": False, "error": "bad request"}, status=400)
        # the model's security review (exposure.py): its own findings, its own button
        x = self.a.exposure
        key = str(body.get("dismiss") or body.get("undismiss") or "")
        if key.startswith("exp:"):
            r = (x.dismiss(key, body.get("note") or "") if body.get("dismiss") else x.undismiss(key))
            return web.json_response(r, status=200 if r.get("ok") else 409)
        if body.get("review"):
            started = x.start("dashboard")
            log.info("dashboard: security review now (%s)", "started" if started else "already running")
            return web.json_response({"ok": x.enabled, "started": started,
                                      **({} if x.enabled else {"error": "the security review is off"})})
        u = self.a.updates
        if not u.enabled:
            return web.json_response({"ok": False, "error": "the update check is off"}, status=409)
        if body.get("dismiss") or body.get("undismiss"):
            r = (u.dismiss(str(body["dismiss"]), body.get("note") or "") if body.get("dismiss")
                 else u.undismiss(str(body["undismiss"])))
            return web.json_response(r, status=200 if r.get("ok") else 409)
        if body.get("verify"):
            # the scan's matches checked again (cves.py): no rescan, nothing probed
            started = self.a.cves.start("the owner's Check again")
            log.info("dashboard: CVE check now (%s)", "started" if started else "already running")
            return web.json_response({"ok": True, "started": started})
        started = u.start_scan("dashboard") if body.get("scan") else u.start("dashboard")
        log.info("dashboard: %s now", "vulnerability scan" if body.get("scan") else "update check")
        return web.json_response({"ok": True, "started": started})

    async def api_hostkey(self, request):
        """{"ip", "fps": [the fingerprints the page showed]} — the Accept of a device's new ssh host
        key (hostkeys.py), from a logged-in browser, after the page's confirm. Written only when the
        device offers exactly those keys now; who accepted it is kept and told on Telegram."""
        body = await self._body(request)
        hk = getattr(self.a, "hostkeys", None)
        if body is None or hk is None or not isinstance(body.get("fps"), list):
            return web.json_response({"ok": False, "error": "bad request"}, status=400)
        r = await hk.accept(str(body.get("ip") or ""), body["fps"], who=self._who(request))
        return web.json_response(r, status=200 if r.get("ok") else 409)

    async def api_security(self, request):
        """{"handle": id, "pick": "me"|"fixed", "note"}: the owner has seen a security event the
        logs showed — it leaves To decide for Handled, with their words. {"unhandle": id} puts
        it back. Like a dismissal, it changes what the page lists, nothing on a machine."""
        body = await self._body(request)
        if body is None:
            return web.json_response({"ok": False, "error": "bad request"}, status=400)
        sl = self.a.seclog
        if body.get("handle"):
            r = sl.handle(str(body["handle"]), str(body.get("pick") or ""), str(body.get("note") or ""))
        elif body.get("unhandle"):
            r = sl.unhandle(str(body["unhandle"]))
        else:
            return web.json_response({"ok": False, "error": "handle or unhandle"}, status=400)
        return web.json_response(r, status=200 if r.get("ok") else 409)

    async def api_needs(self, request):
        """{"dismiss": [keys]}: a card off Now's Needs you (needs.py), until there is something new
        to say; {"restore": [keys]} puts it back. Only what that list shows changes: the finding
        stays open in its own place, and nothing else hears of it."""
        body = await self._body(request)
        off, back = (body or {}).get("dismiss"), (body or {}).get("restore")
        keys = off if off is not None else back
        if (off is None) == (back is None) or not isinstance(keys, list) or not keys \
                or not all(isinstance(k, str) and len(k) <= 300 for k in keys):
            return web.json_response({"ok": False, "error": "dismiss or restore, a list of keys"}, status=400)
        r = self.a.needs.dismiss(keys) if off is not None else self.a.needs.restore(keys)
        return web.json_response(r, status=200 if r.get("ok") else 409)

    async def api_reviews(self, request):
        """The model's own looks (reviews.py): {"run": "drift"|"configwatch"} — now,
        read-only like Check now; {"dismiss": key, "note"} / {"undismiss": key} for a finding of
        the first, like a dismissal on the Security tab."""
        body = await self._body(request)
        if body is None:
            return web.json_response({"ok": False, "error": "bad request"}, status=400)
        by = {r.NAME: r for r in self.a.reviews}
        if body.get("run"):
            r = by.get(str(body["run"]))
            if r is None or not r.enabled:
                return web.json_response({"ok": False, "error": "no such look, or it is off"}, status=409)
            started = r.start("dashboard")
            log.info("dashboard: %s now (%s)", r.NAME, "started" if started else "already running")
            return web.json_response({"ok": True, "started": started})
        key = str(body.get("dismiss") or body.get("undismiss") or "")
        r = next((x for x in self.a.reviews if getattr(x, "PREFIX", "") and key.startswith(x.PREFIX + ":")), None)
        if r is None:
            return web.json_response({"ok": False, "error": "run, dismiss or undismiss"}, status=400)
        res = r.dismiss(key, body.get("note") or "") if body.get("dismiss") else r.undismiss(key)
        return web.json_response(res, status=200 if res.get("ok") else 409)

    async def api_fix(self, request):
        """{"key": a finding's key}: the model writes its fix out (fixes.py). Nothing runs:
        it is text for the owner to apply themselves."""
        body = await self._body(request)
        if body is None or not body.get("key"):
            return web.json_response({"ok": False, "error": "bad request"}, status=400)
        r = self.a.fixes.start(str(body["key"]))
        return web.json_response(r, status=200 if r.get("ok") else 409)

    async def api_scorecard(self, request):
        """{"id", "verdict": "right"|"partly"|"wrong"|"clear", "note"}: the owner's word on one of
        the model's diagnoses (scorecard.py) — it beats the grader's."""
        body = await self._body(request)
        if body is None or not body.get("id"):
            return web.json_response({"ok": False, "error": "bad request"}, status=400)
        r = self.a.scorecard.owner_says(str(body["id"]), str(body.get("verdict") or ""),
                                        str(body.get("note") or ""))
        return web.json_response(r, status=200 if r.get("ok") else 409)

    async def api_sites(self, request):
        """{"watch": {"site", "mac", "name"}}: watch a device seen on a site's DHCP; {"unwatch":
        ip}: stop; {"known": {"site", "mac", "known": bool}}: it belongs there (or undo). No PIN,
        like a pause — it adds or drops a ping or a count, nothing more."""
        body = await self._body(request)
        if body is None:
            return web.json_response({"ok": False, "error": "bad request"}, status=400)
        s = self.a.sites
        if isinstance(body.get("watch"), dict):
            w = body["watch"]
            r = s.watch(str(w.get("site") or ""), str(w.get("mac") or ""), str(w.get("name") or ""))
            if r.get("ok"):
                await self.a.probe_now(r["ip"])     # on the page at once, not at the next sweep
        elif body.get("unwatch"):
            r = s.unwatch(str(body["unwatch"]))
        elif isinstance(body.get("known"), dict):
            k = body["known"]
            r = s.know(str(k.get("site") or ""), str(k.get("mac") or ""), bool(k.get("known", True)))
        elif body.get("read"):
            s.rec["read"] = 0
            s.tick()
            r = {"ok": True}
        elif body.get("scan"):
            # every site's networks, from its own router: who answers, never a port
            r = s.start_scan("owner")
        else:
            r = {"ok": False, "error": "nothing to do"}
        return web.json_response(r, status=200 if r.get("ok") else 409)

    async def api_rename(self, request):
        """{"ip", "name"}: the owner's name for a watched device; {"site", "mac", "name"}: for
        one on a site's network. "" = back to the inventory's name. No Telegram: it
        changes a label, and the Timeline shows it."""
        body = await self._body(request)
        if body is None:
            return web.json_response({"ok": False, "error": "bad request"}, status=400)
        r = self.a.rename(ip=str(body.get("ip") or ""), name=str(body.get("name") or ""),
                          site=str(body.get("site") or ""), mac=str(body.get("mac") or ""), by="dashboard")
        self._tl = (0.0, None)       # the Timeline shows it at once
        return web.json_response(r, status=200 if r.get("ok") else 409)

    async def api_ports(self, request):
        """{"ip", "port", "mute": bool}: tell, or stop telling, when this port's speed changes
        (devwatch.py). Said on Telegram, like a pause."""
        body = await self._body(request)
        if body is None:
            return web.json_response({"ok": False, "error": "bad request"}, status=400)
        dw = getattr(self.a, "devwatch", None)
        if dw is None:
            return web.json_response({"ok": False, "error": "ports are not read"}, status=409)
        r = dw.set_mute(str(body.get("ip") or ""), str(body.get("port") or ""), bool(body.get("mute")))
        return web.json_response(r, status=200 if r.get("ok") else 409)

    async def api_routine(self, request):
        """{"ip", "shape": a line's shape or null for all}: the owl reads those lines again
        (devwatch.py, forget_routine)."""
        body = await self._body(request)
        if body is None:
            return web.json_response({"ok": False, "error": "bad request"}, status=400)
        dw = getattr(self.a, "devwatch", None)
        if dw is None:
            return web.json_response({"ok": False, "error": "logs are not read"}, status=409)
        shape = body.get("shape")
        r = dw.forget_routine(str(body.get("ip") or ""), None if shape is None else str(shape))
        return web.json_response(r, status=200 if r.get("ok") else 409)

    async def api_backups(self, request):
        """{"ip": a machine} or {"ip": null} for all of them — Back up now. It only
        copies configurations onto the homehub's disk."""
        body = await self._body(request)
        if body is None:
            return web.json_response({"ok": False, "error": "bad request"}, status=400)
        b = self.a.backups
        if not b.enabled:
            return web.json_response({"ok": False, "error": "backups are off"}, status=409)
        ip = body.get("ip") or None
        started = b.start(str(ip) if ip else None, "manual")
        log.info("dashboard: back up %s now (%s)", ip or "everything",
                 "started" if started else "one is already running")
        return web.json_response({"ok": started, "error": "" if started else
                                  "a backup is already running"}, status=200 if started else 409)

    async def api_memory(self, request):
        """{"op": "add", "text"} · {"op": "edit", "id", "text"} · {"op": "delete", "id"} — the
        owner's own changes to the model's memory (memory.py), from More. Like pausing: one
        step, behind the login, and every change is in the log."""
        body = await self._body(request)
        if body is None:
            return web.json_response({"ok": False, "error": "bad request"}, status=400)
        m, op = self.a.memory, body.get("op")
        if op == "add":
            r = m.add(body.get("text"), by="owner", via="dashboard")
        elif op == "edit":
            r = m.edit(body.get("id"), body.get("text"), by="owner", via="dashboard")
        elif op == "delete":
            r = m.forget(body.get("id"), by="owner", via="dashboard")
        else:
            return web.json_response({"ok": False, "error": "unknown op"}, status=400)
        r.pop("change", None)
        return web.json_response(r, status=200 if r.get("ok") else 409)

    # --- Ask: conversations (conversations.py) ---------------------------
    async def api_chat(self, request):
        """One conversation (`?c=`), the recent ones, and what the model is doing — polled
        every second by the page while an answer is being written."""
        a = self.a
        audit = a._audit_task
        return web.json_response({
            "ok": True, "now": time.time(), "conv": self.chats.view(str(request.query.get("c", ""))),
            "recent": self.chats.recent(),
            "model": {"off": bool(a.no_llm), "cli": bool(a._no_llm_cli),
                      "unset": bool(getattr(a, "_no_model", False)), "busy": bool(a._llm_busy),
                      "audit": audit is not None and not audit.done(),
                      "queued": len([t for t in self.chats.pending() if not t.get("started")])},
        }, dumps=_dumps)

    @staticmethod
    async def _body(request) -> Optional[dict]:
        try:
            body = await request.json()
        except Exception:
            return None
        return body if isinstance(body, dict) else None

    async def _chat_op(self, request, op):
        body = await self._body(request)
        if body is None:
            return web.json_response({"ok": False, "error": "bad JSON"}, status=400)
        out, status = op(body)
        return web.json_response(out, status=status)

    async def api_ask(self, request):
        """{"q": ..., "c": conversation or absent for a new one} -> {"c", "t"}. {"wan": ts}
        asks about one internet event: the facts the drawer shows go to the model with the
        question — built here, from what lanowl kept, never taken from the page."""
        body = await self._body(request)
        if body is not None and body.get("wan") is not None:
            try:
                x = wanexplain.explain(self.a, float(body["wan"]))
            except (TypeError, ValueError, OverflowError):
                x = None
            if x is None:
                return web.json_response({"ok": False, "error": "no such event"}, status=404)
            q = str(body.get("q") or "") or (
                f"What happened to the internet at {time.strftime('%H:%M:%S on %d/%m', time.localtime(x['ts']))}"
                f" ({x['title']})? Explain it from the evidence.")
            out, status = self.chats.ask(None, q, brief=f"{q}\n\n{x['brief']}")
            return web.json_response(out, status=status)
        return await self._chat_op(request, lambda b: self.chats.ask(b.get("c"), b.get("q")))

    async def api_ask_stop(self, request):
        return await self._chat_op(request, lambda b: self.chats.stop(b.get("c"), b.get("t")))

    async def api_ask_retry(self, request):
        return await self._chat_op(request, lambda b: self.chats.retry(b.get("c"), b.get("t")))

    async def api_chat_delete(self, request):
        return await self._chat_op(request, lambda b: self.chats.delete(b.get("c")))

    # --- lifecycle ------------------------------------------------------------
    async def start(self):
        if not self.enabled:
            log.info("web dashboard disabled (web.enabled=false)")
            return
        @web.middleware
        async def guard(request, handler):
            return await self._guard(request, handler)

        app = web.Application(middlewares=[guard], client_max_size=128 * 1024)
        for path, handler in GETS.items():
            app.router.add_get(path, getattr(self, handler))
        for path, handler in POSTS.items():
            app.router.add_post(path, getattr(self, handler))
        self.settings_routes.routes(app)
        self._runner = web.AppRunner(app, access_log=None)
        await self._runner.setup()
        # a request still running at a stop gets 5 s, not a minute: a restart waits for it
        await web.TCPSite(self._runner, self.host, self.port, shutdown_timeout=5).start()
        log.info("web dashboard on http://%s:%d/", self.host, self.port)

    async def stop(self):
        # the live streams first: each would hold the shutdown until its next ping (15 s)
        for q in list(self._streams):
            while q.full():
                q.get_nowait()
            q.put_nowait(None)
        if self._push_task is not None:
            self._push_task.cancel()
        if self._runner is not None:
            await self._runner.cleanup()


_VOLATILE = ("now", "lists_age")


def _strip(o):
    if isinstance(o, dict):
        return {k: _strip(v) for k, v in o.items() if k not in _VOLATILE}
    if isinstance(o, list):
        return [_strip(v) for v in o]
    return o


def _fingerprint(body: dict) -> str:
    """What the page would draw differently — the time and the package lists' ages, which
    change on every read, left out (nothing else does)."""
    import hashlib
    return hashlib.sha1(json.dumps(_strip(body), sort_keys=True, default=str).encode()).hexdigest()


def _bare(host) -> str:
    """A Host header without its port: "192.168.88.2", "[fd00::5]"."""
    h = str(host or "")
    return h if h.endswith("]") else h.rsplit(":", 1)[0]


def host_name(request) -> str:
    """The name or address the browser asked for, lower case, without port or brackets."""
    return _bare(request.host).strip("[]").lower()


def _https(request) -> bool:
    """Whether the browser reached lanowl over HTTPS, directly or through a reverse proxy:
    the cookie is then never sent over plain HTTP."""
    return request.secure or request.headers.get("X-Forwarded-Proto", "").lower() == "https"


def _sse(event: str, body) -> bytes:
    return f"event: {event}\ndata: {_dumps(body)}\n\n".encode()


def _inv_ip(a, ip) -> dict:
    """{"inv_ip": the address inventory.yaml gives it} for a device DHCP has moved since: its
    sheet's gear finds it in the file by that address (model.Inventory.rebind)."""
    d = a.inv.get(ip) if ip else None
    c = (d.attrs or {}).get("configured_ip") if d is not None else None
    return {"inv_ip": str(c)} if c and str(c) != str(ip) else {}


def _listed(a, ip) -> dict:
    """{"listed": the list's name} for a device the owner renamed (names.py)."""
    d = a.inv.get(ip) if ip else None
    ln = (d.attrs or {}).get("listed_name") if d is not None else None
    return {"listed": ln} if ln and ln != d.name else {}


def _histories(db_path: str, ips: list, now: float, want_u7: bool):
    """/api/history's queries, in a worker thread on a read-only connection: the same SQL as
    StateStore.device_history, uptime_pct and first_sample. Returns ({ip: buckets}, None or
    ({ip: answered %}, {ip: first sample in the 7 days, None = none}))."""
    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=5)
    try:
        since, out, u7 = now - 86400, {}, None
        for ip in ips:
            rows = conn.execute(
                "SELECT CAST((ts - ?) / ? AS INTEGER) b, COUNT(*), SUM(up), AVG(latency), MAX(latency) "
                "FROM samples WHERE ip=? AND ts>=? GROUP BY b ORDER BY b", (since, 900, ip, since)).fetchall()
            out[ip] = [[since + b * 900, n, u or 0, round(av, 1) if av is not None else None,
                        round(mx, 1) if mx is not None else None] for b, n, u, av, mx in rows]
        if want_u7:
            pct, first = {}, {}
            for ip in ips:
                n, u, t = conn.execute("SELECT COUNT(*), SUM(up), MIN(ts) FROM samples WHERE ip=? AND ts>=?",
                                       (ip, now - 7 * 86400)).fetchone()
                pct[ip] = round(100.0 * (u or 0) / n, 1) if n else None
                first[ip] = t
            u7 = (pct, first)
        return out, u7
    finally:
        conn.close()


def _dumps(obj) -> str:
    return json.dumps(obj, ensure_ascii=False, default=str)
