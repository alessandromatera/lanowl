"""The dashboard's Settings, devices and first-run setup: the routes (settings.py does the work).

Every route here is behind the login (web.py), except `/api/setup/claim`: the first page of a
new install, which takes the setup code and the password. A logged-in browser may write: the
login is the guard, and nothing asks the password again.

  GET  /api/settings              the forms with their values and sources, the files, the
                                  history, what waits for a restart, the secrets by name
  POST /api/settings/plan         {file, ops} -> the diff, the changes, --check's new ✗
  POST /api/settings/save         {file, ops, base, sbase?}: a change of inventory.yaml that
                                  takes a device out takes its login, its secrets.yaml line and
                                  its ssh host key with it (settings.py `removal`)
  POST /api/settings/restore      {id, preview | base, wbase?}: wbase for the file saved with it
  POST /api/settings/password     {new} -> a new dashboard password (everyone out)
  POST /api/restart               Restart to apply
  GET  /api/settings/devices      inventory.yaml's devices, the kinds and what each can do,
                                  the logins by name, the devices watched in lanowl's state
  POST /api/settings/device       {ip | null, device | null, login?, preview | base + sbase,
                                  how}: a device, and its own login (secrets.yaml); `device:
                                  null` removes it, with what goes with it
  POST /api/settings/migrate      the devices watched in lanowl's state, into inventory.yaml
  POST /api/settings/mac          {ip}: the MAC the network gives it now, and where from
  POST /api/settings/secret       {op: login | token | remove, name, user?, how?, value?,
                                  preview | base}: secrets.yaml, write-only
  POST /api/settings/site         {key | null, site: {name, nets, router, criticality} | null,
                                  preview | base}: a site of `sites.list`, added, changed or
                                  removed (config.yaml)
  POST /api/settings/site/nets    {router}: the networks a router is on, read over its login —
                                  what "Make it a site" proposes
  GET  /api/settings/webhook      the webhook's status alone (webhook.py), for the Webhook
                                  section's line while it is open
  POST /api/settings/webhook/test one test message to the saved webhook address, now, whether
                                  the webhook is on or not: {ok, status, said}
  GET  /api/settings/lanowl       lanowl itself: its version, the latest release GitHub named, the
                                  last check, whether the updater answers, the last update
  POST /api/settings/lanowl/check Check now: ask GitHub (not when self_update.check is off)
  POST /api/settings/lanowl/update  Update now: the one word "update" to the updater, which
                                  alone decides what that does (updater.py); only when a newer
                                  release is known
  GET  /api/setup                 does the first-run setup apply (no devices, or the example's)
  POST /api/setup/router          {dhcp_source, credentials, user?, password?} -> logged in?
                                  how many leases? (a typed login is tried, not written)
  POST /api/setup/find            {with_router, the router as above}: Find my devices — the
                                  router's lists, one ping sweep, a few ports on each (identify.py)
  POST /api/setup/try             {ip, kind, user, password | token, how}: a device's login,
                                  tried the way lanowl will use it (trylogin.py); never written
  POST /api/setup/telegram        {token} -> the bot's name (getMe)
  POST /api/setup/telegram/chats  {token, offset} -> the chats that wrote to it (getUpdates)
  POST /api/setup/telegram/hello  {token, chat_id} -> one line to that chat
  POST /api/setup/write           {devices, router?, logins?, telegram?, timezone?,
                                   preview | bases}: secrets.yaml, config.yaml,
                                  inventory.yaml: all of them or none
  POST /api/setup/claim           {code, password}: the first password, from the setup code

A secret the page sends is checked, written, and never sent back: no route answers with one,
and nothing here logs one.
"""
from __future__ import annotations

import asyncio
import html
import ipaddress
import json
import logging
import os
import re
import time
from urllib.parse import urlsplit

from . import access, schema
from .checks import _exec
from .login import COOKIE, MAX_LEN, MIN_LEN, SESSION_S, hash_password
from .model import in_loop, scan_deny
from .settings import RESTART, digest, parsed
from .yamledit import load, not_yaml

log = logging.getLogger("lanowl.settingsweb")

try:
    from aiohttp import web  # type: ignore
except Exception:  # pragma: no cover
    web = None

CRITS = ("critical", "high", "warning", "low", "info")
CHECKS = ("icmp", "tcp", "http", "snmp", "arp", "link", "lease")
_IP = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
_LOGIN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")      # a login's name in secrets.yaml
_TG_TOKEN = re.compile(r"^\d{3,15}:[A-Za-z0-9_-]{20,64}$")
SECRET_MAX = 1024
# a kind guessed from a maker's name (oui.py), for the first-run list: a guess, marked as one
GUESS = (("mikrotik", "mikrotik"), ("routerboard", "mikrotik"), ("shelly", "shelly"),
         ("allterco", "shelly"), ("reolink", "reolink"), ("ubiquiti", "unifi"),
         ("raspberry", "linux"), ("synology", "linux"), ("qnap", "linux"),
         ("nabu casa", "homeassistant"), ("gl.inet", "openwrt"), ("gl technologies", "openwrt"))


def guess_kind(vendor: str) -> str:
    v = (vendor or "").lower()
    return next((k for m, k in GUESS if m in v), "")


def _row(ip: str, mac: str = "") -> dict:
    """A device the setup found, before anything else is known of it."""
    from .oui import vendor
    v = vendor(mac) if mac else ""
    return {"ip": ip, "mac": mac, "name": "", "comment": "", "vendor": v, "kind": guess_kind(v), "static": False,
            "status": "", "last_seen": "", "here": False, "how": []}


def _octets(ip: str) -> tuple:
    return tuple(int(o) for o in ip.split("."))


def _clean_backup(b: dict) -> tuple:
    """(backup dict, "") or (None, why): what a device's `backup:` may hold."""
    from .backups import path_problem, vm_problem
    extra = [k for k in b if k not in ("paths", "sudo", "snapshot", "name")]
    if extra:
        return None, f"backup has no {extra[0]!r}: paths, sudo, snapshot, name"
    out = {}
    if "paths" in b:
        ps = b["paths"]
        if not isinstance(ps, list) or not all(isinstance(p, str) and p.strip() for p in ps):
            return None, "backup paths is a list of paths"
        if len(ps) > 200:
            return None, "backup paths holds at most 200 paths"
        for p in ps:
            if len(p) > 4096:
                return None, "a backup path is at most 4096 characters"
            bad = path_problem(p)
            if bad:
                return None, bad
        out["paths"] = ps
    if "sudo" in b:
        if not isinstance(b["sudo"], bool):
            return None, "backup sudo is true or false"
        out["sudo"] = b["sudo"]
    for k in ("snapshot", "name"):
        if k in b:
            if not isinstance(b[k], str):
                return None, f"backup {k} is a name"
            if k == "snapshot" and b[k] and vm_problem(b[k]):
                return None, vm_problem(b[k])
            if k == "name" and len(b[k]) > 100:
                return None, "a backup name is at most 100 characters"
            out[k] = b[k]
    return out, ""


def clean_device(d: dict, kinds: dict) -> tuple:
    """(device, error): what the device form sent, checked and in the example's key order.
    Only the fields the form edits are touched; others the file already had are kept by the
    caller (it merges onto the device as it is)."""
    if not isinstance(d, dict):
        return None, "not a device"
    out = {}
    ip = str(d.get("ip") or "").strip()
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        return None, f"{ip or 'the address'} is not an IP address"
    out["ip"] = ip
    name = " ".join(str(d.get("name") or "").split())[:80]
    if not name:
        return None, "a device needs a name"
    out["name"] = name
    for k in ("mac", "group", "role", "note", "site", "depends_on", "host", "expect_offline", "kind", "credentials"):
        v = d.get(k)
        if v not in (None, ""):
            out[k] = " ".join(str(v).split()) if k != "note" else str(v).strip()
    if "mac" in out and not re.fullmatch(r"([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}", out["mac"]):
        return None, f"{out['mac']} is not a MAC address"
    if "mac" in out:
        out["mac"] = out["mac"].upper().replace("-", ":")
    if "host" in out:                        # the machine a VM runs on (devwatch: its restart, told at once)
        try:
            ipaddress.ip_address(out["host"])
        except ValueError:
            return None, f"host is the address of the machine it runs on, not {out['host']}"
        if out["host"] == ip:
            return None, "a device cannot be its own host"
    crit = str(d.get("criticality") or "low")
    if crit not in CRITS:
        return None, f"criticality is one of {', '.join(CRITS)}"
    out["criticality"] = crit
    if out.get("expect_offline") not in (None, "sun", "day"):
        return None, "expect_offline is sun or day"
    if d.get("debounce_fails") not in (None, ""):
        try:
            out["debounce_fails"] = max(1, int(d["debounce_fails"]))
        except (TypeError, ValueError):
            return None, "debounce_fails is a number"
    if d.get("scan") not in (None, ""):          # the deep scan and the owl's port scans (model.scan_state)
        if not isinstance(d["scan"], bool):
            return None, "scan is true or false"
        out["scan"] = d["scan"]
    if "kind" in out and out["kind"] not in kinds:
        return None, f"no kind {out['kind']!r}: one of {', '.join(sorted(kinds))}"
    man = [m for m in (d.get("manage") or []) if isinstance(m, str)]
    if man:
        can = kinds.get(out.get("kind", ""), [])
        bad = [m for m in man if m not in can]
        if bad:
            return None, f"a {out.get('kind') or 'device with no kind'} cannot {', '.join(bad)}"
        out["manage"] = man
    for k in ("restart", "logs", "reboot", "upgrade", "backup"):
        if isinstance(d.get(k), dict) and d[k]:
            if k == "backup":
                bk, err = _clean_backup(d[k])
                if bk is None:
                    return None, err
                out[k] = bk
            else:
                out[k] = d[k]
    out["checks"], err = _clean_checks(d.get("checks"))
    return (None, err) if err else (_ordered(out, {}), "")


def _clean_checks(raw) -> tuple:
    """(a device's checks, error); a ping when there are none."""
    checks = []
    for c in raw or []:
        if not isinstance(c, dict) or c.get("type") not in CHECKS:
            return None, f"a check is one of {', '.join(CHECKS)}"
        c = {k: v for k, v in c.items() if v not in (None, "")}
        if c["type"] in ("tcp", "http"):
            try:
                c["port"] = int(c.get("port") or (80 if c["type"] == "http" else 0))
            except (TypeError, ValueError):
                return None, "a check's port is a number"
            if not 0 < c["port"] < 65536:
                return None, f"a {c['type']} check needs a port"
        if c["type"] == "http" and "path" in c:
            from .probes import clean_path
            try:
                c["path"] = clean_path(c["path"])
            except ValueError as e:
                return None, f"an http check's {e}"
        if c["type"] == "link" and not (c.get("iface") or c.get("interface")):
            return None, "a link check needs the router port the device hangs off, e.g. ether3"
        checks.append(c)
    return checks or [{"type": "icmp"}], ""


class _Bad(Exception):
    """What the page sent cannot be done, and why, in words for the page."""


def _part(d: dict, key: str) -> dict:
    """A section of a file, or of what the page sent; {} when it is not there or is no section."""
    v = d.get(key)
    return v if isinstance(v, dict) else {}


def _devices(raw: dict) -> list:
    """inventory.yaml's devices, from its data."""
    devs = raw.get("devices")
    return [d for d in devs if isinstance(d, dict)] if isinstance(devs, list) else []


def _choose_features(devs: list, feats: dict, kinds: dict, ha: bool) -> set:
    """What lanowl does with the devices it can log in to: each feature chosen that their kind can
    do, into `devs` (their `manage`). The features some device has now."""
    wanted = [f for k, fs in (("updates", ["updates"]), ("security", ["security"]), ("config", ["config"]),
                              ("approve", ["reboot", "upgrade"])) if feats.get(k) for f in fs]
    on = set()
    for i, d in enumerate(devs):
        reach = d.get("credentials") or d.get("kind") == "shelly" or (d.get("kind") == "homeassistant" and ha)
        can = [f for f in wanted if f in kinds.get(d.get("kind") or "", [])]
        if can and reach and not d.get("manage"):
            devs[i] = _ordered({**d, "manage": can}, {})
            on.update(can)
    return on


class SettingsRoutes:
    def __init__(self, dashboard):
        self.d = dashboard
        self.a = dashboard.a
        self._router_try = 0.0
        self._tried: dict = {}                     # ip -> when its login was last tried
        self._tg_busy = False
        self._wh_try = 0.0                         # when the webhook was last tested

    @property
    def s(self):
        return self.a.settings

    def routes(self, app):
        r = app.router
        r.add_get("/api/settings", self.get)
        r.add_post("/api/settings/plan", self.plan)
        r.add_post("/api/settings/save", self.save)
        r.add_post("/api/settings/restore", self.restore)
        r.add_post("/api/settings/password", self.password)
        r.add_post("/api/restart", self.restart)
        r.add_get("/api/settings/devices", self.devices)
        r.add_post("/api/settings/device", self.device)
        r.add_post("/api/settings/migrate", self.migrate)
        r.add_post("/api/settings/mac", self.mac)
        r.add_post("/api/settings/secret", self.secret)
        r.add_get("/api/settings/webhook", self.webhook_status)
        r.add_post("/api/settings/webhook/test", self.webhook_test)
        r.add_post("/api/settings/site", self.site)
        r.add_post("/api/settings/site/nets", self.site_nets)
        r.add_get("/api/settings/lanowl", self.lanowl)
        r.add_post("/api/settings/lanowl/check", self.lanowl_check)
        r.add_post("/api/settings/lanowl/update", self.lanowl_update)
        r.add_get("/api/setup", self.setup)
        r.add_post("/api/setup/router", self.router)
        r.add_post("/api/setup/find", self.find)
        r.add_post("/api/setup/try", self.try_login)
        r.add_post("/api/setup/telegram", self.tg_check)
        r.add_post("/api/setup/telegram/chats", self.tg_chats)
        r.add_post("/api/setup/telegram/hello", self.tg_hello)
        r.add_post("/api/setup/write", self.write)
        r.add_post("/api/setup/claim", self.claim)

    # --- helpers --------------------------------------------------------------------------
    @staticmethod
    def _j(body, status=200):
        # default=str: a date in a file (`note: 2026-12-01`) is a date for YAML too
        return web.json_response(body, status=status, dumps=lambda o: json.dumps(o, ensure_ascii=False, default=str))

    # --- Settings ---------------------------------------------------------------------------
    async def get(self, request):
        s = self.s
        from .model import model_set
        agent = getattr(self.a, "agent", None)
        # Settings offers the model's own thinking levels. /api/show is a listing — nothing is
        # loaded, no GPU used — so it is asked even while the owner's switch has the model off;
        # only --no-llm (no model for this run at all) skips it.
        if agent is not None and not self.a._no_llm_cli and model_set(self.a.cfg):
            await agent.think_levels()
        view = s.view()
        sec = view["files"]["secrets"]
        out = {"ok": True, **view, **s.values(),
               "secrets": {**secrets_view(self.a.cfg, self.a.inv), "file": sec, "base": sec["base"]},
               "restart": {"waiting": self.a.restart_blockers(), "since": self.a._started,
                           "answering": int(getattr(getattr(self.a, "chat", None), "answering", 0) or 0)},
               "login": {"on": bool(self.d.login and self.d.login.on),
                         "source": self.d.login.source if self.d.login else ""},
               "sites": sites_view(s.files["config"].data(), s.files["inventory"].data())}
        wh = getattr(self.a, "webhook", None)
        if wh is not None:
            out["webhook"] = wh.status()           # what the Webhook section's line says
        return self._j(out)

    @staticmethod
    def _file_ops(body: dict) -> tuple:
        """(file, operations, error) of a change to config.yaml or inventory.yaml. Never of
        secrets.yaml: that one is written login by login, token by token (`secret`)."""
        name = str(body.get("file") or "")
        if name not in RESTART or not isinstance(body.get("ops"), list):
            return "", [], "bad request"
        ops, err = _ops(body["ops"])
        if not err and any(tuple(o["path"][:len(h)]) == h[:len(o["path"])] for o in ops for h in schema.HASHES
                           if name == "config"):
            err = "the password has a button of its own"
        return name, ops, err

    async def plan(self, request):
        name, ops, err = self._file_ops(await self.d._body(request) or {})
        if err:
            return self._j({"ok": False, "error": err}, 400)
        p = self.s.plan_inventory(ops) if name == "inventory" else self.s.plan(name, ops)
        p.pop("text", None)
        return self._j(p, 200 if p["ok"] else 409)

    async def save(self, request):
        body = await self.d._body(request) or {}
        name, ops, err = self._file_ops(body)
        if err:
            return self._j({"ok": False, "error": err}, 400)
        if name == "inventory":      # a device that leaves takes its login and host key (settings.py)
            r = self.s.save_inventory(ops, str(body.get("base") or ""), str(body.get("sbase") or ""),
                                      request.remote or "")
        else:
            r = self.s.save(name, ops, str(body.get("base") or ""), request.remote or "")
        return self._j(r, 200 if r["ok"] else 409)

    async def restore(self, request):
        body = await self.d._body(request) or {}
        sid = body.get("id")
        if body.get("preview"):
            p = self.s.restore_plan(sid)
            p.pop("text", None)
            return self._j(p, 200 if p.get("ok") else 409)
        r = self.s.restore(sid, str(body.get("base") or ""), request.remote or "", str(body.get("wbase") or ""))
        r.pop("text", None)
        return self._j(r, 200 if r["ok"] else 409)

    async def password(self, request):
        """A new dashboard password, from Settings: into config.yaml (read-only there: kept in
        the state, like /password's). Every browser is logged out, this one too."""
        body = await self.d._body(request) or {}
        lg = self.d.login
        if lg is None or not lg.on:
            return self._j({"ok": False, "error": "the dashboard's login is switched off"}, 409)
        new = str(body.get("new") or "")
        if not MIN_LEN <= len(new) <= MAX_LEN:
            return self._j({"ok": False, "error": f"a password has {MIN_LEN} characters or more"}, 400)
        hashed = await asyncio.get_running_loop().run_in_executor(None, hash_password, new)
        r = self._write_hash(hashed, request.remote or "", "save")
        if not r["ok"]:
            return self._j(r, 409)
        if not r["in_config"] and lg.cfg_raw:        # config.yaml's wins: another one would open nothing
            return self._j({"ok": False, "error": "the password is in config.yaml (web.password_hash), and lanowl "
                            "cannot write it there: " + (self.s.file_view("config")["why_text"] or r.get("error") or
                            "change it by hand, with lanowl --hash-password")}, 409)
        lg.set_from_page(hashed, r["in_config"])
        resp = self._j({"ok": True, "in_config": r["in_config"]})
        resp.del_cookie(COOKIE, path="/")
        return resp

    def _write_hash(self, hashed: str, ip: str, how: str) -> dict:
        """web.password_hash into config.yaml when it can be written; else {"in_config": False}."""
        f = self.s.files["config"]
        if not f.status()["writable"]:
            return {"ok": True, "in_config": False}
        base = digest(f.read())
        r = self.s.save("config", [{"op": "set", "path": ["web", "password_hash"], "value": hashed}],
                        base, ip, how=how)
        if r.get("why") == "check":       # a check that fails over a password is no reason to keep it out
            return {"ok": True, "in_config": False, "error": r["error"]}
        return {**r, "in_config": bool(r.get("ok"))}

    async def restart(self, request):
        r = self.a.request_restart(request.remote or "the dashboard")
        return self._j(r, 200 if r["ok"] else 409)

    # --- lanowl itself: its releases and the updater ----------------------------------------------
    async def lanowl(self, request):
        from .selfupdate import updater_call
        su = self.a.selfupdate
        up = await updater_call("status", timeout=3)
        return self._j({"ok": True, **su.view(),
                        "updater": {"answering": bool(up.get("ok")), "absent": bool(up.get("absent")),
                                    "busy": bool(up.get("busy")), "docker": up.get("docker"),
                                    "version": up.get("version") or "", "error": "" if up.get("ok") else up.get("error") or ""}})

    async def lanowl_check(self, request):
        su = self.a.selfupdate
        if not su.check_on:
            return self._j({"ok": False, "error": "the check is switched off (self_update.check in config.yaml)"}, 409)
        v = await su.check()
        return self._j({"ok": not v["error"], **v, **({"error": v["error"]} if v["error"] else {})})

    async def lanowl_update(self, request):
        r = await self.a.selfupdate.update_now(request.remote or "the dashboard")
        return self._j(r, 200 if r.get("ok") else 409)

    # --- sites ----------------------------------------------------------------------------
    async def site(self, request):
        """A site of `sites.list`, from Settings → Sites or a router's page ("Make it a site"):
        checked here (site_list), then saved like any change of config.yaml."""
        body = await self.d._body(request) or {}
        if body.get("site") is not None and not isinstance(body.get("site"), dict):
            return self._j({"ok": False, "error": "bad request"}, 400)
        new, err = site_list(self.s.files["config"].data(), self.s.files["inventory"].data(),
                             str(body.get("key") or "") or None, body.get("site"))
        if err:
            return self._j({"ok": False, "error": err}, 400)
        ops = [{"op": "set", "path": ["sites", "list"], "value": new}] if new else \
            [{"op": "del", "path": ["sites", "list"]}]
        if body.get("preview"):
            p = self.s.plan("config", ops)
            p.pop("text", None)
            return self._j(p, 200 if p["ok"] else 409)
        r = self.s.save("config", ops, str(body.get("base") or ""), request.remote or "")
        r.pop("text", None)
        return self._j(r, 200 if r["ok"] else 409)

    async def site_nets(self, request):
        """What a site made from this router should hold: the networks of the router's own
        addresses, read over its login (RouterOS `/ip address`, OpenWrt `ip addr`), except the
        one lanowl reaches it through — a tunnel's network holds other routers too — and the
        router's own address as a /32. {"nets", "how"} ("read", or "guess" when it could not be
        read: its /24 on lanowl's own side, else only the /32)."""
        from .model import on_main_side
        body = await self.d._body(request) or {}
        ip = str(body.get("router") or "").strip()
        dev = self.a.inv.get(ip) if _IP.match(ip) else None
        if dev is None:
            return self._j({"ok": False, "error": "not one of your devices"}, 400)
        kind = str(dev.attrs.get("kind") or "")
        nets, how, said = site_nets_guess(self.a.cfg, ip), "guess", ""
        acc = getattr(self.a, "access", None)
        if acc is not None and kind in SITE_ROUTERS and acc.login(ip) is not None:
            if kind == "mikrotik":
                rc, out, err = await acc.ssh(ip, "/ip address print terse without-paging", user_suffix="+ct", timeout_s=20)
            else:
                rc, out, err = await acc.ssh(ip, "ip -4 -o addr show", timeout_s=20)
            if rc == 0:
                got = router_nets(ip, out)
                if got:
                    nets, how = got, "read"
            else:
                said = (err or out or "").strip().splitlines()[-1][:160] if (err or out) else "no answer"
        return self._j({"ok": True, "nets": nets, "how": how, "said": said,
                        "main_side": on_main_side(self.a.cfg, ip)})

    # --- devices --------------------------------------------------------------------------
    def _kinds(self) -> dict:
        """kind -> the features it can do (kinds.py), the owner's profiles included."""
        from .kinds import KINDS, FEATURE_OP, FEATURES
        out = {k: [f for f in FEATURES if f in v or (k == "linux")] for k, v in KINDS.items()}
        for kind, prof in (getattr(self.a.kinds, "profiles", {}) or {}).items():
            ops = getattr(prof, "ops", {}) or {}
            out[kind] = [f for f, op in FEATURE_OP.items() if op in ops]
        return out

    def _key_kinds(self) -> list:
        """The kinds a login by lanowl's ssh key can serve: linux, and the owner's profiles
        (ssh commands). Every other built-in kind logs in with a password (kinds.py)."""
        from .kinds import KINDS
        return [k for k in self._kinds() if k == "linux" or k not in KINDS]

    async def devices(self, request):
        from .kinds import FEATURES, SWITCH
        raw, inv = self.s.files["inventory"].data(), self.s.file_view("inventory")
        logins = access.shared(self.a.cfg).data()["logins"]
        used = {}
        for dev in _devices(raw):
            if dev.get("credentials"):
                used.setdefault(str(dev["credentials"]), []).append(str(dev.get("name") or dev.get("ip")))
        sites = getattr(self.a, "sites", None)
        fcfg = self.s.files["config"].data()
        watched = []
        if sites is not None:
            for ip, w in (sites.rec.get("watch") or {}).items():
                dev = self.a.inv.get(ip)
                watched.append({"ip": ip, "name": dev.name if dev else w.get("name"), "mac": w.get("mac"),
                                "site": w.get("site")})
        return self._j({"ok": True, "base": inv["base"], "devices": raw.get("devices") or [],
                        "groups": inv_groups(raw), "kinds": self._kinds(), "key_kinds": self._key_kinds(),
                        "features": FEATURES, "scan_deny": sorted(scan_deny(fcfg)),
                        # as the file says now (a save shows at once), and as lanowl runs
                        "switches": _switches(fcfg), "running": _switches(self.a.cfg), "switch_names": SWITCH,
                        "logins": [{"name": n, "type": ("key + password" if lg.key and lg.password else
                                                        "key" if lg.key else "password"),
                                    "how": "key" if lg.key else "password", "user": lg.user,
                                    "used": used.get(n, [])}
                                   for n, lg in sorted(logins.items())],
                        "secrets": {"writable": self.s.files["secrets"].status()["writable"],
                                    "public_key": public_key(self.a.cfg),
                                    "ha_token": bool(access.token(self.a.cfg, "homeassistant"))},
                        "watched": watched, "status": inv})

    def _device_ops(self, body: dict, raw: dict) -> tuple:
        devs = raw.get("devices") or []
        old_ip = body.get("ip")
        idx = next((i for i, x in enumerate(devs) if isinstance(x, dict) and str(x.get("ip")) == str(old_ip)), None) \
            if old_ip else None
        if old_ip and idx is None:
            return None, f"{old_ip} is not in inventory.yaml"
        if body.get("device") is None:
            return ([{"op": "remove", "path": ["devices", idx]}], "") if idx is not None else (None, "nothing to remove")
        dev, err = clean_device(body["device"], self._kinds())
        if err:
            return None, err
        others = {str(x.get("ip")) for i, x in enumerate(devs) if isinstance(x, dict) and i != idx}
        if dev["ip"] in others:
            return None, f"{dev['ip']} is in inventory.yaml already"
        parents = {str(x.get("ip")): str(x.get("depends_on") or "") for i, x in enumerate(devs)
                   if isinstance(x, dict) and i != idx}
        if in_loop(dev["ip"], {**parents, dev["ip"]: dev.get("depends_on", "")}):
            return None, (f"{dev['name']} would be reached through itself: {dev['depends_on']} is "
                          + ("its own address" if dev["depends_on"] == dev["ip"] else "behind it already"))
        if idx is None:
            return [{"op": "insert", "path": ["devices"], "value": dev}], ""
        # the fields the form does not edit stay as the file has them
        kept = {k: v for k, v in devs[idx].items() if k not in _FORM_KEYS}
        return [{"op": "set", "path": ["devices", idx], "value": {**_ordered(dev, kept)}}], ""

    def _device_login(self, body: dict) -> tuple:
        """(secrets ops, error) of the device form's own login: {name, user, how, password}.
        The device then names it (`credentials:`). A login as it already is: no op."""
        lg = body.get("login")
        if not isinstance(lg, dict) or not isinstance(body.get("device"), dict):
            return [], ""
        name = str(lg.get("name") or "").strip()
        if not _LOGIN.match(name):
            return None, "a login's name is letters, digits, - . and _"
        if not self.s.files["secrets"].status()["writable"]:
            return None, "secrets.yaml cannot be written by lanowl: " + \
                self.s.files["secrets"].status()["why"]
        have = _part(self.s.files["secrets"].data(), "logins")
        ops, err = login_op(name, {"user": lg.get("user"), "how": lg.get("how"), "value": lg.get("password")},
                            have.get(name))
        if err.startswith("nothing to save"):
            ops, err = [], ""
        if err:
            return None, f"its login: {err}"
        body["device"]["credentials"] = name
        return ops, ""

    async def device(self, request):
        body = await self.d._body(request) or {}
        sops, err = self._device_login(body)
        if err:
            return self._j({"ok": False, "error": err}, 400)
        # Home Assistant: its token with it, and its address from the device (access.ha_url)
        ha_tok = str(body.get("ha_token") or "").strip()
        dev = body.get("device") if isinstance(body.get("device"), dict) else {}
        if ha_tok:
            if dev.get("kind") != "homeassistant" or not _IP.match(str(dev.get("ip") or "")) or len(ha_tok) > SECRET_MAX:
                return self._j({"ok": False, "error": "a token goes with a homeassistant device"}, 400)
            sops = list(sops or []) + [{"op": "set", "path": ["tokens", "homeassistant"], "value": ha_tok}]
        text = self.s.files["inventory"].read()
        ops, err = self._device_ops(body, self.s.files["inventory"].data())
        if err:
            return self._j({"ok": False, "error": err}, 400)
        if body.get("device") is None:        # Remove: the device, and what goes with it (settings.py)
            if body.get("preview"):
                p = self.s.plan_inventory(ops, text)
                p.pop("text", None)
                return self._j(p, 200 if p["ok"] else 409)
            r = self.s.save_inventory(ops, str(body.get("base") or ""), str(body.get("sbase") or ""),
                                      request.remote or "")
            return self._j(r, 200 if r["ok"] else 409)
        if body.get("preview"):
            plans = self.s.plan_all(([("secrets", sops)] if sops else []) + [("inventory", ops)])
            p, sp = plans["inventory"], plans.get("secrets")
            p.pop("text", None)
            if sp:
                sp.pop("text", None)
                p["secrets"] = sp
                p["ok"] = p["ok"] and sp["ok"]
                if not sp["ok"]:
                    p["error"] = sp.get("error")
            return self._j(p, 200 if p["ok"] else 409)
        how = "watch" if body.get("how") == "watch" else "save"
        was = "inventory" in self.s.pending()
        saved = self.s.save_all(([("secrets", sops, str(body.get("sbase") or ""))] if sops else [])
                                + [("inventory", ops, str(body.get("base") or ""))], request.remote or "", how=how)
        r = next((x for x in saved.values() if not x["ok"]), None) or saved["inventory"]
        r.pop("text", None)
        sites = getattr(self.a, "sites", None)
        if r["ok"] and not body.get("ip") and dev.get("ip") and sites is not None \
                and (sites.rec.get("watch") or {}).pop(str(dev["ip"]), None) is not None:
            sites._save()     # watched from a site's list until now: inventory.yaml has it, as Move does
        url = f"http://{dev.get('ip')}:8123"
        c = self.s.files["config"]
        if r["ok"] and ha_tok and str(_part(c.data(), "access").get("ha_url") or "") != url:
            rc = self.s.save("config", [{"op": "set", "path": ["access", "ha_url"], "value": url}], digest(c.read()),
                             request.remote or "")
            if not rc["ok"]:
                r["warning"] = f"Home Assistant's address was not written: {rc.get('error')}"
        if r["ok"] and how == "watch" and await self._watch_now(body["device"]):
            self.s.applied("inventory", was)          # watched from now on: nothing waits for a restart
        return self._j(r, 200 if r["ok"] else 409)

    async def _watch_now(self, dev: dict) -> bool:
        """Watch: written to inventory.yaml, and pinged from now on, as before — no restart.
        Probed at once, so the page shows it now and not at the next sweep. False for one that
        lanowl runs with already: what changed of it waits for the restart."""
        from .model import inventory_from
        d, _ = clean_device(dev, self._kinds())
        if not d or self.a.inv.get(d["ip"]) is not None:
            return False
        self.a.inv.add(inventory_from({"devices": [d]}, "").devices[0])
        probe = getattr(self.a, "probe_now", None)
        if callable(probe):
            try:
                await probe(d["ip"])
                return True
            except Exception:
                log.warning("settings: the first probe of %s failed", d["ip"], exc_info=True)
        refresh = getattr(self.a, "refresh_report", None)
        if callable(refresh):
            refresh()
        return True

    async def mac(self, request):
        """The MAC the network gives an address now (Sites.find_mac): the device form fills it
        in, or offers it. An address of a private network only: a ping goes to it."""
        body = await self.d._body(request) or {}
        ip = str(body.get("ip") or "").strip()
        try:
            ok = bool(_IP.match(ip)) and ipaddress.ip_address(ip).is_private
        except ValueError:
            ok = False
        if not ok:
            return self._j({"ok": False, "said": "an address of your own network"}, 400)
        sites = getattr(self.a, "sites", None)
        if sites is None:
            return self._j({"ok": False, "said": "lanowl is still starting"}, 503)
        try:
            r = await asyncio.wait_for(sites.find_mac(ip), 40)
        except asyncio.TimeoutError:
            r = {"said": "the router did not answer in time"}
        return self._j({"ok": bool(r.get("mac")), "ip": ip, **r})

    async def migrate(self, request):
        """The devices Watch kept in lanowl's state before it wrote inventory.yaml: moved there
        in one save, then out of the state."""
        body = await self.d._body(request) or {}
        sites = self.a.sites
        rows = []
        for ip, w in list((sites.rec.get("watch") or {}).items()):
            dev = self.a.inv.get(ip)
            if dev is None:
                continue
            a = dev.attrs or {}
            d = {"ip": ip, "name": dev.name, "mac": str(w.get("mac") or "").upper(), "group": dev.group,
                 "criticality": dev.criticality}
            if w.get("site") and w["site"] != "home":
                d["site"] = w["site"]
                if a.get("depends_on"):
                    d["depends_on"] = a["depends_on"]
                d["debounce_fails"] = int(a.get("debounce_fails") or 5)
            d["checks"] = [{"type": "icmp"}]
            rows.append(d)
        if not rows:
            return self._j({"ok": False, "error": "nothing to move"}, 409)
        text = self.s.files["inventory"].read()
        have = {str(x.get("ip")) for x in _devices(self.s.files["inventory"].data())}
        ops = [{"op": "insert", "path": ["devices"], "value": d} for d in rows if d["ip"] not in have]
        if body.get("preview"):
            p = self.s.plan("inventory", ops, text) if ops else {"ok": True, "diff": [], "changes": [], "problems": [],
                                                               "base": digest(text)}
            p.pop("text", None)
            return self._j(p, 200 if p["ok"] else 409)
        r = self.s.save("inventory", ops, str(body.get("base") or ""), request.remote or "") if ops else \
            {"ok": True, "changes": []}
        if r["ok"]:
            for d in rows:
                sites.rec["watch"].pop(d["ip"], None)
            sites._save()
        return self._j(r, 200 if r["ok"] else 409)

    # --- secrets.yaml, write-only ---------------------------------------------------------
    def _secret_ops(self, body: dict, raw: dict) -> tuple:
        """(ops, error) of one Secrets save: a login set or replaced, a token set or replaced,
        a login taken out (not while something still names it)."""
        op, name = str(body.get("op") or ""), str(body.get("name") or "").strip()
        logins = _part(raw, "logins")
        value = body.get("value")
        value = "" if value is None else str(value)
        if len(value) > SECRET_MAX or "\x00" in value:
            return None, "that value is too long"
        if op == "token":
            if name not in access.TOKENS:
                return None, f"no token {name!r}: one of {', '.join(access.TOKENS)}"
            if not value.strip():
                return None, "paste the token"
            if name == "telegram" and not _TG_TOKEN.match(value.strip()):
                return None, "a bot's token looks like 123456:ABC-DEF…: a number, a colon, then letters"
            if name == "webhook_url":
                try:
                    u = urlsplit(value.strip())
                    good = u.scheme in ("http", "https") and bool(u.hostname) and not re.search(r"\s", value.strip())
                except ValueError:
                    good = False
                if not good:
                    return None, "an address looks like https://host/path: http or https, a host, no spaces"
            if name == "webhook" and re.search(r"[\x00-\x20\x7f]", value.strip()):
                return None, "a bearer token has no spaces or line breaks"
            return [{"op": "set", "path": ["tokens", name], "value": value.strip()}], ""
        if not _LOGIN.match(name):
            return None, "a login's name is letters, digits, - . and _"
        if op == "remove":
            if name not in logins:
                return None, f"secrets.yaml has no login {name!r}"
            users = login_users(self.a.cfg, self.a.inv, raw).get(name)
            if users:
                return None, f"{name} is used by {', '.join(users[:5])}: give {'it' if len(users) == 1 else 'them'} another login first"
            return [{"op": "del", "path": ["logins", name]}], ""
        if op != "login":
            return None, "bad request"
        return login_op(name, body, logins.get(name))

    async def secret(self, request):
        body = await self.d._body(request) or {}
        f = self.s.files["secrets"]
        text = f.read()
        ops, err = self._secret_ops(body, f.data())
        if err:
            return self._j({"ok": False, "error": err}, 400)
        if body.get("preview"):
            p = self.s.plan("secrets", ops, text)
            p.pop("text", None)
            return self._j(p, 200 if p["ok"] else 409)
        r = self.s.save("secrets", ops, str(body.get("base") or ""), request.remote or "")
        r.pop("text", None)
        return self._j(r, 200 if r["ok"] else 409)

    async def webhook_status(self, request):
        """What the Webhook section's line says, polled while it is open: a delivery or a failure
        shows without a reload. Never the address."""
        wh = getattr(self.a, "webhook", None)
        if wh is None:
            return self._j({"ok": False, "error": "lanowl is still starting"}, 503)
        return self._j({"ok": True, "webhook": wh.status()})

    async def webhook_test(self, request):
        """Settings → Webhook → Send test notification: one message to the address as saved,
        straight away and not through the queue. The address comes from secrets.yaml or the
        environment, never from the request. One a 3 seconds: each is a message on someone's
        phone."""
        wh = getattr(self.a, "webhook", None)
        if wh is None:
            return self._j({"ok": False, "status": None, "said": "lanowl is still starting"}, 503)
        now = time.time()
        if now - self._wh_try < 3:
            return self._j({"ok": False, "status": None, "said": "a moment: the last test was just now"}, 429)
        self._wh_try = now
        r = await wh.test()
        log.info("settings: the webhook tested: %s", "delivered" if r["ok"] else "not delivered")
        return self._j(r)

    # --- the first-run setup ------------------------------------------------------------
    def _needed(self) -> str:
        """"empty" (no devices), "example" (still the example's seven), or ""."""
        raw, broken = parsed(self.s.files["inventory"].read())
        devs = _devices(raw)
        if not devs:
            return "" if broken else "empty"         # broken by hand is not new
        ex = schema.example_path("inventory.example.yaml")
        try:
            with open(ex, encoding="utf-8") as f:
                exd = [str(d.get("ip")) for d in _devices(load(f.read()) or {})]
        except OSError:
            exd = []
        return "example" if exd and sorted(str(d.get("ip")) for d in devs) == sorted(exd) else ""

    async def setup(self, request):
        from .firstrun import env_tz
        mk = self.a.cfg.get("mikrotik") or {}
        name = access.service_login_name(self.a.cfg, "mikrotik")
        lg = access.service_login(self.a.cfg, "mikrotik")
        d = access.shared(self.a.cfg).data()
        tok, where = access.token_from(self.a.cfg, "telegram")
        return self._j({"ok": True, "needed": self._needed(), "dhcp_source": mk.get("dhcp_source") or "",
                        "credentials": name, "login_set": bool(lg.user and lg.password),
                        "login_user": lg.user or "",
                        "secrets_path": access.secrets_path(self.a.cfg),
                        "logins": [{"name": n, "user": x.user, "how": "key" if x.key else "password"}
                                   for n, x in sorted(d["logins"].items())],
                        "groups": inv_groups(self.s.files["inventory"].data()),
                        "telegram": {"token": bool(tok), "where": where,
                                     "chat_id": str((self.a.cfg.get("telegram") or {}).get("chat_id") or "")},
                        "timezone": str(self.a.cfg.get("timezone") or ""), "tz_env": env_tz(),
                        "public_key": public_key(self.a.cfg),
                        "lan_ip": lan_ip(request, self.a.cfg), "gateway": gateway(lan_ip(request, self.a.cfg)),
                        "key_kinds": self._key_kinds(),
                        "files": {k: f.status() for k, f in self.s.files.items()},
                        "bases": {k: digest(f.read()) for k, f in self.s.files.items()}})

    def _router_cfg(self, body: dict) -> tuple:
        """A copy of the config with the router the setup page typed: (cfg, error)."""
        import copy
        src = router_url(str(body.get("dhcp_source") or ""))
        if src is None:
            return None, "the router's address is its IP address or name, e.g. 192.168.88.1 (or https://192.168.88.1)"
        name = str(body.get("credentials") or "").strip() or "router-read"
        cfg = copy.deepcopy({k: v for k, v in self.a.cfg.items()})
        cfg.setdefault("mikrotik", {})
        cfg["mikrotik"] = {**(cfg.get("mikrotik") or {}), "dhcp_source": src, "credentials": name}
        return cfg, ""

    @staticmethod
    def _typed(body: dict):
        """The router's login as the page typed it, or None: tried, never kept here."""
        u, p = str(body.get("user") or "").strip(), body.get("password")
        p = "" if p is None else str(p)
        if u and p and len(u) <= 128 and len(p) <= SECRET_MAX:
            return access.Login(u, p)
        return None

    async def _rest(self, cfg: dict, path: str, lg=None):
        from . import probes
        lg = lg or access.service_login(cfg, "mikrotik")
        mk = cfg["mikrotik"]
        return await probes.mikrotik_rest(mk["dhcp_source"], path, lg.user, lg.password,
                                          bool(mk.get("verify_tls", False)), 8000)

    async def router(self, request):
        body = await self.d._body(request) or {}
        cfg, err = self._router_cfg(body)
        if err:
            return self._j({"ok": False, "error": err}, 400)
        name = cfg["mikrotik"]["credentials"]
        typed = self._typed(body)
        lg = typed or access.service_login(cfg, "mikrotik")
        if not (lg.user and lg.password):
            path = access.secrets_path(cfg)
            sf = access.shared(cfg)
            why = (f"{path} could not be read: {sf.error}" if sf.error else
                   "type the router user's name and password" if self.s.files["secrets"].status()["writable"] else
                   f"{path} has no login {name!r} with a user and a password yet" if os.path.exists(path) else
                   f"there is no {path}")
            return self._j({"ok": False, "login": False, "name": name, "path": path, "error": why})
        if not cfg["mikrotik"]["dhcp_source"]:
            return self._j({"ok": False, "login": True, "error": "type the router's address"})
        now = time.time()
        if now - self._router_try < 3:     # one try at a time: each refused one is a line in the router's log
            return self._j({"ok": False, "login": True, "error": "a moment: the last try was just now"}, 429)
        self._router_try = now
        r = await self._rest(cfg, "system/resource", lg)
        if not r.ok:
            where = "the user and the password" if typed else "its password in secrets.yaml"
            why = (f"the router refused the login (HTTP 401): check {where}, and on the router that "
                   "this user may log in from lanowl's address" if r.detail == "mikrotik http 401"
                   else f"the router did not answer as a MikroTik: {r.detail}")
            return self._j({"ok": False, "login": True, "user": lg.user, "error": why})
        res = r.data.get("json") or {}
        res = res[0] if isinstance(res, list) and res else res
        leases = await self._rest(cfg, "ip/dhcp-server/lease", lg)
        n = len(leases.data.get("json") or []) if leases.ok else 0
        return self._j({"ok": True, "login": True, "user": lg.user, "version": (res or {}).get("version", ""),
                        "board": (res or {}).get("board-name", ""), "leases": n,
                        "can_write": await self._can_write(cfg, lg)})

    async def _can_write(self, cfg: dict, lg):
        """May this router user change the router? Its group's policy, as RouterOS gives it
        (write, policy, reboot, password not denied with "!"). None when it cannot be read."""
        from urllib.parse import quote
        u = await self._rest(cfg, f"user?name={quote(lg.user)}", lg)
        rows = u.data.get("json") if u.ok else None
        if not isinstance(rows, list) or not rows or not isinstance(rows[0], dict):
            return None
        grp = str(rows[0].get("group") or "")
        g = await self._rest(cfg, f"user/group?name={quote(grp)}", lg)
        gr = g.data.get("json") if g.ok else None
        if not isinstance(gr, list) or not gr or not isinstance(gr[0], dict):
            return None
        pol = {p.strip() for p in str(gr[0].get("policy") or "").split(",")}
        return bool(pol & {"write", "policy", "reboot", "password"})

    async def _router_rows(self, cfg: dict, typed) -> dict:
        """The router's lists, as rows: its DHCP leases, and the devices with a fixed address its
        ARP table holds on the main network (no lease, so no DHCP list shows them: switches,
        access points, cameras, servers)."""
        from .discovery import held, static_from_arp
        r = await self._rest(cfg, "ip/dhcp-server/lease", typed)
        if not r.ok:
            return {"ok": False, "error": f"the router's DHCP list could not be read: {r.detail}"}
        leases = [x for x in r.data.get("json") or [] if isinstance(x, dict)]
        rows = []
        for x in leases:
            ip, mac = held(x)
            if not _IP.match(ip) or x.get("disabled") == "true":
                continue
            rows.append({**_row(ip, mac.upper()), "name": str(x.get("host-name") or x.get("comment") or ""),
                         "comment": str(x.get("comment") or ""),
                         "static": x.get("dynamic") == "false", "status": str(x.get("status") or ""),
                         "last_seen": str(x.get("last-seen") or ""),
                         "here": x.get("status") == "bound", "how": ["DHCP"]})
        nets = arp_nets(cfg)
        arp_error, fixed = "", 0
        if nets:
            a = await self._rest(cfg, "ip/arp", typed)
            if a.ok:
                have = {x["ip"] for x in rows}
                for x in static_from_arp(a.data.get("json") or [], leases, nets):
                    if x["ip"] in have:
                        continue
                    rows.append({**_row(x["ip"], x["mac"]), "static": True, "fixed": True, "here": "ago" in x,
                                 "how": ["ARP"]})
                    fixed += 1
            else:
                arp_error = f"its ARP table could not be read: {a.detail}"
        rows.sort(key=lambda x: _octets(x["ip"]))
        host = re.sub(r"^https?://", "", cfg["mikrotik"]["dhcp_source"]).split(":")[0].split("/")[0]
        return {"ok": True, "router": host, "rows": rows, "fixed": fixed, "arp_error": arp_error,
                "nets": [str(n) for n in nets], "dhcp": len(rows) - fixed}

    async def find(self, request):
        """Find my devices: the router's lists (when its login worked), one ping to every
        address of the main network, then a few ports asked on each (identify.py) — what each
        one is, where it was seen, and why lanowl thinks so. Only on the page's button."""
        from . import identify
        body = await self.d._body(request) or {}
        cfg, err = self._router_cfg(body)
        if err:
            return self._j({"ok": False, "error": err}, 400)
        if body.get("ips") is not None:
            return await self._find_these(body["ips"])
        rows, lines, out = {}, [], {"router": "", "fixed": 0, "arp_error": ""}
        if body.get("with_router") and cfg["mikrotik"]["dhcp_source"]:
            rr = await self._router_rows(cfg, self._typed(body))
            if rr["ok"]:
                out.update({k: rr[k] for k in ("router", "fixed", "arp_error")})
                rows = {x["ip"]: x for x in rr["rows"]}
                lines.append({"t": "the router's DHCP list", "n": rr["dhcp"]})
                lines.append({"t": "its ARP table: the fixed addresses", "n": rr["fixed"],
                              **({"error": rr["arp_error"]} if rr["arp_error"] else {})})
            else:
                lines.append({"t": "the router's lists", "n": 0, "error": rr["error"]})
        net, why = sweep_net(cfg, cfg["mikrotik"]["dhcp_source"] if body.get("with_router") else "",
                             lan_ip(request, self.a.cfg))
        out["swept"], out["swept_why"] = net, why if net else ""
        if net:
            alive, macs, serr = await self._fping(net)
            lines.append({"t": f"one ping to every address of {net}", "n": len(alive), **({"error": serr} if serr else {})})
            for ip in alive:
                row = rows.setdefault(ip, _row(ip, macs.get(ip, "")))
                row["here"] = True
                row["how"].append("ping")
        else:
            lines.append({"t": "the ping sweep", "n": 0, "error": why})
        if not rows:
            return self._j({"ok": False, "error": "; ".join(x.get("error", "") for x in lines if x.get("error"))
                            or "nothing answered", "lines": lines}, 409)
        found = sorted(rows.values(), key=lambda x: _octets(x["ip"]))
        for x in found:
            x["guess"] = x["kind"]                     # the maker's guess, if the ports say nothing
        await identify.find(found)
        for x in found:
            x["kind"] = x["kind"] or x["guess"]
        lines.append({"t": "asked each one on a few ports: what it is", "n": len(found)})
        return self._j({"ok": True, "rows": self._mark_watched(found), "lines": lines, **out})

    async def _find_these(self, ips):
        """Add a device by address: those ones, asked alone."""
        from . import identify
        if not isinstance(ips, list) or not 0 < len(ips) <= 16 or not all(isinstance(x, str) and _private(x) for x in ips):
            return self._j({"ok": False, "error": "an address of your home network, like 192.168.88.70"}, 400)
        found = [{**_row(ip), "guess": "", "static": True, "how": ["added"]} for ip in ips]
        await identify.find(found)
        for x in found:
            if x["group"] == "unknown":            # asked for by hand: watched, not "don't know yet"
                x["group"] = "misc"
        return self._j({"ok": True, "rows": self._mark_watched(found)})

    def _mark_watched(self, rows: list) -> list:
        watched = {d.ip for d in self.a.inv.devices}
        for x in rows:
            x["watched"] = x["ip"] in watched
        return rows

    async def try_login(self, request):
        """Try: one login the way lanowl will log in to that kind, the device's own answer quoted
        (trylogin.py). Nothing is written. One try per device every 3 seconds: each refused one
        is a line in the device's log, and some lock the account after a few."""
        from . import trylogin
        body = await self.d._body(request) or {}
        ip, kind = str(body.get("ip") or "").strip(), str(body.get("kind") or "")
        if not _IP.match(ip) or kind not in self._kinds():
            return self._j({"ok": False, "said": "bad request"}, 400)
        now = time.time()
        if now - self._tried.get(ip, 0) < 3:
            return self._j({"ok": False, "said": "a moment: the last try was just now"}, 429)
        self._tried[ip] = now
        how, own = str(body.get("how") or "password"), ""
        if body.get("login"):                      # a login secrets.yaml has: tried as it is there
            lg = access.shared(self.a.cfg).data()["logins"].get(str(body["login"]))
            if lg is None:
                return self._j({"ok": False, "said": f"there is no login {body['login']!r}"})
            body = {**body, "user": lg.user, "password": lg.password}
            # by its key where lanowl goes in by it (kinds.py), even when it has a password for sudo
            how = "key" if lg.key and (kind in self._key_kinds() or not lg.password) else "password"
            own = lg.key if lg.key != "default" else ""
        key = (own or access.ssh_key(self.a.cfg)) if how == "key" else None
        if how == "key" and not key:
            return self._j({"ok": False, "said": "lanowl has no ssh key yet"})
        acc = getattr(self.a, "access", None) or access.Access(self.a.cfg, self.a.inv)
        r = await trylogin.try_login(acc, kind, ip, str(body.get("user") or "").strip()[:128],
                                     str(body.get("password") or "")[:SECRET_MAX], str(body.get("token") or "")[:SECRET_MAX], key)
        log.info("setup: %s's login tried (%s): %s", ip, kind, "accepted" if r.get("ok") else "refused")
        return self._j(r)

    async def _fping(self, net: str) -> tuple:
        """(addresses that answered one ping, {ip: mac} from this machine's ARP table, error)."""
        rc, out, err = await _exec(["fping", "-a", "-q", "-r", "1", "-t", "300", "-g", net], 60)
        if rc not in (0, 1, 2):            # 1 and 2: some did not answer; anything else: it did not ping
            return [], {}, f"the ping sweep did not run: {(err or out).strip()[-160:] or f'fping ended with {rc}'}"
        alive = [x for x in out.split() if _IP.match(x)]
        macs = {}
        try:
            with open("/proc/net/arp", encoding="ascii") as f:
                for ln in f.read().splitlines()[1:]:
                    p = ln.split()
                    if len(p) >= 4 and p[3] != "00:00:00:00:00:00":
                        macs[p[0]] = p[3].upper()
        except OSError:
            pass
        return alive, macs, ""

    # --- Telegram, from the setup: the token, then /start -----------------------------------
    async def _tg(self, token: str, method: str, params: dict = None, timeout: float = 15) -> dict:
        """One Bot API call: its JSON answer, or {"ok": False, "description": why}. The token is
        in the URL Telegram asks for, and nowhere else: not in a log line, not in an answer."""
        import aiohttp
        try:
            async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=timeout)) as sess:
                async with sess.post(f"https://api.telegram.org/bot{token}/{method}", json=params or {}) as r:
                    j = await r.json(content_type=None)
                    return j if isinstance(j, dict) else {"ok": False, "description": f"HTTP {r.status}"}
        except asyncio.TimeoutError:
            return {"ok": False, "description": "Telegram did not answer in time"}
        except Exception as e:
            return {"ok": False, "description": f"Telegram could not be reached: {type(e).__name__}"}

    @staticmethod
    def _tg_token(body: dict) -> str:
        t = str(body.get("token") or "").strip()
        return t if _TG_TOKEN.match(t) else ""

    def _tg_mine(self, token: str) -> bool:
        """lanowl itself already reads this bot's messages (a second reader gets 409)."""
        return bool(token) and token == access.token(self.a.cfg, "telegram") and \
            bool(getattr(getattr(self.a, "poller", None), "enabled", False))

    async def tg_check(self, request):
        body = await self.d._body(request) or {}
        token = self._tg_token(body)
        if not token:
            return self._j({"ok": False, "error": "a bot's token looks like 123456:ABC-DEF…: a number, a colon, "
                                                  "then letters. @BotFather gives it"}, 400)
        j = await self._tg(token, "getMe")
        if not j.get("ok"):
            return self._j({"ok": False, "error": f"Telegram answered: {str(j.get('description') or '?')[:200]}"})
        me = j.get("result") or {}
        return self._j({"ok": True, "user": str(me.get("username") or ""), "name": str(me.get("first_name") or ""),
                        "mine": self._tg_mine(token)})

    async def tg_chats(self, request):
        """Who wrote to the bot: a long poll of its updates (20 s), the chats in them. The
        page calls it again until the owner picks one, for up to five minutes."""
        body = await self.d._body(request) or {}
        token = self._tg_token(body)
        if not token:
            return self._j({"ok": False, "error": "no token"}, 400)
        if self._tg_mine(token):
            return self._j({"ok": False, "error": "lanowl already reads this bot's messages: its chat is "
                                                  "telegram.chat_id in Settings"}, 409)
        if self._tg_busy:
            return self._j({"ok": False, "busy": True, "error": "already listening"}, 429)
        self._tg_busy = True
        try:
            params = {"timeout": 20, "allowed_updates": ["message"]}
            try:
                if body.get("offset"):
                    params["offset"] = int(body["offset"])
            except (TypeError, ValueError):
                pass
            j = await self._tg(token, "getUpdates", params, timeout=30)
        finally:
            self._tg_busy = False
        if not j.get("ok"):
            return self._j({"ok": False, "error": f"Telegram answered: {str(j.get('description') or '?')[:200]}"})
        chats, offset = {}, int(body.get("offset") or 0) if str(body.get("offset") or "").isdigit() else 0
        for u in j.get("result") or []:
            offset = max(offset, int(u.get("update_id") or 0) + 1)
            m = u.get("message") or {}
            c = m.get("chat") or {}
            if "id" not in c:
                continue
            who = c.get("title") or " ".join(x for x in (c.get("first_name"), c.get("last_name")) if x) or \
                c.get("username") or str(c["id"])
            chats[str(c["id"])] = {"id": str(c["id"]), "type": str(c.get("type") or ""), "name": str(who)[:80],
                                   "username": str(c.get("username") or ""), "text": str(m.get("text") or "")[:40],
                                   "at": int(m.get("date") or 0)}
        return self._j({"ok": True, "chats": list(chats.values()), "offset": offset})

    async def tg_hello(self, request):
        body = await self.d._body(request) or {}
        token, chat = self._tg_token(body), str(body.get("chat_id") or "").strip()
        if not token or not re.fullmatch(r"-?\d{1,20}", chat):
            return self._j({"ok": False, "error": "bad request"}, 400)
        j = await self._tg(token, "sendMessage", {"chat_id": chat, "text": "🦉 lanowl found this chat. Finish the "
                                                  "setup on the dashboard: alerts and answers come here."})
        if not j.get("ok"):
            return self._j({"ok": False, "error": f"Telegram answered: {str(j.get('description') or '?')[:200]}"})
        return self._j({"ok": True})

    async def write(self, request):
        """The setup's last step: the logins and the bot's token into secrets.yaml, the router,
        the chat and the time zone into config.yaml, the picked devices into inventory.yaml (the
        example's devices out). In that order — a device's features may need what config.yaml
        gets here (Home Assistant's address) — and all of them or none (Settings.save_all)."""
        body = await self.d._body(request) or {}
        try:
            w = self._setup_ops(body)
        except _Bad as e:
            return self._j({"ok": False, "error": str(e)}, 400)
        files = [(n, w[n]) for n in ("secrets", "config", "inventory") if w[n]]
        if body.get("preview"):
            plans = self.s.plan_all(files)
            for p in plans.values():
                p.pop("text", None)
            out = {"ok": all(p["ok"] for p in plans.values()), **{n: plans.get(n) for n in ("secrets", "config", "inventory")}}
            return self._j(out, 200 if out["ok"] else 409)
        bases, ip = _part(body, "bases"), request.remote or ""
        r = self.s.save_all([(n, ops, str(bases.get(n) or "")) for n, ops in files], ip, how="setup", tell=False)
        bad = next((x for x in r.values() if not x["ok"]), None)
        if bad:
            return self._j({"ok": False, **bad, "done": [n for n, x in r.items() if x["ok"]]}, 409)
        if r:
            await self._tell_setup(setup_line(w["devices"], cfg_router=w["router"], chat=bool(w["chat"]), ip=ip),
                                   w["token"], w["chat"])
        return self._j({"ok": True, **r})

    def _setup_ops(self, body: dict) -> dict:
        """What the setup's last page asks for: {"secrets", "config", "inventory": each file's
        operations, "devices", "router": its address changes, "token", "chat"}. _Bad: what is wrong."""
        kinds, devs = self._kinds(), []
        for d in body.get("devices") if isinstance(body.get("devices"), list) else []:
            dev, err = clean_device(d, kinds)
            if err:
                raise _Bad(f"{(d.get('ip') if isinstance(d, dict) else '') or '?'}: {err}")
            devs.append(dev)
        if len({d["ip"] for d in devs}) != len(devs):
            raise _Bad("the same address twice")
        router, tg, ha = _part(body, "router"), _part(body, "telegram"), _part(body, "ha")
        token, chat = self._tg_token(tg), str(tg.get("chat_id") or "").strip()
        if tg.get("token") and not token:
            raise _Bad("the bot's token does not look like one")
        if chat and not re.fullmatch(r"-?\d{1,20}", chat):
            raise _Bad("a chat id is a number")
        ha_ip, ha_tok = str(ha.get("ip") or "").strip(), str(ha.get("token") or "").strip()
        if ha_tok and (not _IP.match(ha_ip) or len(ha_tok) > SECRET_MAX):
            raise _Bad("Home Assistant: its address and its token")
        on = _choose_features(devs, _part(body, "features"), kinds, bool(ha_tok))
        sops = self._setup_logins(router, _part(body, "logins"), {str(d["credentials"]) for d in devs if d.get("credentials")})
        for name, tok in (("telegram", token), ("homeassistant", ha_tok)):
            if tok and tok != access.token(self.a.cfg, name):
                sops.append({"op": "set", "path": ["tokens", name], "value": tok})
        cops = self._setup_config(router, chat, str(body.get("timezone") or "").strip(),
                                  f"http://{ha_ip}:8123" if ha_tok else "", on)
        # the example's devices leave, the owner's stay
        have = _devices(self.s.files["inventory"].data())
        example = self._needed() == "example"
        iops = [{"op": "remove", "path": ["devices", i]} for i in range(len(have) - 1, -1, -1)] if example else []
        keep = set() if example else {str(x.get("ip")) for x in have}
        iops += [{"op": "insert", "path": ["devices"], "value": d} for d in devs if d["ip"] not in keep]
        return {"secrets": sops, "config": cops, "inventory": iops, "devices": devs, "token": token, "chat": chat,
                "router": any(o["path"] == ["mikrotik", "dhcp_source"] and o["value"] for o in cops)}

    def _setup_logins(self, router: dict, logins: dict, used: set) -> list:
        """secrets.yaml's operations: the router's login as typed, and the new logins the devices use."""
        have = _part(self.s.files["secrets"].data(), "logins")
        rname, typed = str(router.get("credentials") or "").strip() or "router-read", self._typed(router)
        todo = [(rname, {**router, "how": "password"}, "the router's login")] if typed else []
        todo += [(str(n), lg if isinstance(lg, dict) else {}, f"login {n}") for n, lg in logins.items()
                 if n in used and not (typed and n == rname)]
        out = []
        for name, lg, what in todo:
            if not _LOGIN.match(name):
                raise _Bad(f"{what}: its name is letters, digits, - . and _")
            ops, err = login_op(name, {"user": lg.get("user"), "how": lg.get("how"), "value": lg.get("password")},
                                have.get(name))
            if err:
                raise _Bad(f"{what}: {err}")
            out += ops
        return out

    def _setup_config(self, router: dict, chat: str, tz: str, ha_url: str, on: set) -> list:
        """config.yaml's operations; `on`: the features some device uses now, whose sections are
        switched on with them."""
        from .firstrun import env_tz, valid_tz
        cur = self.s.files["config"].data()
        want = []
        for k in ("dhcp_source", "credentials"):
            if k in router:
                v = str(router.get(k) or "").strip().rstrip("/")
                if k == "dhcp_source" and v:
                    v = router_url(v)
                    if v is None:
                        raise _Bad("the router's address is its IP address or name, e.g. 192.168.88.1")
                want.append((("mikrotik", k), v))
        if chat:
            want.append((("telegram", "chat_id"), chat))
        if ha_url:
            want.append((("access", "ha_url"), ha_url))
        out = [{"op": "set", "path": [sec, k], "value": v} for (sec, k), v in want
               if v != str(_part(cur, sec).get(k) or "")]
        if tz and valid_tz(tz) and not env_tz() and not str(cur.get("timezone") or "").strip():
            out.append({"op": "set", "path": ["timezone"], "value": tz})
        for sec, fs in (("updates", {"updates"}), ("exposure", {"security"}), ("configwatch", {"config"}),
                        ("actions", {"reboot", "upgrade"})):
            if on & fs and not _part(cur, sec).get("enabled"):
                out.append({"op": "set", "path": [sec, "enabled"], "value": True})
                if sec == "actions":
                    out.append({"op": "set", "path": ["actions", "mode"], "value": "live"})
        return out

    async def _tell_setup(self, line: str, token: str, chat: str):
        """The setup's one Telegram line. Telegram is often set up by this very write, before
        lanowl runs with it: then it goes with the bot and the chat just written."""
        if getattr(self.a, "no_telegram", False):
            log.info("telegram suppressed (--no-telegram) [setup]: %s", line)
            return
        running = str((self.a.cfg.get("telegram") or {}).get("chat_id") or "") and access.token(self.a.cfg, "telegram")
        if running and not (token and chat):
            self.a._emit_telegram("digest", line)
            return
        if not (token and chat):
            log.info("setup: no Telegram to tell: %s", line)
            return
        j = await self._tg(token, "sendMessage", {"chat_id": chat, "text": line, "parse_mode": "HTML"})
        if j.get("ok"):
            log.info("setup: told on Telegram: %s", line)
            rec = getattr(self.a, "_on_event", None)        # in the Timeline with every other line it sent
            if callable(rec):
                import json
                rec("telegram", None, json.dumps({"channel": "digest", "text": line[:20000], "to": ["telegram"]},
                                                 ensure_ascii=False))
        else:
            log.warning("setup: the Telegram line was not sent (%s): %s", str(j.get("description") or "?")[:120], line)

    def _welcome_tz(self, tz: str, ip: str):
        """The time zone the welcome page offered, from the browser: into config.yaml and in
        use at once, so the log, the digests and the dashboard read local time from the first
        minute — unless TZ in the environment, or the file, already says one."""
        from .firstrun import apply_timezone, env_tz, valid_tz
        if not tz or not valid_tz(tz) or env_tz() or str(self.a.cfg.get("timezone") or "").strip():
            return
        f = self.s.files["config"]
        if not f.status()["writable"]:
            return
        was = "config" in self.s.pending()
        r = self.s.save("config", [{"op": "set", "path": ["timezone"], "value": tz}], digest(f.read()), ip,
                        how="setup", tell=False)
        if r.get("ok"):
            self.a.cfg["timezone"] = tz
            apply_timezone(self.a.cfg)
            self.s.applied("config", was)
            log.info("time zone %s, from the browser that set the password", tz)

    async def claim(self, request):
        """The first page of a new install: the setup code, then the password. Open without a
        login — that is the point — and only while there is no password."""
        lg = self.d.login
        if lg is None or not lg.on or not lg.needed:
            return self._j({"ok": False, "why": "none"}, 409)
        body = await self.d._body(request) or {}
        pw = str(body.get("password") or "")
        async with self.d._login_lock:
            r = lg.code_ok(str(body.get("code") or ""), request.remote or "")
            if not r["ok"]:
                return self._j(r, 403)
            if not MIN_LEN <= len(pw) <= MAX_LEN:
                return self._j({"ok": False, "why": "short"}, 400)
            hashed = await asyncio.get_running_loop().run_in_executor(None, hash_password, pw)
            w = self._write_hash(hashed, request.remote or "", "setup")
            if not w.get("in_config") and lg.cfg_raw:      # the file's broken hash wins: this one would open nothing
                return self._j({"ok": False, "why": "config", "error": "config.yaml has a web.password_hash that is not "
                                "one, and lanowl cannot write the file: empty it there, then restart lanowl"}, 409)
            token = lg.set_from_page(hashed, bool(w.get("in_config")), keep_in=True)
            self._welcome_tz(str(body.get("timezone") or "").strip(), request.remote or "")
        resp = self._j({"ok": True, "in_config": bool(w.get("in_config"))})
        from .web import _https
        resp.set_cookie(COOKIE, token, max_age=SESSION_S, path="/", httponly=True, samesite="Lax",
                        secure=_https(request))
        log.warning("dashboard: password set with the setup code, from %s", request.remote or "?")
        return resp


# the keys the device form edits; anything else a device has in the file is kept as it is
_FORM_KEYS = {"ip", "name", "mac", "group", "criticality", "role", "note", "site", "depends_on", "host",
              "expect_offline", "debounce_fails", "scan", "kind", "credentials", "manage", "restart", "logs",
              "reboot", "upgrade", "backup", "checks"}


def _switches(cfg: dict) -> dict:
    """feature -> its switch is on (kinds.SWITCH), with lanowl's own default when the file leaves
    it out. `logs` is on when either reader is: hourly (devwatch), or a Linux machine's auth log
    by lanowl's key (hostlog) — `lanowl --check` says which, per device."""
    from .kinds import SWITCH, switched_on
    out = {f: switched_on(cfg, sw) for f, sw in SWITCH.items()}
    out["logs"] = out["logs"] or switched_on(cfg, "hostlog")
    return out


def setup_line(devs: list, cfg_router: bool, chat: bool, ip: str) -> str:
    """The setup's Telegram message: the header, then what it set and what happens next."""
    n = len(devs)
    nl = sum(1 for d in devs if d.get("credentials"))
    bits = [f"{n} device{'' if n == 1 else 's'}" + (f" ({nl} with a login)" if nl else "")] if n else []
    bits += ["the router's DHCP list"] if cfg_router else []
    bits += ["this chat"] if chat else []
    where = f" ({html.escape(ip)})" if ip else ""
    return (f"🦉 <b>lanowl is set up</b> from the dashboard{where}\n\n" + (", ".join(bits) or "its files")
            + ".\nIt restarts now, then watches them.")


def arp_nets(cfg: dict) -> list:
    """Where the router's ARP table means the main network: the main site's own networks
    (sites.list), else the router's /24 — as the running lanowl reads it (sites.py)."""
    from .model import MAIN_SITE, router_lan
    home = next((x for x in ((cfg or {}).get("sites") or {}).get("list") or []
                 if isinstance(x, dict) and str(x.get("key")) == MAIN_SITE), None) or {}
    out = []
    for n in home.get("nets") or []:
        try:
            net = ipaddress.ip_network(str(n), strict=False)
        except ValueError:
            continue
        if net.version == 4 and net.prefixlen < 32:
            out.append(net)
    return out or router_lan(cfg)


def router_url(text: str):
    """The router's REST address as typed: "192.168.88.1", "router.lan:8080" or a whole
    http(s):// address. http:// when none is said. None: not an address."""
    t = text.strip().rstrip("/")
    if not t:
        return ""
    if not re.match(r"^https?://", t, re.I):
        t = "http://" + t
    try:
        u = urlsplit(t)
        good = bool(u.hostname) and (u.port is None or u.port > 0)
    except ValueError:                    # half a bracket, a port that is none
        good = False
    return t if good and re.match(r"^https?://[A-Za-z0-9.\-\[\]:]+$", t, re.I) else None


def _private(ip: str) -> bool:
    """A home network's address (RFC 1918): not loopback, not a documentation range."""
    from .model import is_lan
    return is_lan(ip)


def lan_ip(request, cfg: dict) -> str:
    """lanowl's address on the home network, as the devices see it: the address this page was
    opened at (behind Docker's NAT the container's own address is not the one the router
    sees), else the one lanowl found for itself. "" when neither is a LAN address."""
    from .web import host_name
    host = host_name(request) if request is not None else ""
    if _private(host):
        return host
    me = str(((cfg or {}).get("observer") or {}).get("host_ip") or "")
    return me if _private(me) else ""


def default_gateway() -> str:
    """The default route's gateway, from /proc/net/route ("" off Linux)."""
    try:
        with open("/proc/net/route", encoding="ascii") as f:
            for ln in f.read().splitlines()[1:]:
                p = ln.split()
                if len(p) >= 3 and p[1] == "00000000" and p[2] != "00000000":
                    return str(ipaddress.IPv4Address(int(p[2], 16).to_bytes(4, "little")))
    except (OSError, ValueError):
        pass
    return ""


def gateway(me: str) -> dict:
    """Where the router most likely is: the default gateway when it is on lanowl's own
    network ({"how": "found"}), else that network's .1 ({"how": "guess"}). {} with no network."""
    if not me:
        return {}
    net = ipaddress.ip_network(me + "/24", strict=False)
    gw = default_gateway()
    if gw and ipaddress.ip_address(gw) in net and gw != me:
        return {"ip": gw, "how": "found"}
    guess = str(net.network_address + 1)
    return {"ip": guess, "how": "guess"} if guess != me else {}


def sweep_net(cfg: dict, router: str, me: str) -> tuple:
    """(network, why) the setup's sweep pings: the main site's network when sites.list names
    one, else the /24 the router is on, else lanowl's own /24. Only a private network of 1024
    addresses or fewer; ("", why not) otherwise."""
    from urllib.parse import urlparse
    from .model import MAIN_SITE, router_host
    home = next((x for x in ((cfg or {}).get("sites") or {}).get("list") or []
                 if isinstance(x, dict) and str(x.get("key")) == MAIN_SITE), None) or {}
    for n in home.get("nets") or []:
        try:
            net = ipaddress.ip_network(str(n), strict=False)
        except ValueError:
            continue
        if net.version == 4 and _private(str(net.network_address)) and net.num_addresses <= 1024:
            return str(net), "the main site's network"
    host = (urlparse(router).hostname if router else "") or router_host(cfg)
    if _private(host or ""):
        return str(ipaddress.ip_network(host + "/24", strict=False)), "the router's network"
    if me:
        return str(ipaddress.ip_network(me + "/24", strict=False)), "lanowl's own network"
    return "", ("lanowl cannot tell which network is yours: open this page at lanowl's address "
                "(e.g. http://192.168.88.20:8088), or type your router's address above")


def _ordered(dev: dict, kept: dict) -> dict:
    from .settings import DEVICE_ORDER
    both = {**kept, **dev}
    keys = [k for k in DEVICE_ORDER if k in both] + [k for k in both if k not in DEVICE_ORDER]
    return {k: both[k] for k in keys}


def _ops(raw) -> tuple:
    """The page's operations, checked: set and del on a path of names (no list indexes from
    the page into config.yaml)."""
    import yaml
    out = []
    for o in raw:
        if not isinstance(o, dict) or o.get("op") not in ("set", "del") or not isinstance(o.get("path"), list) \
                or not o["path"] or not all(isinstance(k, str) and k for k in o["path"]):
            return None, "bad operation"
        if o["op"] == "set" and isinstance(o.get("yaml"), str):
            # a field edited as YAML (a list of maps, a catalog): parsed here, never by the page
            try:
                v = yaml.safe_load(o["yaml"]) if o["yaml"].strip() else None
            except Exception as e:
                return None, f"{'.'.join(o['path'])}: {not_yaml(e)}"
            out.append({"op": "set", "path": o["path"], "value": v})
            continue
        out.append({"op": o["op"], "path": o["path"], **({"value": o.get("value")} if o["op"] == "set" else {})})
    return out, ""


# --- sites: sites.list in config.yaml (sites.py reads it at start) ----------------------------
HOME = "home"
SITE_ROUTERS = {"mikrotik": "routeros", "openwrt": "openwrt"}    # a device's kind -> its site's
SITE_KEYS = ("key", "name", "nets", "router", "kind", "criticality")


def router_nets(ip: str, text: str) -> list:
    """From a router's own address list (RouterOS `print terse`, or `ip -4 -o addr`): the
    networks it serves, without the one lanowl reaches it through (a tunnel's), and its own
    address as a /32."""
    try:
        me = ipaddress.ip_address(ip)
    except ValueError:
        return []
    nets = []
    for ln in (text or "").splitlines():
        m = re.search(r"(?:address=|inet )(\d{1,3}(?:\.\d{1,3}){3}/\d{1,2})", ln)
        if not m or re.match(r"\s*\d+\s+[A-Z]*X[A-Z]*\s", ln):      # RouterOS: X, a disabled address
            continue
        try:
            n = ipaddress.ip_interface(m.group(1)).network
        except ValueError:
            continue
        if n.is_loopback or n.prefixlen >= 32 or me in n or not _private(str(n.network_address)):
            continue
        if str(n) not in nets:
            nets.append(str(n))
    return nets + [f"{ip}/32"] if nets else []


def site_nets_guess(cfg: dict, ip: str) -> list:
    """Without the router's own list: its /24 when it sits on lanowl's own side, else only its
    address (/32) — never a tunnel's whole network."""
    from .model import on_main_side
    if on_main_side(cfg, ip):
        return [str(ipaddress.ip_network(ip + "/24", strict=False))]
    return [f"{ip}/32"]


def _site_nets(s) -> list:
    out = []
    for n in (s.get("nets") or []) if isinstance(s, dict) else []:
        try:
            out.append(ipaddress.ip_network(str(n), strict=False))
        except ValueError:
            pass
    return out


def sites_view(raw_cfg: dict, raw_inv: dict) -> dict:
    """What Settings → Sites and a router's page show, from the files as they are now (a save
    waits for a restart): every site, the main one first even when the file does not name it,
    and the inventory's routers — which site each is the router of, if any."""
    from .model import main_lans, on_main_side, router_host
    raw_cfg = raw_cfg if isinstance(raw_cfg, dict) else {}
    lst = [s for s in ((raw_cfg.get("sites") or {}).get("list") or []) if isinstance(s, dict)]
    out = []
    for s in lst:
        k = str(s.get("key") or "")
        out.append({"key": k, "name": str(s.get("name") or k), "nets": [str(n) for n in s.get("nets") or []],
                    "router": str(s.get("router") or ""), "kind": str(s.get("kind") or ""),
                    "criticality": str(s.get("criticality") or ("low" if k == HOME else "info")),
                    "home": k == HOME, "in_file": True})
    if not any(x["home"] for x in out):
        out.insert(0, {"key": HOME, "name": "Home", "nets": [], "router": "", "kind": "", "criticality": "low",
                       "home": True, "in_file": False})
    out.sort(key=lambda x: not x["home"])
    home = next(x for x in out if x["home"])
    main = router_host(raw_cfg)
    routers = []
    for d in (raw_inv or {}).get("devices") or [] if isinstance(raw_inv, dict) else []:
        if isinstance(d, dict) and str(d.get("kind") or "") in SITE_ROUTERS:
            ip = str(d.get("ip") or "")
            routers.append({"ip": ip, "name": str(d.get("name") or ip), "group": str(d.get("group") or ""),
                            "kind": str(d.get("kind")), "login": bool(d.get("credentials")),
                            "main": ip == main, "main_side": on_main_side(raw_cfg, ip),
                            "site": next((x["key"] for x in out if x["router"] == ip), "")})
    # the main site's networks when the file names none: what main_lans falls back to
    return {"list": out, "routers": routers, "main_router": main,
            "home_default": [] if home["nets"] else [str(n) for n in main_lans(raw_cfg)]}


def _ipv4(s: str) -> bool:
    try:
        return _IP.match(s) is not None and ipaddress.ip_address(s).version == 4
    except ValueError:
        return False


def _site_key(name: str, taken: set) -> str:
    base = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")[:28] or "site"
    if base == HOME:
        base = "home-2"
    k, i = base, 2
    while k in taken:
        k, i = f"{base}-{i}", i + 1
    return k


def _typed_nets(raw) -> tuple:
    """(a site's networks as the page sent them — a list, or typed with commas — error)."""
    nets = []
    for n in re.split(r"[,\s]+", raw) if isinstance(raw, str) else raw:
        n = str(n).strip()
        if not n:
            continue
        try:
            net = ipaddress.ip_network(n if "/" in n else n + "/32", strict=False)
        except ValueError:
            return [], f"{n} is not a network: write it like 192.168.0.0/24"
        if net.version != 4:
            return [], f"{n}: IPv4 networks only"
        if str(net) not in nets:
            nets.append(str(net))
    return nets, ""


def _site_router(router: str, home: bool, was: dict, others: list, raw_inv: dict, main: str) -> tuple:
    """(what kind of router a site's is, error). `was`: the site as the file has it."""
    if not _ipv4(router):
        return "", f"{router} is not an address: the router's, like 192.168.0.1"
    if home:
        return "", "the main site's router is the one lanowl reads the DHCP list from (mikrotik.dhcp_source)"
    if router == str(was.get("router") or "") and was.get("kind"):
        return str(was["kind"]), ""       # as the file has it: written by hand, perhaps
    dev = next((d for d in _devices(raw_inv or {}) if str(d.get("ip")) == router), None)
    if dev is None:
        return "", (f"{router} is not in inventory.yaml: add it in Settings → Devices first, "
                    "as a mikrotik or an openwrt, with its login")
    kind = SITE_ROUTERS.get(str(dev.get("kind") or ""), "")
    if not kind:
        return "", (f"{dev.get('name') or router} is {'a ' + str(dev['kind']) if dev.get('kind') else 'a device with no kind'}: "
                    "lanowl reads a site's DHCP list from a mikrotik or an openwrt")
    if router == main:
        return "", f"{router} is the main router: its networks are the main site's"
    s = next((s for s in others if str(s.get("router") or "") == router), None)
    return (kind, "") if s is None else ("", f"{router} is {s.get('name') or s.get('key')}'s router already")


def site_list(raw_cfg: dict, raw_inv: dict, key, site) -> tuple:
    """(the new `sites.list`, error): the site `key` (None: a new one) set to `site`
    {name, nets, router, criticality}, or removed (`site` None). The main site ("home") is
    kept: its name and networks change, it has no router of its own (that is
    mikrotik.dhcp_source) and is never removed. A key never changes: lanowl's state names
    sites by it. The keys a file's entry has beyond the form's stay as they are."""
    from .model import router_host
    raw_cfg = raw_cfg if isinstance(raw_cfg, dict) else {}
    cur = [dict(s) for s in ((raw_cfg.get("sites") or {}).get("list") or []) if isinstance(s, dict)]
    idx = next((i for i, s in enumerate(cur) if str(s.get("key")) == key), None) if key else None
    home = key == HOME
    main = router_host(raw_cfg)
    if key and idx is None and not home:
        return None, f"there is no site {key} in config.yaml"
    others = [s for i, s in enumerate(cur) if i != idx]
    if site is None and not key:
        return None, "which site?"
    if site is None:
        if home:
            return None, "the main site stays: change its name or its networks instead"
        return others, ""
    was = cur[idx] if idx is not None else {}
    name = re.sub(r"\s+", " ", str(site.get("name") or "")).strip()
    if not name or len(name) > 40:
        return None, "Give the site a name, up to 40 characters"
    nets, err = _typed_nets(site.get("nets") or [])
    if err:
        return None, err
    if not nets and not home:
        return None, "A site needs its network: the addresses on its side, like 192.168.0.0/24"
    taken = next(((n, s) for s in others for n in _site_nets(s) if str(n) in nets), None)
    if taken:
        return None, f"{taken[0]} is {taken[1].get('name') or taken[1].get('key')}'s already"
    router = str(site.get("router") or "").strip()
    kind, err = _site_router(router, home, was, others, raw_inv, main) if router else ("", "")
    if err:
        return None, err
    if main and not home and _ipv4(main):
        n = next((n for n in nets if ipaddress.ip_address(main) in ipaddress.ip_network(n)), None)
        if n:
            return None, f"{n} holds the main router, {main}: those are the main site's addresses"
    if router and not any(ipaddress.ip_address(router) in ipaddress.ip_network(n) for n in nets):
        return None, f"{router} is not on {', '.join(nets)}: add the address lanowl reaches it at, {router}/32"
    crit = str(site.get("criticality") or ("low" if home else "info"))
    if crit not in CRITS:
        return None, f"criticality is one of {', '.join(CRITS)}"
    k = HOME if home else str(was.get("key") or "") or _site_key(name, {str(s.get("key")) for s in cur} | {HOME})
    entry = {"key": k, "name": name, **({"nets": nets} if nets else {}),
             **({"router": router, "kind": kind} if router else {}),
             **({"criticality": crit} if not home or crit != "low" else {})}
    entry.update({f: v for f, v in was.items() if f not in SITE_KEYS})
    if idx is not None:
        cur[idx] = entry
    elif home:
        cur.insert(0, entry)
    else:
        cur.append(entry)
    return cur, ""


def inv_groups(raw: dict) -> list:
    """Every group inventory.yaml knows: its `groups:` section, then each one a device uses (a
    group made on a device's page lives only there)."""
    raw = raw if isinstance(raw, dict) else {}
    named = list((raw.get("groups") or {}).keys()) if isinstance(raw.get("groups"), dict) else []
    used = [str(d.get("group")) for d in raw.get("devices") or [] if isinstance(d, dict) and d.get("group")]
    return list(dict.fromkeys(str(g) for g in named + used))


def login_op(name: str, body: dict, old) -> tuple:
    """(ops, error): a login set as the page sent it — {user, how: password | key, value}.
    A password left empty keeps the one the file has. With lanowl's key, a password the login
    already had (for sudo) is kept."""
    user = str(body.get("user") or "").strip()
    how = str(body.get("how") or "password")
    value = body.get("value")
    value = "" if value is None else str(value)
    old = old if isinstance(old, dict) else {}
    if not user or len(user) > 128 or any(c in user for c in "\r\n\x00"):
        return None, "type the user lanowl logs in as"
    if len(value) > SECRET_MAX or "\x00" in value:
        return None, "that password is too long"
    if how == "key":
        new = {"user": user, "key": old.get("key") if isinstance(old.get("key"), str) and old.get("key") else True}
        pw = value or (str(old.get("password")) if old.get("key") and old.get("password") else "")
        if pw:
            new["password"] = pw
    elif how == "password":
        pw = value or str(old.get("password") or "")
        if not pw:
            return None, "type its password"
        new = {"user": user, "password": pw}
    else:
        return None, "a login is a password or lanowl's key"
    if new == old:
        return None, "nothing to save: type a new password, or change the user"
    return [{"op": "set", "path": ["logins", name], "value": new}], ""


def login_users(cfg: dict, inv, raw: dict) -> dict:
    """login name -> what names it: devices (by name), the `devices:` map, the router, MQTT."""
    used: dict = {}
    for dev in (inv.devices if inv is not None else []):
        n = str(dev.attrs.get("credentials") or "")
        if n:
            used.setdefault(n, []).append(dev.name)
    for ip, n in ((raw or {}).get("devices") or {}).items() if isinstance((raw or {}).get("devices"), dict) else ():
        used.setdefault(str(n), []).append(str(ip))
    if (cfg.get("mikrotik") or {}).get("dhcp_source"):
        used.setdefault(access.service_login_name(cfg, "mikrotik"), []).append("the router's login, for reading it")
    if (cfg.get("mqtt") or {}).get("host"):
        used.setdefault(access.service_login_name(cfg, "mqtt"), []).append("the MQTT broker")
    return used


def public_key(cfg: dict) -> str:
    key = access.ssh_key(cfg)
    return access._public_key(key) if key and os.path.exists(key) else ""


def secrets_view(cfg: dict, inv) -> dict:
    """secrets.yaml by name: what is set, what is missing, what uses it. Never a value."""
    f = access.shared(cfg)
    d = f.data()
    used = login_users(cfg, inv, d)
    logins = [{"name": n, "set": True, "type": "key + password" if lg.key and lg.password else
               "key" if lg.key else "password", "how": "key" if lg.key else "password", "user": lg.user,
               "used_by": used.get(n, [])} for n, lg in sorted(d["logins"].items())]
    missing = [{"name": n, "set": False, "used_by": u} for n, u in sorted(used.items()) if n not in d["logins"]]
    tokens = []
    for name, need in (("telegram", (cfg.get("telegram") or {}).get("chat_id")),
                       ("homeassistant", (cfg.get("access") or {}).get("ha_url")),
                       ("webhook_url", (cfg.get("webhook") or {}).get("enabled")),
                       ("webhook", False)):         # a bearer token: optional, most receivers want none
        _, where = access.token_from(cfg, name)
        tokens.append({"name": name, "set": bool(where), "where": where, "needed": bool(need)})
    key = access.ssh_key(cfg)
    return {"path": f.path, "error": f.error, "exists": os.path.exists(f.path), "logins": logins + missing,
            "tokens": tokens, "ssh_key": {"path": key, "exists": bool(key) and os.path.exists(key),
                                          "public": public_key(cfg)}}
