"""Backups of the network's machines, onto a disk of the owner's.

  - what: every machine listed under `backups.machines`, each with the way it is taken (`via`);
  - where: `backups.store` — a Linux host lanowl logs into by its ssh key (a hostlog host), and
    a path on it. A disk of its own is best: not the datastore the VMs it backs up live on;
  - when: day `day` of every month at `at` (the last `keep` kept per machine), and before every
    update (kept `keep_before_days`) — the update is refused if its backup fails; before an apt
    update of a VM on an ESXi host, also a snapshot of the VM, removed after `snapshot_days`;
  - alerts: one Telegram message when a monthly run had a failure, or when a machine has had
    no good backup for two months; the rest is on the Security tab and /backups;
  - Home Assistant: lanowl makes a full backup of its own, copies it across and deletes it on
    HA. HA's own automatic backups are never touched.

NOT ENCRYPTED: these files hold the network's passwords and keys in the clear, readable by
anyone who can read the store's path. Keep that path as private as secrets.yaml.

Layout:   <path>/<machine>/<YYYY-MM-DD_HHMM>_<monthly|before-update|manual|daily>/<files>

How each one is taken (`via`):
    routeros       /export (show-sensitive on RouterOS 7) + a binary /system backup, copied
                   off with scp and deleted from the device (small APs have ~3 MB of flash free)
    homeassistant  `ha backups new` over ssh, streamed across, then `ha backups remove`
    vps            a server reached by lanowl's ssh KEY: its configuration files as one tar
                   (`paths`, or VPS_PATHS), + a state.txt — as root (sudo when the key's user
                   is not root)
    store          the store host itself: `paths` (or STORE_PATHS) tarred ON it, straight onto
                   its own disk — nothing crosses the network
    files          a few paths as a tar, with the machine's login from secrets.yaml
    esxi           the host's configuration bundle + every VM's .vmx
    shellies       every Shelly's settings, scripts, schedules and webhooks, one JSON
    profile        a kind of the owner's own (kinds.py): its profile's `backup` command, its
                   output streamed into one file
    lanowl         lanowl ITSELF: a consistent copy of its database (SQLite's own backup,
                   while it runs), gzipped — history, logbook, memory, actions, conversations,
                   dismissals, Known and Watched, pauses, the update and review records — and a
                   tar of its secrets, its ssh known_hosts and the config it runs with. DAILY
                   at `at`, the last `daily` kept, besides the monthly ones with the others
Everything else streams source → lanowl → `ssh <store> 'cat > file.part'`, and gets its name only
once the source ended well and what arrived is not empty (an archive is read through first): a
file that is there is whole.
"""
from __future__ import annotations

import asyncio
import calendar
import contextlib
import json
import logging
import os
import re
import shlex
import tempfile
import time
from typing import Optional

from . import access
from .checks import _exec
from .gone import drop_rows, managed, say
from .model import last_line, num, parse_json
from .reboot import ros7, ros_export_failed, routeros_field
from .report import _html, blabel
from .reviews import hhmm, month_day, today_at

log = logging.getLogger("lanowl.backups")

RECORD = "backups"
VIAS = ("routeros", "homeassistant", "vps", "store", "files", "esxi", "shellies", "lanowl",
        "profile")
KINDS = ("monthly", "before-update", "manual")
_DIR = re.compile(r"^(\d{4}-\d{2}-\d{2}_\d{4})_(monthly|before-update|manual|daily)$")
STAMP = "%Y-%m-%d_%H%M"
SNAP = "lanowl-before-update-"          # lanowl's own VM snapshots: this, then STAMP
STALE_S = 62 * 86400               # no good backup for two months: worth a message
Q = shlex.quote


def lanowl_files(a) -> list:
    """lanowl's own files, wherever its config puts them, those that exist: config.yaml,
    the inventory, secrets.yaml, the profiles folder, its ssh key and the known hosts."""
    cfg = a.cfg
    key = access.ssh_key(cfg)               # none named: ssh's own, which lanowl does not own
    out = []
    for p in [cfg.get("_path"), getattr(a.inv, "path", ""), access.secrets_path(cfg),
              (cfg.get("profiles") or {}).get("dir"), key, key and key + ".pub",
              a.access.known_hosts, os.path.expanduser("~/.ssh/known_hosts")]:
        p = os.path.abspath(str(p)) if p else ""
        if p and os.path.exists(p) and p not in out:
            out.append(p)
    return out


# a server's configuration (`via: vps`), unless the machine lists its own `paths`
VPS_PATHS = (
    "etc/wireguard etc/rc.local etc/ssh/sshd_config etc/ssh/sshd_config.d "
    "etc/ssh/ssh_host_ed25519_key etc/ssh/ssh_host_ed25519_key.pub etc/ssh/ssh_host_rsa_key "
    "etc/ssh/ssh_host_rsa_key.pub etc/ssh/ssh_host_ecdsa_key etc/ssh/ssh_host_ecdsa_key.pub "
    "root/.ssh root/.bashrc root/.profile etc/sysctl.conf etc/sysctl.d etc/systemd/network "
    "etc/netplan etc/hostname etc/hosts etc/fstab etc/apt/sources.list etc/apt/sources.list.d "
    "etc/apt/apt.conf.d/20auto-upgrades etc/apt/apt.conf.d/50unattended-upgrades "
    "etc/cloud/cloud.cfg etc/cloud/cloud.cfg.d etc/systemd/system etc/default/ufw etc/ufw "
    "etc/iptables var/spool/cron/crontabs etc/cron.d etc/crontab etc/logrotate.d etc/rsyslog.d")
VPS_STATE = ("echo '# wg'; wg show 2>&1; echo '# addresses'; ip -br a; echo '# routes'; ip route; "
             "echo '# firewall'; iptables-save; "
             "echo '# packages'; dpkg-query -W -f '${Package} ${Version}\\n'")
# the store host's own files (`via: store`), unless the machine lists its own `paths`
STORE_PATHS = "etc home root var/spool/cron opt usr/local"
STORE_TAR = ("tar czf {out} --ignore-failed-read --warning=no-file-changed "
             "--exclude=node_modules --exclude='home/*/.cache' "
             "--exclude='home/*/.npm' --exclude='*.log' -C / -- {paths}")
# a few paths as one tar on stdout: a path that is not there is named on stderr (MISSING), and with
# none left it fails instead of sending an empty archive. BusyBox's tar has no --ignore-failed-read.
MISSING = "not there: "
FILES_TAR = ("set --; for p in {paths}; do if [ -e \"$p\" ]; then set -- \"$@\" \"$p\"; "
             "else echo \"" + MISSING + "$p\" >&2; fi; done; "
             "[ $# -gt 0 ] || { echo 'none of its paths is there' >&2; exit 3; }; "
             "o=--ignore-failed-read; tar --help 2>&1 | grep -q -e \"$o\" || o=; tar czf - $o -- \"$@\"")


class BackupError(Exception):
    pass


def path_problem(p) -> str:
    """"" for a backup path tar can take as a file name, else a plain sentence: a name that starts
    with - (after the leading slashes tar is given without) would be read as one of tar's options."""
    if not isinstance(p, str) or not p.strip():
        return "a backup path is a file or folder name"
    if "\0" in p or "\n" in p or "\r" in p:
        return f"a backup path cannot hold a line break: `{p!r}`"
    if p.lstrip("/").startswith("-"):
        return f"a backup path cannot start with -: `{p}`"
    return ""


def vm_problem(name) -> str:
    """"" for a VM name that is safe to hand the ESXi's shell, else a plain sentence."""
    if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9._-]{1,80}", name):
        return f"a VM name is letters, digits, . _ -: `{name}`"
    return ""


def _paths_ok(m) -> list:
    ps = list(m.get("paths") or [])
    for p in ps:
        bad = path_problem(p)
        if bad:
            raise BackupError(bad)
    return ps


def slug(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9]+", "-", name or "").strip("-").lower()[:48] or "machine"



def human_size(n: Optional[int]) -> str:
    if not n:
        return "0 B"
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} GB"


def report(cfg: dict, inv, acc) -> tuple:
    """(text, problems) for `lanowl --check`, and so for a Settings save: backups switched on
    with a store lanowl cannot write to fail at their first run — said here instead. Nothing
    at all while backups are off, or when the store is reachable."""
    c = (cfg or {}).get("backups") or {}
    if not isinstance(c, dict) or not c.get("enabled"):
        return "", 0
    host = str((c.get("store") or {}).get("host") or "") if isinstance(c.get("store"), dict) else ""
    if not host:
        why = "backups are on, and no machine keeps them: backups.store.host is empty"
    elif inv.get(host) is None:
        why = (f"backups.store.host {host} is not one of your devices: add it, with a login by "
               "lanowl's ssh key — the backups are written over that login")
    elif not acc.by_key(host):
        why = (f"lanowl has no login with its ssh key to the store {host}: give that device a login "
               "with lanowl's key — the backups are written over it")
    else:
        return "", 0
    return f"Backups:\n  ✗ {why}", 1


class Backups:
    def __init__(self, lanowl):
        self.a = lanowl
        c = lanowl.cfg.get("backups") or {}
        self.enabled = bool(c.get("enabled", False))
        self.day = num(c.get("day"), 1, int)
        self.at = hhmm(c.get("at"), "03:00")
        self.keep = num(c.get("keep"), 6, int)
        self.keep_before_s = num(c.get("keep_before_days"), 90) * 86400
        self.snapshot_s = num(c.get("snapshot_days"), 7) * 86400
        st = c.get("store") or {}
        self.store_ip = str(st.get("host") or "")
        self.base = str(st.get("path") or "/srv/lanowl-backups").rstrip("/")
        self.share = str(st.get("share") or "")          # how the owner reaches it (shown only)
        self.group = str(st.get("group") or "")          # chgrp'd, setgid, if set (a Samba share's)
        self.machines = []
        for m in c.get("machines") or []:
            m = dict(m or {})
            if m.get("via") in VIAS and (m.get("ip") or m.get("via") == "shellies"):
                m.setdefault("ip", "shellies")
                self.machines.append(m)
            else:
                log.warning("backups: %r has no known way to be backed up — left out", m)
        self._task: Optional[asyncio.Task] = None
        self._lock = asyncio.Lock()          # one backup at a time, scheduled or before an update
        self.current = ""                    # the machine being backed up now, for the page
        self._notes: list = []               # what this backup could not take, though it went well
        try:
            self.rec = lanowl.state.load_record(RECORD) or {}
        except Exception:
            log.warning("backups: record unreadable, starting empty", exc_info=True)
            self.rec = {}
        for k, dflt in (("machines", {}), ("announced", []), ("last_run", 0.0), ("last_daily", 0.0),
                        ("last_self", 0.0)):
            self.rec.setdefault(k, dflt)

    def _save(self):
        if not self.a._persist_alerts:
            return
        try:
            self.a.state.save_record(RECORD, self.rec)
        except Exception as e:
            log.warning("backups: record not saved: %s", e)

    def drop_gone(self) -> bool:
        """A machine this no longer backs up (taken out of the inventory, or its `backup` switched
        off) takes its row with it: its last backup, and the "getting old" it was announced for.
        The backups on the store are the owner's: never touched (gone.py)."""
        known = {m["ip"] for m in self.machines} | managed(getattr(self.a, "inv", None), "backup")
        gone = set(drop_rows(self.rec["machines"], known))
        stale = [k for k in self.rec["announced"] if k.partition(":")[2] not in known]
        self.rec["announced"] = [k for k in self.rec["announced"] if k not in stale]
        gone |= {k.partition(":")[2] for k in stale}
        if gone:
            say(log, "backups", gone, "backed up")
            self._save()
        return bool(gone)

    # --- who is who ------------------------------------------------------------
    def name(self, m: dict) -> str:
        if m.get("name"):
            return str(m["name"])
        if m["via"] == "shellies":
            return "Shellies"
        dev = self.a.inv.get(m["ip"])
        return dev.name if dev else m["ip"]

    def machine(self, ip: str) -> Optional[dict]:
        return next((m for m in self.machines if m["ip"] == ip), None)

    def covers(self, ip: str) -> bool:
        return self.enabled and self.machine(ip) is not None

    # --- the store's disk --------------------------------------------------------
    def _store_argv(self, remote: str) -> list:
        if not self.store_ip:
            raise BackupError("no backups.store.host configured")
        h = self.a.actions.key_host(self.store_ip)
        if h is None:
            raise BackupError(f"lanowl has no ssh login to the store {self.store_ip}")
        return self.a.hostlog._ssh_argv(h, remote)

    async def _store_run(self, remote: str, timeout_s: float = 60,
                         stdin: Optional[bytes] = None) -> tuple:
        rc, out, err = await _exec(self._store_argv(remote), timeout_s, stdin=stdin)
        return rc, out, self.a.access.heard(self.store_ip, rc, err, "hostlog")

    def _folder(self, m: dict) -> str:
        """This machine's folder on the store: its name's, with its address when another machine's
        name gives the same one (two names in another alphabet both read "machine")."""
        s = slug(self.name(m))
        twin = any(x["ip"] != m["ip"] and slug(self.name(x)) == s for x in self.machines)
        return f"{self.base}/{s}" + (f"-{slug(m['ip'])}" if twin else "")

    def _dest(self, m: dict, kind: str, stamp: str) -> str:
        return f"{self._folder(m)}/{stamp}_{kind}"

    async def _mkdir(self, d: str) -> bool:
        """Make this backup's folder. False: it is there already, another backup of this minute."""
        # the share's group, setgid, if one is set: everything below stays readable through it
        grp = (f"chgrp {Q(self.group)} {Q(self.base)} 2>/dev/null; chmod 2770 {Q(self.base)} "
               "2>/dev/null; ") if self.group else ""
        rc, _, err = await self._store_run(
            f"umask 007; mkdir -p {Q(self.base)} || exit 1; {grp}[ ! -e {Q(d)} ] || exit 17; mkdir -p {Q(d)}")
        if rc not in (0, 17):
            raise BackupError(f"cannot create {d} on the store: {last_line(err)}")
        return rc != 17

    async def _put_bytes(self, d: str, fname: str, data: bytes) -> tuple:
        f = f"{d}/{fname}"
        part = Q(f + ".part")
        rc, _, err = await self._store_run(
            f"umask 007; cat > {part} && [ $(wc -c < {part}) -eq {len(data)} ] && mv {part} {Q(f)}",
            120, stdin=data)
        if rc != 0:
            raise BackupError(f"writing {fname} on the store failed: {last_line(err) or 'it did not arrive whole'}")
        return fname, len(data)

    async def _put_stream(self, d: str, fname: str, src_argv: list, src_env: Optional[dict] = None,
                          src_stdin: Optional[bytes] = None, timeout_s: float = 900,
                          ok_rcs=(0,)) -> tuple:
        """Stream a program's stdout into a file on the store, without holding it here:
        a Home Assistant backup is a few hundred MB."""
        part = f"{d}/{fname}.part"
        dst_argv = self._store_argv(f"umask 007; cat > {Q(part)} && wc -c < {Q(part)}")
        r, w = os.pipe()
        src = dst = None
        try:
            src = await asyncio.create_subprocess_exec(
                *src_argv, stdin=asyncio.subprocess.PIPE if src_stdin else asyncio.subprocess.DEVNULL,
                stdout=w, stderr=asyncio.subprocess.PIPE, env=src_env)
            dst = await asyncio.create_subprocess_exec(
                *dst_argv, stdin=r, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
            os.close(r)                      # each program has its own end: the pipe ends with the source
            os.close(w)
            r = w = -1
            (_, s_err), (d_out, d_err) = await asyncio.wait_for(
                asyncio.gather(src.communicate(src_stdin), dst.communicate()), timeout_s)
        except asyncio.TimeoutError:
            raise BackupError(f"{fname}: not finished in {timeout_s:.0f} s")
        finally:
            for fd in (r, w):
                if fd >= 0:
                    os.close(fd)
            for p in (src, dst):             # timed out or stopped: neither runs on
                if p is not None and p.returncode is None:
                    with contextlib.suppress(ProcessLookupError):
                        p.kill()
        s_said, d_said = s_err.decode(errors="replace"), d_err.decode(errors="replace")
        if dst.returncode != 0:              # first: a store that stops writing ends the source too
            d_said = self.a.access.heard(self.store_ip, dst.returncode, d_said, "hostlog")
            raise BackupError(f"writing {fname} on the store failed: {last_line(d_said)}")
        if src.returncode not in ok_rcs:
            raise BackupError(f"{fname}: the source failed (rc {src.returncode}): {last_line(s_said)}")
        size = int((d_out.split() or [b"0"])[0])
        if not size:
            raise BackupError(f"{fname}: nothing came out of it" + (f": {last_line(s_said)}" if s_said.strip() else ""))
        await self._keep_part(d, fname)
        self._notes += [ln.strip() for ln in s_said.splitlines() if ln.strip().startswith(MISSING)]
        return fname, size

    async def _keep_part(self, d: str, fname: str):
        """What arrived gets its name; an archive once it reads through and holds something."""
        part, whole = Q(f"{d}/{fname}.part"), "true"
        if fname.endswith((".gz", ".tgz")):
            whole = f"{{ gzip -t {part}; [ $? -ne 1 ]; }}"      # 2: a warning, for the zeros some tars end with
        if fname.endswith(".tgz"):
            whole += f' && [ -n "$(tar tzf {part} 2>/dev/null | head -n 1)" ]'
        rc, _, err = await self._store_run(f"{whole} && mv {part} {Q(f'{d}/{fname}')}", 600)
        if rc != 0:
            raise BackupError(f"{fname}: what arrived holds nothing, or is not whole"
                              + (f": {last_line(err)}" if (err or "").strip() else ""))

    # --- one machine ------------------------------------------------------------------
    async def backup(self, m: dict, kind: str) -> dict:
        """Back up one machine now. {"ok", "error", "dir", "size", "files"}."""
        async with self._lock:
            self.current = self.name(m)
            t0 = time.time()
            res = {"ok": False, "dir": "", "kind": kind, "ts": t0}
            made, self._notes = "", []
            try:
                for k in range(5):               # one of this minute is there: the next minute's name
                    stamp = time.strftime(STAMP, time.localtime(t0 + 60 * k))
                    res["dir"] = d = self._dest(m, kind, stamp)
                    if await self._mkdir(d) is not False:
                        made = d
                        break
                else:
                    raise BackupError(f"{d} is there already")
                files = await getattr(self, "_" + m["via"])(m, d, stamp)
                res.update(ok=True, files=[f for f, _ in files], size=sum(s for _, s in files))
            except BackupError as e:
                res["error"] = str(e)
            except Exception as e:
                log.exception("backups: %s failed", self.name(m))
                res["error"] = f"{type(e).__name__}: {e}"[:200]
            finally:
                self.current = ""
                if made and m["via"] in ("vps", "store", "files"):       # its sudo is in that machine's log
                    self.a.hostlog.note_own(m["ip"], t0, time.time(), "its backup of that machine's files (tar)")
            if not res["ok"] and made:
                with contextlib.suppress(Exception):
                    await self._store_run(f"rm -rf {Q(made)}")      # never a half backup
            res["secs"] = round(time.time() - t0)
            r = self.rec["machines"].setdefault(m["ip"], {})
            r.update(last_try=t0, ok=res["ok"], error=res.get("error", ""), kind=kind)
            if res["ok"]:
                r.update(last_ok=t0, size=res["size"], dir=made, files=res["files"],
                         note="; ".join(self._notes)[:400])
                with contextlib.suppress(Exception):
                    await self._prune(m)
            self._save()
            (log.info if res["ok"] else log.warning)(
                "backups: %s (%s) %s in %ss%s", self.name(m), kind,
                "done" if res["ok"] else "FAILED", res["secs"],
                f" — {human_size(res.get('size'))} in {made}" if res["ok"] else f": {res.get('error')}")
            return res

    async def _routeros(self, m, d, stamp) -> list:
        A, ip = self.a.access, m["ip"]
        rc, out, err = await A.ssh(ip, "/system resource print", user_suffix="+ct", timeout_s=20)
        if rc != 0 or "version" not in out:
            raise BackupError(f"cannot log in: {last_line(err) or 'no answer'}")
        rc, exp, err = await A.ssh(
            ip, "/export show-sensitive" if ros7(routeros_field(out, "version")) else "/export",
            user_suffix="+ct", timeout_s=120, raw=True)
        if rc != 0 or "/" not in exp:
            raise BackupError(f"the configuration export failed: {last_line(err) or 'empty'}")
        if ros_export_failed(exp):           # the binary backup, below, still has it
            self._notes.append(f"export.rsc is not whole: {ros_export_failed(exp)}")
        files = [await self._put_bytes(d, "export.rsc", exp.encode())]
        # the binary backup: saved on the device, copied off, deleted there — whatever happens. One
        # an earlier delete left behind goes first: were this save to fail, it would pass for today's
        await A.ssh(ip, '/file remove [find name~"lanowl-backup.backup"]', user_suffix="+ct", timeout_s=20)
        await A.ssh(ip, "/system backup save name=lanowl-backup dont-encrypt=yes",
                    user_suffix="+ct", timeout_s=90)
        rc, out, _ = await A.ssh(ip, '/file print terse without-paging where name~"lanowl-backup"',
                                 user_suffix="+ct", timeout_s=20)
        found = re.search(r"name=(\S*lanowl-backup\.backup)", out or "")
        if not found:
            raise BackupError("the device did not save its binary backup")
        path = found.group(1)
        fd, tmp = tempfile.mkstemp(suffix=".backup")
        os.close(fd)
        try:
            rc, err = await A.scp_get(ip, "/" + path, tmp)
            data = None
            if rc == 0:
                with open(tmp, "rb") as fh:
                    data = fh.read()
        finally:
            os.remove(tmp)
            await A.ssh(ip, f'/file remove [find name="{path}"]', user_suffix="+ct", timeout_s=20)
        if not data:
            raise BackupError(f"could not copy the binary backup off the device: {last_line(err)}")
        files.append(await self._put_bytes(d, "system.backup", data))
        return files

    async def _homeassistant(self, m, d, stamp) -> list:
        A, ip = self.a.access, m["ip"]
        rc, out, err = await A.ssh(
            ip, f"touch /tmp/lanowl-mark && ha backups new --name lanowl-{stamp} --raw-json",
            timeout_s=1200)
        try:
            bslug = parse_json(out)["data"]["slug"]
        except (ValueError, KeyError, TypeError):
            raise BackupError(f"Home Assistant did not make the backup: {last_line(out or err)}")
        try:
            rc, out, err = await A.ssh(
                ip, "find /backup -maxdepth 1 -name '*.tar' -newer /tmp/lanowl-mark", timeout_s=20)
            cands = [x for x in (out or "").split() if x.endswith(".tar")]
            path = next((x for x in cands if bslug in x or "lanowl" in x), cands[0] if cands else "")
            if not path:
                raise BackupError("the new backup file was not found in /backup")
            cmd = A.command(ip, f"cat {Q(path)}")
            return [await self._put_stream(d, "home-assistant.tar", cmd[0], cmd[1],
                                           timeout_s=1800)]
        finally:
            # lanowl's own copy on HA goes; HA's automatic backups are never touched
            await A.ssh(ip, f"ha backups remove {Q(bslug)}; rm -f /tmp/lanowl-mark", timeout_s=60)

    async def _vps(self, m, d, stamp) -> list:
        h = self.a.actions.key_host(m["ip"])
        if h is None:
            raise BackupError(f"lanowl has no ssh login to {m['ip']}")
        own = " ".join(Q(p.lstrip("/")) for p in _paths_ok(m))
        # the owner's own paths are told when one is not there; of the usual ones, many never are
        tar = (f"for p in {own or VPS_PATHS}; do if [ -e \"/$p\" ]; then echo \"$p\"; "
               + (f"else echo \"{MISSING}/$p\" >&2; " if own else "") + "fi; done | tar czf - -C / -T -")
        pw = None
        if h.user != "root":                 # ssh host keys and root's files: as root
            has = self.a.access.has(m["ip"])
            tar = access.sudo_sh(tar, has)
            pw = (self.a.access.login(m["ip"]).password + "\n").encode() if has else None
        # 1: a file changed while tar read it, on a server that is working; the archive is checked
        files = [await self._put_stream(d, "vps-files.tgz", self.a.hostlog._ssh_argv(h, tar), src_stdin=pw,
                                        timeout_s=300, ok_rcs=(0, 1))]
        rc, out, _ = await self.a.actions._ssh_run(m["ip"], VPS_STATE, 60, root=True)
        if rc == 0:
            files.append(await self._put_bytes(d, "state.txt", out.encode()))
        return files

    async def _store(self, m, d, stamp) -> list:
        # tarred where it lives, onto its own disk: nothing crosses the network
        fname = f"{slug(self.name(m))}.tgz"
        out_f = f"{d}/{fname}"
        paths = " ".join(Q(p.lstrip("/")) for p in _paths_ok(m)) or STORE_PATHS
        grp = f"chgrp -R {Q(self.group)} {Q(d)}; " if self.group else ""
        part = Q(out_f + ".part")
        script = (f"umask 007; e=$(mktemp); {STORE_TAR.format(out=part, paths=paths)} 2>\"$e\"; "
                  "rc=$?; [ $rc -le 1 ] || tail -n 1 \"$e\" >&2; rm -f \"$e\"; "
                  f"echo RC=$rc; [ $rc -gt 1 ] || {{ mv {part} {Q(out_f)}; {grp}wc -c < {Q(out_f)}; }}")
        if self.a.access.by_key(m["ip"]):
            rc, out, err = await self.a.actions._ssh_run(m["ip"], script, 1800, root=True)
        else:
            rc, out, err = await self.a.access.ssh(m["ip"], access.sudo_sh(script), sudo_pw=True,
                                                   timeout_s=1800)
        rcm = re.search(r"RC=(\d+)", out or "")
        if rc is None or not rcm or rcm.group(1) not in ("0", "1"):      # 1 = files changed
            raise BackupError(f"tar on the store failed: {last_line(err) or (rcm and 'rc ' + rcm.group(1))}")
        size = (out or "").strip().splitlines()[-1].strip()
        if not size.isdigit() or not int(size):
            raise BackupError(f"tar on the store failed: {fname} is empty")
        return [(fname, int(size))]

    async def _files(self, m, d, stamp) -> list:
        paths = " ".join(Q(p) for p in _paths_ok(m))
        if not paths:
            raise BackupError("no paths configured")
        tar = FILES_TAR.replace("{paths}", paths)
        tar = access.sudo_sh(tar) if m.get("sudo") else "sh -c " + Q(tar)
        cmd = self.a.access.command(m["ip"], tar)
        if cmd is None:
            raise BackupError("no login for it in secrets.yaml")
        pw = (cmd[2].password + "\n").encode() if m.get("sudo") else None
        return [await self._put_stream(d, f"{slug(self.name(m))}.tgz", cmd[0], cmd[1],
                                       src_stdin=pw, timeout_s=300, ok_rcs=(0, 1))]

    async def _esxi(self, m, d, stamp) -> list:
        A, ip = self.a.access, m["ip"]
        rc, out, err = await A.ssh(ip, "vim-cmd hostsvc/firmware/sync_config && "
                                       "vim-cmd hostsvc/firmware/backup_config", timeout_s=180)
        found = re.search(r"/downloads/([^/\s]+)/(configBundle-\S+?\.tgz)", out or "")
        if not found:
            raise BackupError(f"the host did not make its configuration bundle: {last_line(out or err)}")
        cmd = A.command(ip, "cat " + Q(f"/scratch/downloads/{found.group(1)}/{found.group(2)}"))
        files = [await self._put_stream(d, "configBundle.tgz", cmd[0], cmd[1], timeout_s=300)]
        rc, out, _ = await A.ssh(ip, "vim-cmd vmsvc/getallvms; for f in /vmfs/volumes/*/*/*.vmx; "
                                     "do echo \"=== $f\"; cat \"$f\"; done", timeout_s=60, raw=True)
        if rc == 0:
            files.append(await self._put_bytes(d, "vms.txt", out.encode()))
        return files

    async def _shellies(self, m, d, stamp) -> list:
        from .actions import _get_json, is_shelly
        out, answered, total = {}, 0, 0
        listed = {str(x) for x in m["devices"]} if m.get("devices") is not None else None
        for dev in self.a.inv.devices:
            if listed is not None and dev.ip not in listed:
                continue
            if listed is None and not is_shelly(dev):
                continue
            total += 1
            ip = dev.ip
            info = await _get_json(f"http://{ip}/shelly")
            if info is None:
                out[ip] = {"name": dev.name, "error": "not answering"}
                continue
            e = {"name": dev.name, "shelly": info}
            if int(info.get("gen") or 1) >= 2:
                for rpc in ("Shelly.GetConfig", "Script.List", "Schedule.List", "Webhook.List",
                            "KVS.GetMany"):
                    e[rpc] = await _get_json(f"http://{ip}/rpc/{rpc}")
                for sc in ((e.get("Script.List") or {}).get("scripts") or []):
                    e[f"Script.GetCode {sc.get('id')}"] = await _get_json(
                        f"http://{ip}/rpc/Script.GetCode?id={sc.get('id')}")
            else:
                e["settings"] = await _get_json(f"http://{ip}/settings")
                e["actions"] = await _get_json(f"http://{ip}/settings/actions")
            out[ip] = e
            answered += 1
        if not answered:
            raise BackupError("no Shelly answered")
        silent = [e["name"] for e in out.values() if e.get("error")]
        if silent:
            self._notes.append(f"{len(silent)} of {total} did not answer: {', '.join(silent)}")
        data = json.dumps({"taken": stamp, "answered": answered, "of": total, "shellies": out},
                          indent=1, ensure_ascii=False)
        return [await self._put_bytes(d, "shellies.json", data.encode())]

    async def _profile(self, m, d, stamp) -> list:
        got = self.a.kinds.stream_argv(self.a, m["ip"], "backup")
        if got is None:
            raise BackupError("no way to log in to it (its login in secrets.yaml)")
        argv, env, stdin, fname, timeout_s = got
        return [await self._put_stream(d, fname, argv, env, src_stdin=stdin,
                                       timeout_s=max(timeout_s, 60))]

    async def _lanowl(self, m, d, stamp) -> list:
        """lanowl itself: its database, then its secrets, known hosts and config."""
        src = self.a.state.db_path
        fd, tmp = tempfile.mkstemp(prefix="lanowl-backup-", suffix=".sqlite")     # ours alone to read
        os.close(fd)

        def copy():
            import sqlite3
            a, b = sqlite3.connect(src), sqlite3.connect(tmp)
            try:
                a.backup(b)                  # consistent, while lanowl keeps writing
            finally:
                b.close()
                a.close()
        try:
            await asyncio.to_thread(copy)
            files = [await self._put_stream(d, "lanowl_state.sqlite.gz", ["gzip", "-c", tmp],
                                            timeout_s=600)]
        finally:
            with contextlib.suppress(OSError):
                os.unlink(tmp)
        paths = lanowl_files(self.a)
        files.append(await self._put_stream(d, "lanowl-files.tgz", ["tar", "czf", "-", *paths],
                                            timeout_s=120, ok_rcs=(0, 1)))      # 1: changed while read
        note = (f"lanowl's own backup, {stamp}.\n"
                f"lanowl_state.sqlite.gz: its database ({os.path.getsize(src) // 1024} KB before "
                f"compression) — restore: stop the container, gunzip it over /state/lanowl_state.sqlite "
                f"in lanowl-state volume, start it.\n"
                f"lanowl-files.tgz (NOT encrypted): {', '.join(paths)} — the secrets go back "
                f"where the container mounts them from (root, 600).\n")
        files.append(await self._put_bytes(d, "state.txt", note.encode()))
        return files

    async def _prune(self, m: dict):
        """The last `keep` monthly/manual backups of this machine; before-update ones for
        `keep_before_days`. Only directories this module names, and only under its base."""
        base = self._folder(m)
        rc, out, _ = await self._store_run(f"ls -1 {Q(base)} 2>/dev/null")
        names = sorted(n for n in (out or "").split() if _DIR.match(n))
        routine = [n for n in names if n.endswith(("_monthly", "_manual"))]
        daily = [n for n in names if n.endswith("_daily")]
        drop = routine[:-self.keep] if self.keep > 0 else []
        drop += daily[:-max(1, num(m.get("daily"), 7, int))]    # the dailies never crowd out a monthly
        now = time.time()
        for n in names:
            if n.endswith("_before-update"):
                ts = time.mktime(time.strptime(_DIR.match(n).group(1), STAMP))
                if now - ts > self.keep_before_s:
                    drop.append(n)
        if drop:
            await self._store_run("rm -rf " + " ".join(Q(f"{base}/{n}") for n in drop))
            log.info("backups: %s — %d old backup(s) removed", self.name(m), len(drop))

    # --- before an update --------------------------------------------------------------
    async def before_update(self, ip: str, replace: Optional[list] = None) -> tuple:
        """(ok, words). A machine with a backup configured is backed up — and, with
        `snapshot:`, its VM snapshotted — before it is updated; not ok = do not update."""
        m = self.machine(ip) if self.enabled else None
        if m is None:
            return True, ""
        r = await self.backup(m, "before-update")
        if not r["ok"]:
            return False, f"the backup failed: {r.get('error')}"
        words = f"backed up first ({human_size(r.get('size'))})"
        if m.get("snapshot"):
            self.a.actions.step("taking the VM snapshot")
            ok, why = await self.snapshot(str(m["snapshot"]), replace)
            if not ok:
                return False, f"backed up, but the VM snapshot failed: {why}"
            words += ", VM snapshot taken" + (" (the older one replaced)" if replace else "")
        return True, words

    def _esxi_ip(self) -> str:
        return next((x["ip"] for x in self.machines if x["via"] == "esxi"), "")

    async def _vim(self, vm: str, cmd: str, timeout_s: float = 60) -> tuple:
        """`cmd` in the ESXi's shell with $id = this VM's number there. Says NOVM when it has none."""
        return await self.a.access.ssh(
            self._esxi_ip(), f"id=$(vim-cmd vmsvc/getallvms | awk -v n={Q(vm)} '$2==n{{print $1}}'); "
                             f"[ -n \"$id\" ] || {{ echo NOVM; exit 1; }}; {cmd}", timeout_s=timeout_s)

    async def snapshots(self, vm: str) -> Optional[list]:
        """The VM's snapshots: [{"name", "id", "created", "mine"}]; None = could not read."""
        if vm_problem(vm):
            return None
        rc, out, _ = await self._vim(vm, "vim-cmd vmsvc/snapshot.get $id")
        if rc != 0:
            return None
        out_l = []
        for sname, sid, created in re.findall(r"Snapshot Name\s*:\s*(.+?)\s*\n[\s\S]*?Snapshot Id"
                                              r"\s*:\s*(\d+)[\s\S]*?Snapshot Created On\s*:\s*(.+?)\s*\n",
                                              out + "\n"):
            out_l.append({"name": sname, "id": sid, "created": created,
                          "mine": sname.startswith(SNAP)})
        return out_l

    async def snapshot_plan(self, ip: str) -> Optional[dict]:
        """Before an update of a machine with a VM snapshot: what is there already. lanowl's
        own older snapshot is REPLACED — named on the approval, so approving is the owner's
        explicit yes to removing it; anyone else's is never touched."""
        m = self.machine(ip) if self.enabled else None
        if m is None or not m.get("snapshot"):
            return None
        snaps = await self.snapshots(str(m["snapshot"]))
        if snaps is None:
            return {"vm": m["snapshot"], "error": "the ESXi did not list its snapshots"}
        return {"vm": m["snapshot"], "replace": [s["name"] for s in snaps if s["mine"]],
                "keep": [s["name"] for s in snaps if not s["mine"]]}

    async def snapshot(self, vm: str, replace: Optional[list] = None) -> tuple:
        if vm_problem(vm):
            return False, vm_problem(vm)
        # the approved replacement first: never a chain of lanowl's own snapshots
        for old in [x for x in (replace or []) if x.startswith(SNAP)]:
            cur = await self.snapshots(vm)
            if cur is None:
                return False, f"the ESXi did not list its snapshots: is {old} still there?"
            hit = next((s for s in cur if s["name"] == old), None)
            if hit is None:
                continue
            rc, out, err = await self._vim(vm, f"vim-cmd vmsvc/snapshot.remove $id {hit['id']}", 900)
            if rc != 0:
                return False, f"could not remove the older snapshot {old}: {last_line(err or out)}"
            log.info("backups: snapshot %s of %s removed (replaced, as approved)", old, vm)
        name = time.strftime(SNAP + STAMP)
        rc, out, err = await self._vim(
            vm, f"vim-cmd vmsvc/snapshot.create $id {name} 'taken by lanowl before an update' 0 0 "
                "&& vim-cmd vmsvc/snapshot.get $id", 600)
        if "NOVM" in (out or ""):
            return False, f"no VM called {vm} on the ESXi"
        if name not in (out or ""):
            return False, last_line(err or out) or "not created"
        log.info("backups: snapshot %s of %s taken", name, vm)
        return True, name

    async def prune_snapshots(self):
        """lanowl's own snapshots older than `snapshot_days` go. Others are left alone."""
        for vm in {str(m["snapshot"]) for m in self.machines if m.get("snapshot")}:
            if vm_problem(vm):
                continue
            rc, out, _ = await self._vim(vm, "echo VMID=$id; vim-cmd vmsvc/snapshot.get $id")
            vmid = re.search(r"VMID=(\d+)", out or "")
            if rc != 0 or not vmid:
                continue
            for sname, sid in re.findall(rf"Snapshot Name\s*:\s*({SNAP}\d{{4}}-\d\d-\d\d_\d{{4}})\s*\n"
                                         r"[\s\S]*?Snapshot Id\s*:\s*(\d+)", out):
                with contextlib.suppress(ValueError):          # digits that are no date: not ours
                    ts = time.mktime(time.strptime(sname.removeprefix(SNAP), STAMP))
                    if time.time() - ts <= self.snapshot_s:
                        continue
                    rc, o, err = await self.a.access.ssh(
                        self._esxi_ip(), f"vim-cmd vmsvc/snapshot.remove {vmid.group(1)} {sid}", timeout_s=900)
                    if rc == 0:
                        log.info("backups: snapshot %s of %s removed (older than %d days)", sname,
                                 vm, self.snapshot_s / 86400)
                    else:
                        log.warning("backups: snapshot %s of %s not removed: %s", sname, vm, last_line(err or o))

    # --- the monthly run, and the daily look ---------------------------------------------
    def _past(self, key: str, now: float) -> bool:
        """It is past `at` today, and the run recorded under `key` was before that."""
        at = today_at(self.at, now)
        return now >= at and float(self.rec.get(key) or 0) < at

    def due(self, now: float) -> bool:
        return self.enabled and not self.running and month_day(self.day, now) and self._past("last_run", now)

    def _self_due(self, now: float) -> bool:
        """The daily backup of the machines that keep one (lanowl): at `at`, once a day —
        not on the monthly day, when the monthly run takes it."""
        if self.running or not any(m.get("daily") for m in self.machines):
            return False
        return not month_day(self.day, now) and self._past("last_self", now)

    @property
    def running(self) -> bool:
        return self._task is not None and not self._task.done()

    def tick(self, now: float):
        """From the sweep loop: the monthly run when due; once a day, old snapshots and
        backups gone stale."""
        if not self.enabled:
            return
        if self.due(now):
            self.start(None, "monthly")
        elif self._self_due(now):
            self.rec["last_self"] = now               # claimed now
            ms = [m for m in self.machines if m.get("daily")]
            self._task = asyncio.ensure_future(self._guarded(self._run(ms, "daily")))
        if now - float(self.rec.get("last_daily") or 0) > 86400 and not self.running:
            self.rec["last_daily"] = now
            self._task = asyncio.ensure_future(self._guarded(self._daily()))

    def start(self, ip: Optional[str], kind: str = "manual") -> bool:
        """Back up one machine (`ip`) or all of them (None), as its own task."""
        if self.running:
            return False
        ms = [m for m in self.machines if ip is None or m["ip"] == ip]
        if not ms:
            return False
        if kind == "monthly":
            self.rec["last_run"] = time.time()        # claimed now: a slow run must not restart
        self._task = asyncio.ensure_future(self._guarded(self._run(ms, kind)))
        return True

    async def _guarded(self, coro):
        try:
            await coro
        except asyncio.CancelledError:
            raise
        except Exception:
            log.exception("backups: the run failed")

    async def _run(self, ms: list, kind: str):
        results = [(m, await self.backup(m, kind)) for m in ms]
        self.drop_gone()
        self._save()
        bad = [(m, r) for m, r in results if not r["ok"]]
        if kind == "daily":
            # one message when it starts failing, one when it works again — never every day
            was = bool(self.rec.get("daily_failing"))
            self.rec["daily_failing"] = bool(bad)
            self._save()
            if was and not bad:
                self.a._emit_telegram("digest", "💾 The daily backup of "
                                      + ", ".join(_html(self.name(m)) for m, _ in results) + " works again.",
                                      event={"category": "maintenance"})
            if was or not bad:
                return
        if kind in ("monthly", "daily") and bad:
            # rule 7: a scheduled run with a failure is one message; the good ones are not news
            self.a._emit_telegram("digest", (
                f"💾 <b>{'Monthly' if kind == 'monthly' else 'Daily'} backup</b> — {len(bad)} of {len(results)} failed\n\n"
                + "\n".join(f"• {blabel(self.name(m), m['ip'] if m['ip'] != 'shellies' else '')}: "
                            f"{_html(r.get('error') or '?')}" for m, r in bad)
                + "\n\n<i>The rest are on the store. Maintenance → Backups.</i>"), event={"category": "maintenance"})

    async def _daily(self):
        with contextlib.suppress(Exception):
            await self.prune_snapshots()
        now = time.time()
        stale = []
        for m in self.machines:
            r = self.rec["machines"].get(m["ip"]) or {}
            if r.get("last_ok") and now - r["last_ok"] > STALE_S:
                stale.append(m)
        keys = {f"stale:{m['ip']}" for m in stale}
        new = [m for m in stale if f"stale:{m['ip']}" not in set(self.rec["announced"])]
        self.rec["announced"] = sorted(keys)
        self._save()
        if new:
            self.a._emit_telegram("digest", (
                "💾 <b>Backups getting old</b>\n\n"
                + "\n".join(f"• <b>{_html(self.name(m))}</b>: last good backup "
                            f"{time.strftime('%d/%m/%Y', time.localtime(self.rec['machines'][m['ip']]['last_ok']))}"
                            for m in new)
                + "\n\n<i>Maintenance → Backups → Back up everything now.</i>"), event={"category": "maintenance"})

    # --- what others read -------------------------------------------------------------------
    def next_run(self, now: Optional[float] = None) -> float:
        now = now or time.time()

        def run(y: int, mo: int) -> float:
            day = min(max(1, self.day), calendar.monthrange(y, mo)[1])          # as reviews.month_day
            return today_at(self.at, time.mktime((y, mo, day, 12, 0, 0, 0, 0, -1)))
        y, mo = time.localtime(now)[:2]
        t = run(y, mo)
        return t if t > now else run(*((y + 1, 1) if mo == 12 else (y, mo + 1)))

    def view(self) -> dict:
        ms = []
        for m in self.machines:
            r = self.rec["machines"].get(m["ip"]) or {}
            ms.append({"key": m["ip"], "name": self.name(m), "ip": "" if m["ip"] == "shellies" else m["ip"],
                       "via": m["via"], "last_ok": r.get("last_ok"), "size": r.get("size"),
                       "last_try": r.get("last_try"), "ok": r.get("ok"), "error": r.get("error"),
                       "kind": r.get("kind"), "files": r.get("files") or [], "note": r.get("note") or "",
                       "busy": self.current == self.name(m)})
        return {"enabled": self.enabled, "running": self.running, "current": self.current,
                "next": self.next_run() if self.enabled else None, "keep": self.keep,
                "where": self.share or f"{self.store_ip}:{self.base}", "encrypted": False,
                "machines": ms}

    def text(self) -> str:
        """/backups on Telegram."""
        if not self.enabled:
            return "Backups are off (backups.enabled)."
        v = self.view()
        lines = [f"💾 <b>Backups</b> → {_html(v['where'])}",
                 f"<i>next monthly run {time.strftime('%d/%m %H:%M', time.localtime(v['next']))}</i>", ""]
        for x in v["machines"]:
            if x["ok"] is False:
                mark = f"❌ {_html(x['error'] or '')}"
            elif x["last_ok"]:
                mark = (f"✅ {time.strftime('%d/%m %H:%M', time.localtime(x['last_ok']))} · "
                        f"{human_size(x['size'])}" + (f"\n   ⚠️ {_html(x['note'])}" if x["note"] else ""))
            else:
                mark = "— never"
            lines.append(f"• <b>{_html(x['name'])}</b>: {mark}")
        return "\n".join(lines)
