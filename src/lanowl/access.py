"""Every secret lanowl holds, in one file: secrets.yaml.

The owner's device logins, the tokens of the services lanowl talks to, the logins it reads
them with, and where its own ssh key is — outside the config and the inventory, so those two
can be shared or versioned without a secret in them. Mount it read-only (mode 600). It is read
again whenever it changes, so an updated password or token needs no restart.

    logins:                       # named logins; several devices may share one
      routers:  {user: admin, password: "..."}
      server:   {user: root, key: true}                 # lanowl's own ssh key
      nas:      {user: admin, key: true, password: "..."}   # the key logs in, sudo takes the password
      router-read: {user: lanowl, password: "..."}      # the router's read-only user (mikrotik.credentials)
    devices:                      # address -> login name
      192.168.10.32: routers
    tokens:
      telegram: "..."
      homeassistant: "..."
      webhook_url: "https://..."  # where the webhook channel posts (an address is a secret too:
      webhook: "..."              # it often carries a key); a bearer token for it, if it wants one
    ssh_key: /config/id_ed25519   # lanowl's own key, for every `key: true` login

A device in the inventory may name its login itself (`credentials: routers`); that wins over
the `devices:` map.

lanowl's own secrets (a token, the router's or the broker's login) may come from the
environment instead; the first found wins: the variable (LANOWL_TG_TOKEN), then the file its
_FILE twin names (LANOWL_TG_TOKEN_FILE: how Docker secrets arrive, /run/secrets/<name>), then
secrets.yaml. Device logins come from the file only.

Where a password may go, and where it never goes:
  - ssh reads it from SSH_ASKPASS: a 0700 script that prints an environment variable set for
    that one ssh process. Never argv (anyone on the box can read argv), never a log line.
  - sudo reads it on stdin (`sudo -S`), inside the encrypted channel.
  - HTTP sends it in the body of the device's own login call (Reolink), and nowhere else.
  - never into a proposal, a message, the dashboard, or the model's context: callers get
    back (rc, stdout, stderr) and this module scrubs the password out of both streams.

One password prompt per connection (NumberOfPasswordPrompts=1): some systems (ESXi) lock an
account after a few failures, and ssh would otherwise try three times per connection.
lanowl's own key is never offered to these devices (PubkeyAuthentication=no): a refused key
counts as a failure too.

Host keys: trusted on first use, in their own known_hosts on the state volume. A device that
makes a new host key at every boot (/var/lib on tmpfs) is listed in `access.hostkey_any`.
A key that CHANGES is refused by ssh, as it must be; ssh's own words for it are recognised
here (`hostkey_change`), the line every caller shows says what happened and what to do, and
`on_hostkey` hears of it (hostkeys.py: one message, and the owner's Accept on the dashboard).
The new key is read with ssh-keyscan, which never logs in: no password goes to a key the
owner has not accepted.
Old devices (RouterOS 6, dropbear on OpenWrt) offer only ssh-rsa host keys and sha1 key
exchange, so those are ALLOWED as extras (+), never preferred over modern ones.
"""
from __future__ import annotations

import base64
import binascii
import contextlib
import hashlib
import hmac
import ipaddress
import logging
import os
import re
import shlex
import stat
import subprocess
import tempfile
import threading
from typing import NamedTuple, Optional

from .checks import _exec

log = logging.getLogger("lanowl.access")

LEGACY = ["-o", "HostKeyAlgorithms=+ssh-rsa",
          "-o", "KexAlgorithms=+diffie-hellman-group14-sha1,diffie-hellman-group1-sha1"]


class Login(NamedTuple):
    user: str
    password: str
    key: str = ""        # "": no key; "default": lanowl's own (`ssh_key`); or a path

    def __repr__(self) -> str:          # a log line or a traceback must never print it
        return f"Login(user={self.user!r}, password=***, key={self.key!r})"


def is_address(s) -> bool:
    try:
        ipaddress.ip_address(str(s))
    except ValueError:
        return False
    return True


def parse(text: str) -> dict:
    """{"logins": {name: Login}, "devices": {address: login name}, "tokens": {service: token},
    "ssh_key": path} from secrets.yaml's text. A login with neither a password nor a key is
    dropped: it could log in to nothing. So is a blank token, and what is no address under
    `devices:` ("odd": how many): a token put there by mistake must not pass for a login's name."""
    import yaml
    raw = yaml.safe_load(text) or {}
    if not isinstance(raw, dict):
        raise ValueError("secrets.yaml must be a mapping")
    logins = {}
    for name, v in (raw.get("logins") or {}).items():
        if not isinstance(v, dict):
            continue
        key = v.get("key")
        key = "default" if key is True else _path(key)
        if v.get("password") or key:
            user = v.get("user")
            logins[str(name)] = Login("" if isinstance(user, (dict, list)) else str(user or ""),
                                      str(v.get("password") or ""), key)
    named = {str(ip): str(n) for ip, n in (raw.get("devices") or {}).items() if n}
    devices = {ip: n for ip, n in named.items() if is_address(ip)}
    tokens = {str(k): str(v).strip() for k, v in (raw.get("tokens") or {}).items()
              if v is not None and str(v).strip()}
    return {"logins": logins, "devices": devices, "odd": len(named) - len(devices), "tokens": tokens,
            "ssh_key": _path(raw.get("ssh_key"))}


def _path(v) -> str:
    """A key file's path, which the page and `--check` say; "" for the key itself pasted there."""
    s = str(v or "").strip()
    return "" if "\n" in s or "PRIVATE KEY" in s else s


def sudo_sh(cmd: str, password: bool = True) -> str:
    """`cmd` as root through sudo: the password read on stdin, or (`password=False`) a NOPASSWD
    rule, which fails at once instead of asking when there is none."""
    return ("sudo -S -p '' sh -c " if password else "sudo -n sh -c ") + shlex.quote(cmd)


def _empty() -> dict:
    return {"logins": {}, "devices": {}, "odd": 0, "tokens": {}, "ssh_key": ""}


class SecretsFile:
    """secrets.yaml, read again whenever it changes. One per path (`shared`): the watchers,
    the alerts and the actions all read the same file, and see an edit at the same moment."""

    def __init__(self, path: str):
        self.path = path
        self._data: dict = _empty()
        self._mtime = None
        self.error = ""                     # why it could not be read (`lanowl --check`)

    def data(self) -> dict:
        try:
            m = os.stat(self.path).st_mtime
        except OSError:
            if self._mtime is not None:
                log.warning("access: %s is gone — no logins, no tokens", self.path)
            self._data, self._mtime, self.error = _empty(), None, ""
            return self._data
        if m == self._mtime:
            return self._data
        self.error = ""
        try:
            with open(self.path, encoding="utf-8") as f:
                self._data = parse(f.read())
            nd = len(self._data["devices"])
            log.info("access: %d login(s), %d token(s)%s read from %s",
                     len(self._data["logins"]), len(self._data["tokens"]),
                     f", {nd} device(s) by address" if nd else "", self.path)
        except OSError as e:
            self.error = f"unreadable: {e}"
            log.warning("access: %s %s", self.path, self.error)
            self._data = _empty()
        except Exception as e:              # a YAML error must not take the monitor down; its own
            # words are never said: they quote the line, and the password on it
            self.error = f"not valid YAML: {type(e).__name__}"
            log.warning("access: %s is %s", self.path, self.error)
            self._data = _empty()
        self._mtime = m                     # a broken file is not re-read until it changes
        return self._data


_FILES: dict = {}


class _Planned(SecretsFile):
    """A secrets.yaml text that is not a file yet: what `--check`'s rules read while Settings
    weighs a save (overlay)."""

    def __init__(self, path: str, text: str):
        super().__init__(path)
        try:
            self._data = parse(text)
        except Exception as e:
            self._data, self.error = _empty(), f"not valid YAML: {type(e).__name__}"

    def data(self) -> dict:
        return self._data


@contextlib.contextmanager
def overlay(cfg: dict, text: str):
    """`cfg` reads `text` as its secrets.yaml for the duration (cfg is a copy the caller made)."""
    real = secrets_path(cfg)
    fake = real + "#planned"
    _FILES[fake] = _Planned(fake, text)
    ac = cfg.get("access") if isinstance(cfg.get("access"), dict) else {}
    cfg["access"] = {**ac, "secrets_file": fake}
    try:
        yield
    finally:
        _FILES.pop(fake, None)
        cfg["access"] = {**ac, "secrets_file": real}


def reread(cfg: dict):
    """secrets.yaml was just written: read it again at the next use, whatever its mtime says."""
    f = _FILES.get(secrets_path(cfg))
    if f is not None:
        f._mtime = None


def secrets_path(cfg: dict) -> str:
    """`access.secrets_file`; load_config puts it beside config.yaml when it is not set."""
    return str(((cfg or {}).get("access") or {}).get("secrets_file") or "secrets.yaml")


def shared(cfg: dict) -> SecretsFile:
    p = secrets_path(cfg)
    if p not in _FILES:
        _FILES[p] = SecretsFile(p)
    return _FILES[p]


# --- lanowl's own secrets -----------------------------------------------------------------
# a token's name in secrets.yaml -> its environment variable
TOKENS = {"telegram": "LANOWL_TG_TOKEN", "homeassistant": "LANOWL_HA_TOKEN",
          "webhook_url": "LANOWL_WEBHOOK_URL", "webhook": "LANOWL_WEBHOOK_TOKEN"}
# a config.yaml section that logs in -> (user variable, password variable, login name when the
# section names none in `credentials:`)
SERVICES = {"mikrotik": ("LANOWL_MIKROTIK_USER", "LANOWL_MIKROTIK_PASS", "router-read"),
            "mqtt": ("LANOWL_MQTT_USER", "LANOWL_MQTT_PASS", "mqtt")}
KEY_ENV = "LANOWL_SSH_KEY"          # lanowl's own ssh key file, over secrets.yaml's `ssh_key`
_warned: set = set()


def _from_env(var: str) -> tuple:
    """(value, where) from the environment: the variable, else the file its _FILE twin names.
    ("", "") = neither."""
    v = os.environ.get(var, "").strip()
    if v:
        return v, var
    fp = os.environ.get(var + "_FILE", "")
    if fp:
        try:
            with open(fp, encoding="utf-8") as f:
                v = f.read().strip()
            if v:
                return v, var + "_FILE"
        except OSError as e:
            if fp not in _warned:           # read on every use: say it once
                _warned.add(fp)
                log.warning("access: %s_FILE names %s, unreadable: %s", var, fp, e.strerror)
    return "", ""


def token_from(cfg: dict, name: str) -> tuple:
    """(token, where) of a service in TOKENS; ("", "") = none anywhere."""
    v, where = _from_env(TOKENS[name])
    if v:
        return v, where
    v = shared(cfg).data()["tokens"].get(name, "")
    return (v, "secrets.yaml") if v else ("", "")


def token(cfg: dict, name: str) -> str:
    return token_from(cfg, name)[0]


def service_login_name(cfg: dict, section: str) -> str:
    return str(((cfg or {}).get(section) or {}).get("credentials") or SERVICES[section][2])


def service_login_from(cfg: dict, section: str) -> tuple:
    """(Login, where) lanowl itself logs in to a service with: `mikrotik`, the router's
    read-only user for its API and REST; `mqtt`, the broker. The login the section names in
    `credentials:`; the user and the password may each come from the environment instead.
    Login("", "") = none."""
    uvar, pvar, _ = SERVICES[section]
    name = service_login_name(cfg, section)
    lg = shared(cfg).data()["logins"].get(name)
    (u, uw), (p, pw) = _from_env(uvar), _from_env(pvar)
    user, pas = u or (lg.user if lg else ""), p or (lg.password if lg else "")
    mine = f"secrets.yaml login {name}"
    where = list(dict.fromkeys(w for w in (uw or (mine if user else ""), pw or (mine if pas else ""))
                               if w))
    return Login(user, pas), " + ".join(where)


def service_login(cfg: dict, section: str) -> Login:
    return service_login_from(cfg, section)[0]


def ssh_key(cfg: dict) -> str:
    """lanowl's own ssh key file: LANOWL_SSH_KEY, else secrets.yaml's `ssh_key`. "" = ssh's
    own default (~/.ssh/id_*)."""
    return os.environ.get(KEY_ENV, "").strip() or shared(cfg).data()["ssh_key"]


def known_hosts_file(cfg: dict) -> str:
    """lanowl's own known_hosts, on the state volume: `access.known_hosts`."""
    return str(((cfg or {}).get("access") or {}).get("known_hosts") or "known_hosts_devices")


_HOST = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]*$")


def hostkey_known(path: str, host: str) -> bool:
    """Does the known_hosts file at `path` hold a key for `host`? ssh-keygen reads hashed entries
    too. lanowl never passes a port, so the host is only ever the bare address."""
    if not _HOST.match(host) or not os.path.exists(path):
        return False
    try:
        r = subprocess.run(["ssh-keygen", "-F", host, "-f", path], capture_output=True, timeout=10)
    except (OSError, subprocess.SubprocessError):
        return False
    return r.returncode == 0


def forget_hostkey(path: str, host: str) -> bool:
    """Take `host`'s key out of the known_hosts file at `path` (trust on first use learns it again
    if the address comes back), and the .old copy ssh-keygen leaves. Whether a key was there; a
    failure is logged, never raised: a device is out of the inventory whatever this does."""
    if not hostkey_known(path, host):
        return False
    try:
        with _KH_LOCK:                      # not while an Accept writes the same file
            r = subprocess.run(["ssh-keygen", "-R", host, "-f", path], capture_output=True, timeout=10)
            if r.returncode != 0:
                log.warning("access: the ssh host key of %s was not forgotten (ssh-keygen %d)", host, r.returncode)
                return False
            if os.path.exists(path + ".old"):
                os.remove(path + ".old")
    except (OSError, subprocess.SubprocessError) as e:
        log.warning("access: the ssh host key of %s was not forgotten: %s", host, e)
        return False
    return True


# --- a host key that changed ---------------------------------------------------------------------
# ssh's own words when the key a device offers is not the one known (any key type: a device that
# now offers a key of another type is told exactly like one whose key was replaced). The last
# line must be ssh's verdict: a server's pre-login banner (shown where LogLevel allows it) cannot
# end ssh's output with it, as the connection goes on to the login after a banner.
_HK_CHANGED = re.compile(r"REMOTE HOST IDENTIFICATION HAS CHANGED|^Host key for \S+ has changed", re.M)
_HK_VERDICT = "Host key verification failed."
_HK_FP = re.compile(r"The fingerprint for the ([A-Za-z0-9-]{2,20}) key sent by the remote host is\s+"
                    r"(SHA256:[A-Za-z0-9+/]{20,64})")
_KEY_TYPES = ("ssh-ed25519", "ssh-rsa", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384",
              "ecdsa-sha2-nistp521")
_KEY_LINE = re.compile(r"^(\S+) (" + "|".join(map(re.escape, _KEY_TYPES)) + r") ([A-Za-z0-9+/]{40,1024}={0,2})$")
_FP_LINE = re.compile(r"^\d+ (SHA256:[A-Za-z0-9+/]{20,64}) .*\(([A-Z0-9-]{2,20})\)$")
_FOUND = re.compile(r"^\S+ ([A-Z0-9-]{2,20}) (SHA256:[A-Za-z0-9+/]{20,64})$")


def hostkey_change(err: str) -> Optional[dict]:
    """ssh's stderr -> {"type", "fp", "said"} when it refused a host key that changed, else None.
    `type`/`fp`: the key the device offered, as ssh printed it ("" when it did not); `said`: ssh's
    own last line, verbatim."""
    lines = [s.strip() for s in (err or "").splitlines() if s.strip()]
    if not lines or lines[-1] != _HK_VERDICT or not _HK_CHANGED.search(err or ""):
        return None
    m = _HK_FP.search(err or "")
    return {"type": m.group(1).upper() if m else "", "fp": m.group(2) if m else "", "said": _HK_VERDICT}


def hostkey_words(hk: dict) -> str:
    """The one line every caller shows (they show stderr's last line): what happened, what to do,
    and ssh's own words."""
    return ("its ssh host key changed — lanowl does not log in until you accept the new key on "
            f"the dashboard (ssh: \"{hk.get('said') or _HK_VERDICT}\")")


def lanowl_known_hosts(cfg: dict) -> list:
    """Every known_hosts file lanowl's ssh reads: its own (password logins, `access.known_hosts`)
    and the user's default one (lanowl's key, the host logs: hostlog.py)."""
    return list(dict.fromkeys([known_hosts_file(cfg), os.path.expanduser("~/.ssh/known_hosts")]))


def known_fingerprints(path: str, host: str) -> list:
    """[{"type", "fp"}] of `host`'s keys in the known_hosts file at `path` (hashed entries too)."""
    if not _HOST.match(host) or not os.path.exists(path):
        return []
    try:
        r = subprocess.run(["ssh-keygen", "-l", "-F", host, "-f", path], capture_output=True,
                           text=True, timeout=10)
    except (OSError, subprocess.SubprocessError):
        return []
    out = []
    for s in (r.stdout or "").splitlines() if r.returncode == 0 else []:
        m = _FOUND.match(s.strip())
        if m:
            out.append({"type": m.group(1), "fp": m.group(2)})
    return out


def fingerprint(line: str) -> Optional[dict]:
    """A known_hosts line ("host type base64") -> {"type", "fp"}, by ssh-keygen; None: not a key."""
    try:
        r = subprocess.run(["ssh-keygen", "-l", "-f", "-"], input=line + "\n", capture_output=True,
                           text=True, timeout=10)
    except (OSError, subprocess.SubprocessError):
        return None
    m = _FP_LINE.match((r.stdout or "").strip()) if r.returncode == 0 else None
    return {"type": m.group(2), "fp": m.group(1)} if m else None


async def keyscan(host: str, timeout_s: float = 8) -> tuple:
    """The host keys `host` offers now, read WITHOUT logging in (ssh-keyscan): ([{"type", "fp",
    "line"}], why-not). Only well-formed lines of the known key types are kept, rewritten as
    "<host> <type> <base64>"."""
    if not _HOST.match(host):
        return [], "not an address"
    rc, out, err = await _exec(["ssh-keyscan", "-T", str(int(timeout_s)), "-t", "ed25519,ecdsa,rsa",
                                host], timeout_s + 5)
    keys = []
    for s in (out or "").splitlines():
        m = _KEY_LINE.match(s.strip())
        if not m or m.group(1) != host:
            continue
        line = f"{host} {m.group(2)} {m.group(3)}"
        fp = fingerprint(line)
        if fp and all(k["fp"] != fp["fp"] for k in keys):
            keys.append({**fp, "line": line})
    if keys:
        return keys, ""
    # why, in lanowl's own words: what a server sent (its identification string, echoed on
    # stderr) is never shown
    said = "\n".join(s for s in (err or "").splitlines() if not s.startswith("#"))
    for pat, words in _SCAN_WHY:
        if pat.search(said):
            return [], words
    return [], "it did not answer" if rc is None else "it offered no host key"


_SCAN_WHY = ((re.compile(r"Connection refused", re.I), "it refused the connection"),
             (re.compile(r"timed out|timeout", re.I), "it did not answer"),
             (re.compile(r"No route to host|Network is unreachable", re.I), "no route to it"),
             (re.compile(r"Connection (?:closed|reset)", re.I), "it closed the connection"))


def _hashed_match(name: str, host: str) -> bool:
    """A hashed known_hosts name (`|1|salt|hash`, HMAC-SHA1 of the host keyed by the salt) is `host`'s?"""
    parts = name.split("|")
    if len(parts) != 4 or parts[1] != "1":
        return False
    try:
        salt, want = base64.b64decode(parts[2]), base64.b64decode(parts[3])
    except (ValueError, binascii.Error):
        return False
    return hmac.compare_digest(hmac.new(salt, host.encode(), hashlib.sha1).digest(), want)


def _without(text: str, host: str) -> str:
    """A known_hosts file's text with `host`'s keys out: a line for it alone goes, a line naming
    it among others keeps the others; comments, markers and other hosts' lines stay as they are."""
    out = []
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith("#") or s.startswith("@"):
            out.append(line)
            continue
        parts = s.split(None, 1)           # host and key are apart by spaces or tabs
        names, rest = parts[0], (parts[1] if len(parts) > 1 else "")
        if names.startswith("|"):
            if not _hashed_match(names, host):
                out.append(line)
            continue
        listed = names.split(",")
        keep = [n for n in listed if n not in (host, f"[{host}]:22")]
        if len(keep) == len(listed):
            out.append(line)
        elif keep:
            out.append(",".join(keep) + " " + rest)
    return "".join(x + "\n" for x in out)


def replace_hostkey(paths: list, host: str, lines: list) -> list:
    """`host`'s keys in each known_hosts file of `paths` that holds one replaced by `lines` (the
    first file when none holds it). Each file is written whole, to a temporary file beside it,
    then renamed over it: a failure leaves the old file as it was, never a host with no key at
    all (which ssh would trust on first use). Returns the files written; raises OSError."""
    if not _HOST.match(host) or not lines or any(not _KEY_LINE.match(x) or x.split(" ", 1)[0] != host
                                                  for x in lines):
        raise OSError("not a key of that host")
    with _KH_LOCK:                          # two Accepts at once: neither undoes the other
        return _replace_locked(paths, host, lines)


_KH_LOCK = threading.Lock()


def _replace_locked(paths: list, host: str, lines: list) -> list:
    held = [p for p in paths if hostkey_known(p, host)] or paths[:1]
    for p in held:
        try:
            with open(p, encoding="utf-8", errors="surrogateescape") as f:
                old = f.read()
        except FileNotFoundError:
            old = ""
        new = _without(old, host) + "".join(x + "\n" for x in lines)
        d = os.path.dirname(os.path.abspath(p))
        os.makedirs(d, exist_ok=True)
        fd, tmp = tempfile.mkstemp(prefix=".known_hosts-", dir=d)
        try:
            with os.fdopen(fd, "w", encoding="utf-8", errors="surrogateescape") as f:
                f.write(new)
                f.flush()
                os.fsync(f.fileno())
            os.chmod(tmp, 0o600)
            os.replace(tmp, p)
        except BaseException:
            with contextlib.suppress(OSError):
                os.remove(tmp)
            raise
    return held


class Access:
    def __init__(self, cfg: dict, inventory=None):
        c = cfg.get("access") or {}
        self.file = shared(cfg)
        self.path = self.file.path
        self.hostkey_any = {str(x) for x in (c.get("hostkey_any") or [])}
        self.known_hosts = known_hosts_file(cfg)
        self.inventory = inventory
        self._askpass: Optional[str] = None
        # told of every login's host key: (ip, {"type", "fp", "said"}) when it changed, (ip, None)
        # when a login went through with the key known (hostkeys.py)
        self.on_hostkey = None

    def heard(self, ip: str, rc, err: str, src: str = "access") -> str:
        """After an ssh/scp: a changed host key is told to `on_hostkey` and said in stderr's last
        line (what callers show); a login that went through is told too. `src`: "hostlog" for a
        login by lanowl's key, whose known_hosts is another file. Returns stderr."""
        hk = hostkey_change(err) if rc == 255 and ip not in self.hostkey_any else None
        if hk:
            err = (err or "").rstrip("\n") + "\n" + hostkey_words(hk)
        if self.on_hostkey is not None and (hk or rc == 0):
            try:
                self.on_hostkey(ip, hk, src)
            except Exception:
                log.exception("access: on_hostkey failed for %s", ip)
        return err

    @property
    def _data(self) -> dict:
        return self.file.data()

    def login_name(self, ip: str) -> str:
        d = self.inventory.get(ip) if self.inventory is not None else None
        named = str((d.attrs.get("credentials") if d is not None else "") or "")
        return named or self._data["devices"].get(ip, "")

    def login(self, ip: str) -> Optional[Login]:
        return self._data["logins"].get(self.login_name(ip))

    def has(self, ip: str) -> bool:
        """A login with a password: what ssh-with-a-password, sudo and HTTP logins need."""
        lg = self.login(ip)
        return lg is not None and bool(lg.password)

    def by_key(self, ip: str) -> bool:
        """Its login is lanowl's ssh key (kinds.py routes it through the key's shared
        connection, hostlog.py)."""
        lg = self.login(ip)
        return lg is not None and bool(lg.key)

    # --- ssh with a password ---------------------------------------------------
    def _askpass_path(self) -> str:
        if self._askpass is None or not os.path.exists(self._askpass):
            d = tempfile.mkdtemp(prefix="lanowl-askpass-")
            p = os.path.join(d, "askpass")
            with open(p, "w") as f:
                f.write('#!/bin/sh\nprintf \'%s\\n\' "$LANOWL_ASKPASS_PW"\n')
            os.chmod(p, stat.S_IRWXU)
            self._askpass = p
        return self._askpass

    def ssh_argv(self, ip: str, user: str, remote: str, tty: bool = False) -> list:
        any_key = ip in self.hostkey_any
        return (["ssh", "-T" if not tty else "-tt",
                 "-o", "BatchMode=no", "-o", "NumberOfPasswordPrompts=1",
                 "-o", "PubkeyAuthentication=no",
                 "-o", "PreferredAuthentications=keyboard-interactive,password",
                 "-o", "ConnectTimeout=8", "-o", "ServerAliveInterval=5",
                 "-o", "ServerAliveCountMax=3", "-o", "LogLevel=ERROR",
                 "-o", "StrictHostKeyChecking=" + ("no" if any_key else "accept-new"),
                 "-o", "UserKnownHostsFile=" + ("/dev/null" if any_key else self.known_hosts)]
                + LEGACY + ["-l", user, ip, "--", remote])

    def _env(self, lg: Login) -> dict:
        return dict(os.environ, SSH_ASKPASS=self._askpass_path(), SSH_ASKPASS_REQUIRE="force",
                    DISPLAY=os.environ.get("DISPLAY", ":0"), LANOWL_ASKPASS_PW=lg.password)

    def command(self, ip: str, remote: str, user_suffix: str = "") -> Optional[tuple]:
        """(argv, env, login) of an ssh command NOT run yet — for streaming its output into
        another process (backups.py). None = no login for it."""
        lg = self.login(ip)
        if lg is None or not lg.user or not lg.password:
            return None
        return self.ssh_argv(ip, lg.user + user_suffix, remote), self._env(lg), lg

    async def scp_get(self, ip: str, remote_path: str, local_path: str,
                      timeout_s: float = 60) -> tuple:
        """Copy one file from the device (scp over the SFTP protocol, the password through
        SSH_ASKPASS). (rc, err)."""
        lg = self.login(ip)
        if lg is None or not lg.user:
            return None, f"no login for {ip} in secrets.yaml"
        if not lg.password:
            return None, f"{ip}'s login is lanowl's ssh key, and this needs a password"
        any_key = ip in self.hostkey_any
        argv = (["scp", "-q", "-o", "BatchMode=no", "-o", "NumberOfPasswordPrompts=1",
                 "-o", "PubkeyAuthentication=no", "-o", "ConnectTimeout=8",
                 "-o", "StrictHostKeyChecking=" + ("no" if any_key else "accept-new"),
                 "-o", "UserKnownHostsFile=" + ("/dev/null" if any_key else self.known_hosts)]
                + LEGACY + [f"{lg.user}@{ip}:{remote_path}", local_path])
        rc, _, err = await _exec(argv, timeout_s, env=self._env(lg))
        return rc, self.heard(ip, rc, self.scrub(err, lg))

    async def ssh(self, ip: str, remote: str, stdin: Optional[bytes] = None,
                  timeout_s: float = 20, user_suffix: str = "", tty: bool = False,
                  sudo_pw: bool = False, raw: bool = False) -> tuple:
        """(rc, out, err) of `remote` on `ip`, logged in with its login from secrets.yaml;
        rc None = did not run (no login, ssh missing, timed out). `sudo_pw`: the password is
        written on stdin first, for a `sudo -S` in `remote`. `user_suffix`: RouterOS login
        flags."""
        lg = self.login(ip)
        if lg is None:
            return None, "", f"no login for {ip} in secrets.yaml"
        if not lg.user:
            return None, "", f"secrets.yaml has a password but no user for {ip}"
        if not lg.password:
            return None, "", f"{ip}'s login is lanowl's ssh key, and this needs a password"
        if sudo_pw:
            stdin = lg.password.encode() + b"\n" + (stdin or b"")
        rc, out, err = await _exec(self.ssh_argv(ip, lg.user + user_suffix, remote, tty),
                                   timeout_s, stdin=stdin, env=self._env(lg))
        # raw: a backup's content (a RouterOS export) is kept byte for byte — it is written
        # to the backup disk, never logged or shown
        return rc, out if raw else self.scrub(out, lg), self.heard(ip, rc, self.scrub(err, lg))

    @staticmethod
    def scrub(text: str, lg: Login) -> str:
        """A device may echo what it was sent (a tty does): the password never comes back out."""
        return text.replace(lg.password, "***") if lg.password and text else text


# --- `lanowl --check` ------------------------------------------------------------------------
def _public_key(path: str) -> str:
    """The public half of a key file: its .pub, else derived (no passphrase asked)."""
    try:
        with open(path + ".pub", encoding="utf-8") as f:
            return f.read().strip()
    except OSError:
        pass
    try:
        r = subprocess.run(["ssh-keygen", "-y", "-P", "", "-f", path], capture_output=True,
                           text=True, timeout=5)
        return r.stdout.strip() if r.returncode == 0 else ""
    except (OSError, subprocess.SubprocessError):
        return ""


def _open_to_others(path: str) -> bool:
    try:
        return bool(stat.S_IMODE(os.stat(path).st_mode) & 0o077)
    except OSError:
        return False


def report(cfg: dict, inv=None) -> tuple:
    """(text, problems): where every secret lanowl uses comes from, and what is missing —
    never a value. ✓ found · ○ not used · ✗ missing or wrong."""
    from .model import router_host
    f = shared(cfg)
    d = f.data()
    lines, bad = [], 0

    def row(mark: str, what: str, text: str):
        nonlocal bad
        bad += mark == "✗"
        lines.append(f"  {mark} {what:<15} {text}")

    if os.path.exists(f.path):
        mode = stat.S_IMODE(os.stat(f.path).st_mode)
        lines.append(f"Secrets: {f.path} · {len(d['logins'])} login(s), {len(d['tokens'])} "
                     f"token(s), mode {mode:o}")
    else:
        lines.append(f"Secrets: {f.path} · not found")
    if f.error:
        row("✗", "secrets.yaml", f.error)
    if _open_to_others(f.path) and not f.path.startswith("/run/secrets/"):
        row("✗", "secrets.yaml", f"others can read it: chmod 600 {f.path}")

    _report_tokens(cfg, row)
    _report_services(cfg, row, router_host(cfg))
    _report_key(cfg, d, row, lines)
    _report_logins(inv, d, row)
    return "\n".join(lines), bad


def _report_tokens(cfg: dict, row):
    for name, what, need, why in (
            ("telegram", "Telegram token", (cfg.get("telegram") or {}).get("chat_id"), "telegram.chat_id"),
            ("homeassistant", "Home Assistant", (cfg.get("access") or {}).get("ha_url"), "access.ha_url")):
        _, where = token_from(cfg, name)
        if where:
            row("✓", what, f"from {where}")
        elif need:
            row("✗", what, f"{why} is set and there is no token: `tokens: {{{name}: ...}}` in "
                           f"secrets.yaml, or {TOKENS[name]}")
        else:
            row("○", what, f"not used: no {why}")

    # The webhook's address is a secret like a token (it often carries a key). Needed only
    # while the channel is on; its bearer token is optional, most receivers want none.
    _, where = token_from(cfg, "webhook_url")
    if where:
        row("✓", "webhook address", f"from {where}")
    elif (cfg.get("webhook") or {}).get("enabled"):
        row("✗", "webhook address", f"webhook.enabled is on and there is no address: "
                                    f"`tokens: {{webhook_url: ...}}` in secrets.yaml, or {TOKENS['webhook_url']}")
    else:
        row("○", "webhook address", "not used: webhook.enabled is off")
    _, where = token_from(cfg, "webhook")
    row("✓" if where else "○", "webhook token",
        f"from {where}" if where else "none: the webhook sends no Authorization header")


def _report_services(cfg: dict, row, host: str):
    lg, where = service_login_from(cfg, "mikrotik")
    name = service_login_name(cfg, "mikrotik")
    if lg.user and lg.password:
        row("✓", "router login", f"{lg.user}, from {where}")
    elif host:
        row("✗", "router login", f"the router ({host}) is read with the login {name!r}: add it to "
                                 "secrets.yaml (a read-only user), or blank mikrotik.dhcp_source "
                                 "if the router is not a MikroTik")
    else:
        row("○", "router login", "not used: no router in mikrotik.dhcp_source")

    lg, where = service_login_from(cfg, "mqtt")
    named = (cfg.get("mqtt") or {}).get("credentials")
    if not (cfg.get("mqtt") or {}).get("host"):
        row("○", "MQTT login", "not used: no mqtt.host")
    elif lg.user:
        row("✓", "MQTT login", f"{lg.user}, from {where}")
    elif named:
        row("✗", "MQTT login", f"mqtt.credentials names {named!r}, which secrets.yaml does not have")
    else:
        row("○", "MQTT login", "none: the broker is used without one")


def _report_key(cfg: dict, d: dict, row, lines: list):
    key = ssh_key(cfg)
    src = KEY_ENV if os.environ.get(KEY_ENV, "").strip() else "secrets.yaml"
    wants = (any(x.key == "default" for x in d["logins"].values())
             or (cfg.get("hostlog") or {}).get("enabled"))
    if key and not os.path.exists(key):
        row("✗", "ssh key", f"{key} (from {src}) does not exist")
    elif key and _open_to_others(key):
        row("✗", "ssh key", f"others can read {key}, and ssh refuses such a key: chmod 600 {key}")
    elif key:
        row("✓", "ssh key", f"{key}, from {src}")
        pub = _public_key(key)
        if pub:
            lines.append(f"{'':20}its public half, for each key login's authorized_keys:")
            lines.append(f"{'':20}{pub}")
    elif wants:
        import glob
        own = sorted(x for x in glob.glob(os.path.expanduser("~/.ssh/id_*")) if not x.endswith(".pub"))
        if own:
            row("✓", "ssh key", f"ssh's own {own[0]} (no ssh_key in secrets.yaml)")
        else:
            row("✗", "ssh key", "a login uses lanowl's key (`key: true`) and there is none: "
                                "`ssh-keygen -t ed25519 -N '' -f config/id_ed25519`, then "
                                "`ssh_key: /config/id_ed25519` in secrets.yaml")
    else:
        row("○", "ssh key", "not used: no login with `key: true`")


def _report_logins(inv, d: dict, row):
    for n, x in d["logins"].items():
        if x.key not in ("", "default") and not os.path.exists(x.key):
            row("✗", "ssh key", f"login {n!r}: its key {x.key} does not exist")
    have = d["logins"]
    for dev in (inv.devices if inv is not None else []):
        n = str(dev.attrs.get("credentials") or "")
        if n and n not in have:
            row("✗", "login", f"{dev.name} ({dev.ip}) names {n!r}, which secrets.yaml does not "
                              "have (or has with neither a password nor a key)")
    for ip, n in d["devices"].items():
        if n not in have:
            row("✗", "login", f"devices: {ip} names {n!r}, which secrets.yaml does not have")
    if d["odd"]:
        row("✗", "login", f"devices: {d['odd']} line(s) with no address: each is `address: a login's name`, "
                          "and a password or a token there is not read")
