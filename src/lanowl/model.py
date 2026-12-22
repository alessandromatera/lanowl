"""Config + inventory loading and the device data model."""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Any, Optional


@dataclass
class Device:
    ip: str
    name: str
    group: str = "misc"
    criticality: str = "low"
    checks: list = field(default_factory=list)   # list of {type, port?, community?}
    note: str = ""
    attrs: dict = field(default_factory=dict)     # role, mikrotik_rest, ...

    @property
    def is_critical(self) -> bool:
        return self.criticality == "critical"


@dataclass
class Inventory:
    devices: list = field(default_factory=list)
    groups: dict = field(default_factory=dict)    # group -> {majority_down_critical: bool}
    path: str = ""                                 # the file it was read from

    def __post_init__(self):
        self.by_ip = {d.ip: d for d in self.devices}
        self._names = {d.name.casefold() for d in self.devices}

    def rebind(self, device: Device, new_ip: str):
        """Point a device at a new address (DHCP drift) and refresh the IP index.
        Keeps the originally-configured address in attrs for reference."""
        old_ip = device.ip
        self.by_ip.pop(old_ip, None)
        device.attrs.setdefault("configured_ip", old_ip)
        device.ip = new_ip
        self.by_ip[new_ip] = device

    def add(self, device: Device):
        """A device watched at runtime (sites.py: picked from a site's DHCP list).
        The next sweep probes it — run_sweep reads `devices` every cycle."""
        if device.ip in self.by_ip:
            return
        self.devices.append(device)
        self.by_ip[device.ip] = device
        self._names.add(device.name.casefold())

    def rename(self, device: Device, name: str):
        """The owner's name for it (names.py). The inventory's name is kept in attrs, and
        both keep owning the device's history (`owns` matches a row recorded at another
        address by the name it was recorded under)."""
        device.attrs.setdefault("listed_name", device.name)
        device.name = name
        self._names.add(name.casefold())

    def remove(self, ip: str):
        d = self.by_ip.pop(ip, None)
        if d is not None:
            self.devices.remove(d)
            self._names.discard(d.name.casefold())

    def is_known(self, ip: str) -> bool:
        return ip in self.by_ip

    def owns(self, ip: str, name: str = "") -> bool:
        """Is a row of history about a device monitored NOW?

        By address — including the configured one of a device DHCP has since moved — or, for
        a row recorded at an address it held in between, by the name it was recorded under.
        A device taken out of the inventory owns nothing: its old outages are not the
        network's story any more, and would otherwise linger in the logbook and in the
        model's context for as long as history is kept."""
        if ip in self.by_ip or any(d.attrs.get("configured_ip") == ip for d in self.devices):
            return True
        return bool(name) and name.casefold() in self._names

    def get(self, ip: str) -> Optional[Device]:
        return self.by_ip.get(ip)

    def in_group(self, group: str) -> list:
        return [d for d in self.devices if d.group == group]


_RESERVED = {"ip", "name", "group", "criticality", "checks", "note"}


def load_inventory(path: str) -> Inventory:
    import yaml
    with open(path, "r", encoding="utf-8") as f:
        raw = yaml.safe_load(f) or {}
    return inventory_from(raw, path)


def inventory_from(raw: dict, path: str) -> Inventory:
    """The inventory from inventory.yaml's parsed data (a save checks a file before it is one)."""
    raw = raw if isinstance(raw, dict) else {}
    devices = []
    for d in raw.get("devices") or []:
        attrs = {k: v for k, v in d.items() if k not in _RESERVED}
        devices.append(Device(
            ip=str(d["ip"]),
            name=d.get("name", str(d["ip"])),
            group=d.get("group", "misc"),
            criticality=d.get("criticality", "low"),
            checks=d.get("checks", [{"type": "icmp"}]) or [{"type": "icmp"}],
            note=d.get("note", ""),
            attrs=attrs,
        ))
    return Inventory(devices=devices, groups=raw.get("groups", {}), path=os.path.abspath(path))


def _env_override(cfg: dict) -> dict:
    """What differs between deployments of the same config.yaml, so one file serves all of
    them instead of forked copies that drift. (Secrets are not here: access.py reads them,
    from secrets.yaml or the environment, when they are used.)"""
    # The model server: a GPU model often runs on another machine than the monitor (a Mac's
    # Metal is out of a container's reach, for one), so each deployment names the road to it.
    if os.environ.get("LANOWL_MODEL_URL"):
        if cfg.get("model") is None:
            cfg["model"] = {}
        if isinstance(cfg["model"], dict):       # anything else: --check says what is wrong
            cfg["model"]["url"] = os.environ["LANOWL_MODEL_URL"]
    # The machine lanowl runs on. More than a label: the host-log watcher recognises its OWN
    # ssh logins by this address, so a wrong value turns every poll into "somebody else
    # logged in", and hides a real stranger who comes from the right address.
    if os.environ.get("LANOWL_HOST_IP"):
        cfg.setdefault("observer", {})
        cfg["observer"]["host_ip"] = os.environ["LANOWL_HOST_IP"]
    # The dashboard's port: 80 where lanowl has an address of its own, something else where
    # it shares a host with other services.
    if os.environ.get("LANOWL_WEB_PORT"):
        cfg.setdefault("web", {})
        cfg["web"]["port"] = int(os.environ["LANOWL_WEB_PORT"])
    return cfg


def load_config(path: str) -> dict:
    import yaml
    with open(path, "r", encoding="utf-8") as f:
        cfg = yaml.safe_load(f) or {}
    return config_from(cfg, path)


def config_from(cfg: dict, path: str) -> dict:
    """The config from config.yaml's parsed data, as a start reads it: the defaults that
    hang on where the file is, and the environment's overrides."""
    import copy
    cfg = copy.deepcopy(cfg) if isinstance(cfg, dict) else {}
    # the owner's own device kinds (kinds.py): a `profiles` folder beside config.yaml
    pr = cfg.get("profiles") if isinstance(cfg.get("profiles"), dict) else {}
    here = os.path.dirname(os.path.abspath(path))
    pr.setdefault("dir", os.path.join(here, "profiles"))
    cfg["profiles"] = pr
    # ...and every secret in secrets.yaml beside it (access.py)
    ac = cfg.get("access") if isinstance(cfg.get("access"), dict) else {}
    ac.setdefault("secrets_file", os.path.join(here, "secrets.yaml"))
    cfg["access"] = ac
    cfg["_path"] = os.path.abspath(path)          # where it was read from (lanowl's own backup)
    return _env_override(cfg)


# --- the model -------------------------------------------------------------------------
# Only Ollama for now; `provider` is there so a cloud API is one more value, not a new section.
PROVIDERS = ("ollama",)
DEFAULT_MODEL = "qwen3:30b"


def model_cfg(cfg: dict) -> dict:
    """config.yaml's `model:` section ({} when there is none)."""
    m = (cfg or {}).get("model")
    return m if isinstance(m, dict) else {}


def model_name(cfg: dict) -> str:
    return str(model_cfg(cfg).get("name") or DEFAULT_MODEL)


def think_setting(cfg: dict):
    """config.yaml's `model.think`, one for every call: False, True (the model's own default
    level) or the name of a level the model lists (Ollama's /api/show: low, medium, xhigh…).
    Not set: True. YAML reads on/off/yes/no as true/false; quoted, they mean the same here.
    "none" is not off: some models list it as a level of their own and Ollama reads it, so it
    is sent as the word "none" (a model that does not list it gets its default, like any
    other level it does not list)."""
    t = model_cfg(cfg).get("think", True)
    if isinstance(t, str):
        s = t.strip().lower()
        if s in ("", "true", "on", "yes"):
            return True
        if s in ("false", "off", "no"):
            return False
        return s
    return True if t is None else bool(t)


def think_words(t) -> str:
    """A `think_setting` in words."""
    return "off" if t is False else "on (the model's default level)" if t is True else f"level {t}"


def temperature_setting(cfg: dict) -> Optional[float]:
    """config.yaml's `model.temperature`: None is `auto` (also a missing key or null): the model's
    own, so no `temperature` is sent and Ollama applies the sampling the model lists. A number
    from 0 to 2 (not a bool) is sent on every call. Anything else is read as auto here, and
    `--check` says it is wrong."""
    t = model_cfg(cfg).get("temperature")
    if isinstance(t, bool) or not isinstance(t, (int, float)):
        return None
    return float(t) if 0 <= t <= 2 else None


def temperature_words(t: Optional[float]) -> str:
    """A `temperature_setting` in words."""
    return "the model's own" if t is None else f"{t:g}"


def model_set(cfg: dict) -> bool:
    """Is there a model to ask? Only when config.yaml has a `model:` section (or
    LANOWL_MODEL_URL gives one): a new install has none, and the owl is off — nothing is
    probed, nothing is reported missing — until the owner says where Ollama runs."""
    return bool(model_cfg(cfg)) or bool(os.environ.get("LANOWL_MODEL_URL"))


NO_MODEL = "no model set: the owl is off. Settings → The model says where Ollama runs"


def model_report(cfg: dict) -> tuple:
    """(text, problems) for `lanowl --check`: which model lanowl will ask, and what in
    config.yaml it would not read — a section it ignores means the defaults, silently."""
    m = model_cfg(cfg)
    lines, bad = [], 0

    def row(mark: str, what: str, text: str):
        nonlocal bad
        bad += mark == "✗"
        lines.append(f"  {mark} {what:<15} {text}")

    provider = str(m.get("provider") or "ollama")
    url = str(m.get("url") or "http://127.0.0.1:11434")
    where = " (from LANOWL_MODEL_URL)" if os.environ.get("LANOWL_MODEL_URL") else ""
    if not model_set(cfg) and "ollama" not in (cfg or {}) and (cfg or {}).get("model") is None:
        lines.append(f"Model: {NO_MODEL} (or `model:` in config.yaml)")
        return "\n".join(lines), bad
    lines.append(f"Model: {provider} · {model_name(cfg)} at {url}{where} · thinking {think_words(think_setting(cfg))}"
                 f" · temperature {temperature_words(temperature_setting(cfg))}")
    if not isinstance(m.get("think", True), (bool, str)) and m.get("think") is not None:
        row("✗", "model.think", "false, true (the model's default) or one of the model's levels "
                                "(Settings → The model lists them)")
    t = m.get("temperature")
    if t is not None and temperature_setting(cfg) is None and not (isinstance(t, str) and t.strip().lower() == "auto"):
        row("✗", "model.temperature", "auto (the model's own) or a number from 0 to 2")
    if "ollama" in (cfg or {}):
        row("✗", "config.yaml", "`ollama:` is not read any more: rename it `model:`, and its "
                                "`model:` key `name:`")
    if (cfg or {}).get("model") is not None and not isinstance(cfg.get("model"), dict):
        row("✗", "model", "should be a section (url, name, ...), not a value")
    if provider not in PROVIDERS:
        row("✗", "model.provider", f"{provider!r}: only {', '.join(PROVIDERS)} for now")
    if "model" in m:
        row("✗", "model.model", "is `model.name` now")
    return "\n".join(lines), bad


# --- where things are, from config: one definition each ------------------------------
MAIN_SITE = "home"


def num(v, default, cast=float):
    """A number from config.yaml, or the default: a word there must not stop lanowl."""
    try:
        return cast(default if v is None or isinstance(v, bool) else v)
    except (TypeError, ValueError, OverflowError):
        return cast(default)


def main_lans(cfg: dict) -> list:
    """The main site's own networks: `nets` of the `sites.list` entry keyed "home", else
    `actions.checks.lan_subnets`, else the whole of 192.168.0.0/16."""
    import ipaddress
    site = next((s for s in ((cfg or {}).get("sites") or {}).get("list") or []
                 if str(s.get("key")) == MAIN_SITE), None)
    nets = (site or {}).get("nets") or (((cfg or {}).get("actions") or {}).get("checks") or {}).get(
        "lan_subnets") or ["192.168.0.0/16"]
    out = []
    for n in nets:
        try:
            out.append(ipaddress.ip_network(str(n), strict=False))
        except ValueError:
            pass
    return out


def best_site(a, pairs, default: str = MAIN_SITE) -> str:
    """The site an address is on: of every (key, network) holding it, the most specific
    network's — so a remote site's 192.168.0.0/24 wins over a main site of 192.168.0.0/16.
    Equal ones: the first listed."""
    best, plen = default, -1
    for key, n in pairs:
        if a in n and n.prefixlen > plen:
            best, plen = key, n.prefixlen
    return best


def site_of(cfg: dict, ip: str) -> str:
    """`sites.list`'s key for an address, as sites.py places it; the main site by default."""
    import ipaddress
    try:
        a = ipaddress.ip_address(str(ip))
    except ValueError:
        return MAIN_SITE
    pairs = []
    for s in ((cfg or {}).get("sites") or {}).get("list") or []:
        for n in (s or {}).get("nets") or [] if isinstance(s, dict) else []:
            try:
                pairs.append((str(s.get("key")), ipaddress.ip_network(str(n), strict=False)))
            except ValueError:
                pass
    return best_site(a, pairs)


def on_main_side(cfg: dict, ip: str) -> bool:
    """Certainly the main site's: on a network its `sites.list` entry names, or on the main
    router's /24 (an access point, a switch). Such a router is no site of its own."""
    import ipaddress
    try:
        a = ipaddress.ip_address(str(ip))
    except ValueError:
        return False
    site = next((s for s in ((cfg or {}).get("sites") or {}).get("list") or []
                 if isinstance(s, dict) and str(s.get("key")) == MAIN_SITE), None) or {}
    nets = [str(n) for n in site.get("nets") or []]
    main = router_host(cfg)
    if main:
        nets.append(main + "/24")
    for n in nets:
        try:
            if a in ipaddress.ip_network(n, strict=False):
                return True
        except ValueError:
            pass
    return False


def on_main_lan(cfg: dict, ip: str) -> bool:
    """On the main site's networks, and not on a site of its own (which may sit inside the
    192.168.0.0/16 the main site has by default)."""
    import ipaddress
    try:
        a = ipaddress.ip_address(str(ip))
    except ValueError:
        return False
    return any(a in n for n in main_lans(cfg)) and site_of(cfg, ip) == MAIN_SITE


def on_own_network(cfg: dict, ip: str) -> bool:
    """On a network the owner named as theirs: the main site's (main_lans, and the main
    router's own /24 — a new install's 10.x or 172.16.x network names no `nets`) or any
    site's `nets` — a remote site's LAN behind its tunnel, the VPS's own /32. An internet
    address the inventory only watches (a ping target) is on none of them."""
    import ipaddress
    try:
        a = ipaddress.ip_address(str(ip))
    except ValueError:
        return False
    if any(a in n for n in main_lans(cfg) + router_lan(cfg)):
        return True
    for s in ((cfg or {}).get("sites") or {}).get("list") or []:
        for n in (s or {}).get("nets") or [] if isinstance(s, dict) else []:
            try:
                if a in ipaddress.ip_network(str(n), strict=False):
                    return True
            except ValueError:
                pass
    return False


# --- may lanowl scan a device's ports ---------------------------------------------------------
SCAN_DENY = ("security", "iot")          # without a choice of its own: cheap IoT hangs under -sV


def scan_choice(dev) -> Optional[bool]:
    """The device's own `scan: true|false` in inventory.yaml (chosen at setup, changed on its
    settings); None when it says nothing."""
    v = (getattr(dev, "attrs", None) or {}).get("scan")
    if isinstance(v, bool):
        return v
    s = str(v).strip().lower() if v is not None else ""
    return True if s in ("true", "yes", "on") else False if s in ("false", "no", "off") else None


def scan_deny(cfg: dict) -> set:
    """The groups the monthly deep scan leaves out when a device has no `scan` of its own."""
    s = (((cfg or {}).get("updates") or {}).get("scan") or {})
    return set(s.get("deny_groups") or SCAN_DENY)


def scan_state(cfg: dict, dev) -> tuple:
    """(scanned, why not) for the monthly deep scan (updates.py) — on any site: never lanowl's
    own host, never an address on no network of the owner's; then the device's own `scan`;
    without one, its group (`updates.scan.deny_groups`)."""
    if dev.ip == str(((cfg or {}).get("observer") or {}).get("host_ip") or ""):
        return False, "lanowl's own host"
    if not on_own_network(cfg, dev.ip):
        return False, "not on a network of yours"
    c = scan_choice(dev)
    if c is not None:
        return c, "" if c else "switched off on its settings"
    if dev.group in scan_deny(cfg):
        return False, f"the {dev.group} group is left out (version probes crash it)"
    return True, ""


_LAN_RANGES = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")


def is_lan(ip: str) -> bool:
    """A home network's address (RFC 1918): not loopback, not public, not a documentation range."""
    import ipaddress
    try:
        a = ipaddress.ip_address(str(ip))
    except ValueError:
        return False
    return a.version == 4 and any(a in ipaddress.ip_network(n) for n in _LAN_RANGES)


def router_lan(cfg: dict) -> list:
    """The main router's own /24: where its ARP table and its monthly scan look for the main
    site's fixed addresses when `sites.list` names no network for it. [] without a router
    known by its address."""
    import ipaddress
    host = router_host(cfg)
    return [ipaddress.ip_network(host + "/24", strict=False)] if is_lan(host) else []


def router_host(cfg: dict) -> str:
    """The main router's address: `mikrotik.api.host`, else the host of
    `mikrotik.dhcp_source`. "" = no router configured."""
    from urllib.parse import urlparse
    mk = (cfg or {}).get("mikrotik") or {}
    return str((mk.get("api") or {}).get("host") or urlparse(str(mk.get("dhcp_source") or "")).hostname or "")


def link_names(cfg: dict) -> tuple:
    """(main, backup): what the owner calls the two internet links (`wan.path.main` /
    `wan.path.backup`), for every message that names one."""
    p = ((cfg or {}).get("wan") or {}).get("path") or {}
    return str(p.get("main") or "main link"), str(p.get("backup") or "backup link")


def wan_failover(cfg: dict) -> bool:
    """Is there a backup internet link to tell apart from the main one? Only when the owner
    configured how to see it (`wan.path.route_comment`, the main default route's comment on
    the router). Most networks have one line: then the internet is just ok or down."""
    return bool((((cfg or {}).get("wan") or {}).get("path") or {}).get("route_comment"))


def wan_links(cfg: dict) -> dict:
    """The internet links as the owner configured them (`wan.path`):
      failover      a backup link exists and can be told apart (wan_failover)
      main, backup  their names
      main_probe    an address the router sends ONLY over the main link ("" = none)
      backup_probe  ...ONLY over the backup link
      standby       the backup switches its uplink on only when the router fails over to it,
                    so its silence while the main link carries traffic is normal"""
    p = ((cfg or {}).get("wan") or {}).get("path") or {}
    main, backup = link_names(cfg)
    return {"failover": wan_failover(cfg), "main": main, "backup": backup,
            "main_probe": str(p.get("main_probe") or ""), "backup_probe": str(p.get("backup_probe") or ""),
            "standby": bool(p.get("backup_standby", False))}
