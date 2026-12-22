"""Facts the daily security review reads about who can reach what (exposure.py). Pure functions
over what a router, a camera or a Shelly answered: nothing here talks to a device.

  - A RouterOS router's FORWARD chain, read top-down the way the router reads it, and written out
    per network: from the guest network, a neighbour's, a VPN or an overlay, what a NEW
    connection into the LAN meets, rule by rule, and what gets through at the end. Raw rules make
    a model add them up itself, and it can miss what they add up to — an accept that opens a
    device to another network on every port, an interface no rule drops — so it is said in words.
  - Its connection table, once a day: per device, what talks to the internet right now
    (connections, protocol and port, how many remote addresses), what the internet reaches
    through a port forward, and what crosses between the router's own networks. A device that
    was not calling out in the last reads is marked as new.
  - A Reolink camera's or NVR's settings and a Shelly's cloud links, from their own APIs, as a
    whitelist of fields: a password, a mail or FTP login, an e-mail address, a Wi-Fi key are
    never put in.
"""
from __future__ import annotations

import ipaddress
import re
import time
from collections import Counter
from typing import Callable, Optional

# a Cloudflare tunnel route as TUNNEL_ROUTES prints it: "route: <host or *> <path or -> -> <service>",
# the three fields without an ASCII space in them (TUNNEL_ROUTES turns every one into "_"; any other
# whitespace — a no-break space — is part of the field, never a separator), and the one
# exact note after them when cloudflared checks Access itself — nothing else counts as that note
ROUTE = re.compile(r"^route: ([^ \n]+) ([^ \n]+) -> ([^ \n]+)( \(cloudflared checks Access itself\))?$", re.M)

# --- RouterOS `print terse` --------------------------------------------------------------------
_HEAD = re.compile(r"^\s*(\d+)\s+((?:[A-Za-z*]+\s+)*)(.*)$")      # the flags have gaps: "SAC  d"
_KEYAT = re.compile(r"(?:^|\s)([a-z][a-z0-9-]{0,40})=")


def split_head(line: str) -> Optional[tuple]:
    """(number, flags, the rest) of one `print terse` line; None: it is not one."""
    m = _HEAD.match(line)
    return (int(m.group(1)), "".join(m.group(2).split()), m.group(3)) if m else None


def pairs(rest: str) -> list:
    """[(key, value)] of "key=value key=value", a value with spaces whole."""
    keys = list(_KEYAT.finditer(rest))
    return [(k.group(1), rest[k.end():keys[i + 1].start() if i + 1 < len(keys) else len(rest)].strip())
            for i, k in enumerate(keys)]


def terse(text: str, first: str = "") -> list:
    """RouterOS `print terse` lines as dicts: {"_n": its number, "_flags": "X"…, key: value}.
    A comment comes first and may hold anything, spaces and "x=y" included: it runs to the menu's
    `first` real key (" chain=" for a filter rule), so a comment cannot make up a field."""
    out = []
    for ln in (text or "").splitlines():
        n, flags, rest = split_head(ln) or (0, "", "")
        if "=" not in rest:
            continue
        row = {"_n": n, "_flags": flags}
        if rest.startswith("comment="):
            at = rest.find(f" {first}=") if first else -1
            if at < 0:
                continue                    # a comment with no end lanowl can find: not guessed at
            row["comment"], rest = rest[8:at], rest[at + 1:]
        # the last of a key wins: the real fields come after the comment, so a comment that
        # reads like a field cannot stand in for one
        row.update(pairs(rest))
        out.append(row)
    return out


def tagged(out: str, tag: str) -> dict:
    """The sections of one ssh read whose parts were marked `:put "== <tag> <name>"`."""
    secs, name = {}, None
    mark = f"== {tag} "
    for ln in (out or "").splitlines():
        if ln.startswith(mark):
            name = ln[len(mark):].strip()
            secs[name] = []
        elif name is not None:
            secs[name].append(ln)
    return {k: "\n".join(v) for k, v in secs.items()}


# --- addresses ---------------------------------------------------------------------------------
def nets(value: str) -> Optional[list]:
    """The IPv4 networks a RouterOS address value covers ("192.168.10.5", "10.8.0.0/24",
    "10.8.0.5-10.8.0.9"); None when it is not one lanowl can read (IPv6, a name)."""
    out = []
    for part in str(value or "").split(","):
        part = part.strip()
        try:
            if "-" in part:
                a, b = (ipaddress.IPv4Address(x.strip()) for x in part.split("-", 1))
                out += list(ipaddress.summarize_address_range(a, b))
            else:
                out.append(ipaddress.IPv4Network(part, strict=False))
        except ValueError:
            return None
    return out or None


def relation(net, covered: list) -> str:
    """How much of `net` the networks `covered` take: "all", "some" or "none"."""
    if any(net.subnet_of(c) for c in covered):
        return "all"
    return "some" if any(net.overlaps(c) for c in covered) else "none"


def neg_of(v: str) -> tuple:
    v = str(v or "")
    return (True, v[1:]) if v.startswith("!") else (False, v)


def _addr(v: str) -> str:
    """An address as the connection table writes it, without its port (RouterOS 6 writes
    "1.2.3.4:443")."""
    v = str(v or "")
    return v.rsplit(":", 1)[0] if v.count(":") == 1 else v


def _ip(v: str):
    try:
        return ipaddress.IPv4Address(_addr(v))
    except ValueError:
        return None


def is_internet(a) -> bool:
    """An address on the internet: global, and not a multicast group (a camera's ONVIF discovery
    goes to 239.255.255.250, which is not the internet)."""
    return a is not None and a.is_global and not a.is_multicast


# --- the router's own networks ------------------------------------------------------------------
def networks(addrs: list, members: list) -> dict:
    """The router's networks: {"ifaces": {iface: [IPv4Interface]}, "lists": {iface: {list}},
    "own": {its own addresses}} from `/ip address print terse` and `/interface list member print
    terse`. A disabled address or member is left out."""
    ifaces: dict = {}
    own = set()
    for a in addrs:
        if "X" in a["_flags"] or "I" in a["_flags"]:
            continue
        try:
            itf = ipaddress.IPv4Interface(a.get("address", ""))
        except ValueError:
            continue
        ifaces.setdefault(a.get("interface", ""), []).append(itf)
        own.add(itf.ip)
    lists: dict = {}
    for m in members:
        if "X" in m["_flags"] or "I" in m["_flags"]:
            continue
        lists.setdefault(m.get("interface", ""), set()).add(m.get("list", ""))
    return {"ifaces": ifaces, "lists": lists, "own": own}


def where(net: dict, a) -> tuple:
    """(interface, network) of the router's network an address is in, ("", None) for none."""
    if a is None:
        return "", None
    for itf, xs in net["ifaces"].items():
        for x in xs:
            if x.network.prefixlen < 32 and a in x.network:
                return itf, x.network
    return "", None


# --- the forward chain, read --------------------------------------------------------------------
# the fields a rule may have that do not narrow what it matches
NOT_MATCHERS = {"_n", "_flags", "comment", "chain", "action", "log", "log-prefix", "jump-target",
                "reject-with", "address-list", "address-list-timeout", "disabled", "dynamic",
                "invalid", "bytes", "packets", "src-mac-address-not-set"}
PORT_FIELDS = ("protocol", "dst-port", "port", "src-port")
DECIDES = {"accept": "ACCEPT", "drop": "DROP", "reject": "REJECT", "tarpit": "DROP"}
SKIP_ACTIONS = {"passthrough", "log", "add-src-to-address-list", "add-dst-to-address-list",
                "fasttrack-connection", "mark-connection", "mark-packet", "mark-routing"}
RULES_MAX = 300


def _iface_match(r: dict, side: str, iface: str, lists: set) -> Optional[bool]:
    """Does a rule's in- (or out-) interface and interface list take this interface? None: not known."""
    ok: Optional[bool] = True
    v = r.get(f"{side}-interface")
    if v:
        neg, name = neg_of(v)
        ok = (name == iface) != neg
    v = r.get(f"{side}-interface-list")
    if v and ok:
        neg, name = neg_of(v)
        if name == "all":
            hit: Optional[bool] = True
        elif name == "none":
            hit = False
        elif name in ("dynamic", "static"):
            return None
        else:
            hit = name in lists
        ok = hit != neg
    return ok


def _amount(r: dict, field: str, net, addr_lists: dict) -> tuple:
    """(how much of `net` a rule's address field takes: all/some/none, the words for "some")."""
    v = r.get(field)
    if v:
        neg, val = neg_of(v)
        ns = nets(val)
        if ns is None:
            return "some", f"{'not ' if neg else ''}{val}"
        rel = relation(net, ns)
        if neg:
            rel = {"all": "none", "none": "all"}.get(rel, rel)
        return rel, f"{'not ' if neg else ''}{val}"
    v = r.get(f"{field}-list")
    if v:
        neg, name = neg_of(v)
        entries = addr_lists.get(name)
        if entries is None:
            return "some", f"{'not ' if neg else ''}in address list {name} (not read)"
        ns = [n for e in entries for n in (nets(e.get("address", "")) or [])]
        rel = relation(net, ns) if ns else "none"
        if neg:
            rel = {"all": "none", "none": "all"}.get(rel, rel)
        return rel, f"{'not ' if neg else ''}in address list {name} ({list_words(entries)})"
    return "all", ""


def list_words(entries: list, most: int = 8) -> str:
    """An address list as words: "3 addresses: 10.8.0.2 «a phone», 10.8.0.3"."""
    xs = [e.get("address", "") + (f" «{e['comment'][:40]}»" if e.get("comment") else "")
          for e in entries[:most]]
    more = f", and {len(entries) - most} more" if len(entries) > most else ""
    return f"{len(entries)} address{'es' if len(entries) != 1 else ''}" + (": " + ", ".join(xs) + more if xs else "")


def _ports(r: dict) -> str:
    bits = []
    if r.get("protocol"):
        bits.append(r["protocol"])
    for k, w in (("dst-port", "port"), ("port", "port"), ("src-port", "from port")):
        if r.get(k):
            bits.append(f"{w} {r[k]}")
    return " ".join(bits)


def _new_conn(r: dict) -> bool:
    """Does the rule apply to a NEW connection that no NAT rule touched?"""
    cs = r.get("connection-state")
    if cs:
        neg, val = neg_of(cs)
        if ("new" in val.split(",")) == neg:
            return False
    cn = r.get("connection-nat-state")
    if cn:
        neg, val = neg_of(cn)
        if not neg:                         # dstnat / srcnat: not a plain connection
            return False
    return "ipsec-policy" not in r


def read_forward(rules: list, net: dict, addr_lists: dict, name_of: Callable) -> list:
    """The forward chain, read top-down for a NEW connection from each of the router's networks
    that is neither LAN nor WAN (by the interface lists) into each LAN network: the rules that
    apply, in order, and what gets through at the end. Lines for the review."""
    ifaces, lists = net["ifaces"], net["lists"]
    lan = [i for i in ifaces if "LAN" in lists.get(i, set())]
    if not lan:
        return ["(no interface is in an interface list called LAN: lanowl cannot tell which "
                "network is the LAN, so it does not read the forward chain for it)"]
    srcs = [i for i in ifaces if not ({"LAN", "WAN"} & lists.get(i, set()))
            and any(x.network.prefixlen < 32 for x in ifaces[i])]
    if not srcs:
        return ["(every network of the router is LAN or WAN by its interface lists: nothing else to read)"]
    rules = rules[:RULES_MAX]               # read with `where chain=forward`
    out = []
    for s in srcs:
        snet = next(x.network for x in ifaces[s] if x.network.prefixlen < 32)
        sl = sorted(lists.get(s, set()))
        for d in lan:
            dnet = next((x.network for x in ifaces[d] if x.network.prefixlen < 32), None)
            if dnet is None:
                continue
            out.append(f"From {s} ({snet}{', list ' + ', '.join(sl) if sl else ''}) into the LAN "
                       f"({d} {dnet}), a NEW connection meets:")
            out += _walk(rules, s, snet, d, dnet, lists, addr_lists, name_of)
    return out


def _walk(rules, s, snet, d, dnet, lists, addr_lists, name_of) -> list:
    out, applied = [], 0
    for r in rules:
        if "X" in r["_flags"] or "I" in r["_flags"]:
            continue
        act = r.get("action", "accept")
        if act in SKIP_ACTIONS or not _new_conn(r):
            continue
        cond = []
        ok_in = _iface_match(r, "in", s, lists.get(s, set()))
        ok_out = _iface_match(r, "out", d, lists.get(d, set()))
        if ok_in is False or ok_out is False:
            continue
        if ok_in is None or ok_out is None:
            cond.append("an interface list lanowl cannot resolve")
        src_rel, src_w = _amount(r, "src-address", snet, addr_lists)
        dst_rel, dst_w = _amount(r, "dst-address", dnet, addr_lists)
        if src_rel == "none" or dst_rel == "none":
            continue
        ports = _ports(r)
        other = sorted(k for k in r if k not in NOT_MATCHERS and k not in PORT_FIELDS
                       and k not in ("in-interface", "in-interface-list", "out-interface",
                                     "out-interface-list", "src-address", "dst-address",
                                     "src-address-list", "dst-address-list", "connection-state",
                                     "connection-nat-state"))
        cond += [f"{k}={r[k]}"[:60] for k in other]
        head = f"  - rule {r['_n']}" + (f" «{r['comment'][:80]}»" if r.get("comment") else "") + ": "
        if act in ("jump", "return"):
            out.append(head + f"{act}{' to chain ' + r.get('jump-target', '?') if act == 'jump' else ''} — "
                              "lanowl does not follow it, so what happens after it is not known")
            return out
        if act not in DECIDES:
            continue
        applied += 1
        who = "" if src_rel == "all" else f" when the sender is {src_w}"
        to = "every LAN device" if dst_rel == "all" else _targets(r, dst_w, dnet, name_of)
        what = ports or "every protocol and port"
        out.append(head + f"{DECIDES[act]} to {to}{who} — {what}"
                   + (f" (only when {', '.join(cond)})" if cond else ""))
        if src_rel == "all" and dst_rel == "all" and not ports and not cond:
            out.append("    nothing from this network gets past this rule into the LAN"
                       if act != "accept" else
                       "    so everything from this network reaches every LAN device, every protocol and port")
            return out
    out.append("  - no rule applies to it: anything arriving on " + s + " reaches every LAN device, every "
               "protocol and port (RouterOS forwards what no rule drops)" if not applied else
               "  - and no later rule drops the rest: what the rules above let through reaches every LAN "
               "device, every protocol and port (RouterOS forwards what no rule drops)")
    return out


def _targets(r: dict, words: str, dnet, name_of: Callable) -> str:
    v = r.get("dst-address")
    if v and not v.startswith("!"):
        ns = nets(v) or []
        if ns and all(n.prefixlen == 32 for n in ns) and len(ns) <= 8:
            return ", ".join(who(str(n.network_address), name_of) for n in ns)
    return words


def who(ip: str, name_of: Callable) -> str:
    """"192.168.10.31 (printer, office)", or the address alone."""
    n = name_of(ip)
    if not n:
        return ip
    name, group = n
    return f"{ip} ({name}{', ' + group if group else ''})"


# --- the connection table -----------------------------------------------------------------------
CONN_MAX = 20000            # a bigger table is not read: its size is said instead
DEVICES_MAX = 60            # devices listed per section; the rest counted
HISTORY = 7                 # days of callers kept per router, for "new"
NEW_AFTER = 3               # earlier days needed before anything is called new


def _proto_port(c: dict) -> str:
    p = c.get("protocol") or "?"
    port = c.get("dst-port") or (c.get("dst-address", "").rsplit(":", 1)[1]
                                 if c.get("dst-address", "").count(":") == 1 else "")
    return f"{p} {port}" if port and p in ("tcp", "udp", "sctp", "udp-lite", "dccp") else p


def _ports_words(cnt: Counter, most: int = 5) -> str:
    xs = [f"{k}" + (f" ×{n}" if n > 1 else "") for k, n in cnt.most_common(most)]
    return ", ".join(xs) + (f", and {len(cnt) - most} more" if len(cnt) > most else "")


def connections(rows: list, net: dict, name_of: Callable, earlier: list, total: int,
                at: Optional[float] = None) -> tuple:
    """(lines, the internal addresses calling out now). `earlier`: the addresses that were calling
    out on each of the earlier days lanowl read this table, one set a day."""
    wan = {i for i, ls in net["lists"].items() if "WAN" in ls}
    out_by: dict = {}
    in_by: dict = {}
    cross: dict = {}
    mine = to_net = 0
    for c in rows:
        s, d = _ip(c.get("src-address")), _ip(c.get("dst-address"))
        if s is None or d is None:
            continue
        if s in net["own"]:
            mine += 1
            continue
        flags = c.get("_flags", "")
        if "d" in flags and is_internet(s):
            inside = _ip(c.get("reply-src-address")) or d
            e = in_by.setdefault(str(inside), {"n": 0, "ports": Counter(), "remotes": set()})
            e["n"] += 1
            e["ports"][_proto_port(c)] += 1
            e["remotes"].add(s)
            continue
        si, _ = where(net, s)
        if not si or si in wan:
            continue
        if is_internet(d):
            to_net += 1
            e = out_by.setdefault(str(s), {"n": 0, "ports": Counter(), "remotes": set(), "iface": si})
            e["n"] += 1
            e["ports"][_proto_port(c)] += 1
            e["remotes"].add(d)
            continue
        di, _ = where(net, d)
        if di and di != si and di not in wan and d not in net["own"]:
            e = cross.setdefault((si, str(s), di, str(d)), {"n": 0, "ports": Counter()})
            e["n"] += 1
            e["ports"][_proto_port(c)] += 1
    lan = {i for i, ls in net["lists"].items() if "LAN" in ls}
    when = time.strftime("%H:%M", time.localtime(at or time.time()))
    lines = [f"== who talks to the internet now (the router's connection table at {when}: "
             f"{total} connections, {to_net} from its networks to internet addresses"
             + (f", {mine} of the router's own" if mine else "") + ")"]
    seen_before = [set(x) for x in earlier[-HISTORY:]]
    for ip, e in sorted(out_by.items(), key=lambda x: (-x[1]["n"], x[0]))[:DEVICES_MAX]:
        new = (len(seen_before) >= NEW_AFTER and not any(ip in s for s in seen_before))
        where_w = "" if e["iface"] in lan else f", network {e['iface']}"
        lines.append(f"{who(ip, name_of)}{where_w}: {e['n']} connection{'s' if e['n'] != 1 else ''} — "
                     f"{_ports_words(e['ports'])} — {len(e['remotes'])} remote address"
                     f"{'es' if len(e['remotes']) != 1 else ''}"
                     + (f" — NEW: not calling out on the last {len(seen_before)} days lanowl read" if new else ""))
    if len(out_by) > DEVICES_MAX:
        rest = sorted(out_by.items(), key=lambda x: (-x[1]["n"], x[0]))[DEVICES_MAX:]
        lines.append(f"…and {len(rest)} more devices, {sum(e['n'] for _, e in rest)} connections")
    if not out_by:
        lines.append("(none)")
    if len(seen_before) < NEW_AFTER:
        lines.append(f"(lanowl has read this table on {len(seen_before)} earlier day{'s' if len(seen_before) != 1 else ''}: "
                     f"a device is called new after {NEW_AFTER})")
    if in_by:
        lines.append("== reached FROM the internet now (connections a port forward or UPnP let in)")
        for ip, e in sorted(in_by.items(), key=lambda x: (-x[1]["n"], x[0]))[:DEVICES_MAX]:
            lines.append(f"{who(ip, name_of)}: {e['n']} connection{'s' if e['n'] != 1 else ''} — "
                         f"{_ports_words(e['ports'])} — from {len(e['remotes'])} internet address"
                         f"{'es' if len(e['remotes']) != 1 else ''}")
    if cross:
        lines.append("== crossing between the router's networks now (new or open connections)")
        for (si, s, di, d), e in sorted(cross.items(), key=lambda x: (-x[1]["n"], x[0]))[:DEVICES_MAX]:
            lines.append(f"from {si}: {who(s, name_of)} → {di}: {who(d, name_of)} — {e['n']} "
                         f"connection{'s' if e['n'] != 1 else ''} — {_ports_words(e['ports'])}")
    return lines, sorted(out_by)


# --- a Reolink camera or NVR --------------------------------------------------------------------
REOLINK_READS = ("GetDevInfo", "GetP2p", "GetUpnp", "GetNetPort", "GetLocalLink", "GetUser",
                 "GetPush", "GetEmail", "GetFtp", "GetNtp")
_SAFE = re.compile(r"[^A-Za-z0-9 ._()/:+-]")


def safe(v, n: int = 60) -> str:
    """A device's own text, reduced to plain characters and cut: it goes into a prompt."""
    return _SAFE.sub("", str(v if v is not None else ""))[:n].strip()


def _on(v) -> str:
    return "on" if str(v) in ("1", "True", "true") else "off" if str(v) in ("0", "False", "false") else "?"


def _body(item: dict) -> dict:
    """A Reolink answer's value without its one wrapping key ({"P2p": {...}} → {...})."""
    v = item.get("value")
    if isinstance(v, dict) and len(v) == 1 and isinstance(next(iter(v.values())), (dict, list)):
        v = next(iter(v.values()))
    return v if isinstance(v, (dict, list)) else {}


def _sched(b: dict):
    s = b.get("schedule") if isinstance(b, dict) else None
    if isinstance(s, dict) and "enable" in s:
        return s["enable"]
    return b.get("enable") if isinstance(b, dict) else None


def reolink_facts(items: list) -> str:
    """A Reolink's settings from one batch of `Get*` reads (REOLINK_READS), as facts. Only the
    fields named here are read out of the answer — never a password, a login, an address."""
    got = {}
    for it in items or []:
        if isinstance(it, dict) and it.get("cmd") in REOLINK_READS:
            got[it["cmd"]] = it
    lines = []

    def b(cmd):
        it = got.get(cmd)
        if it is None:
            return None
        if it.get("code") != 0:
            lines.append(f"{cmd[3:]}: not read (the device answered code {safe(it.get('code'), 6)})")
            return None
        return _body(it)

    v = b("GetDevInfo")
    if isinstance(v, dict):
        ch = v.get("channelNum")
        lines.append(f"model {safe(v.get('model'))}, hardware {safe(v.get('hardVer'))}, firmware "
                     f"{safe(v.get('firmVer'))}" + (f", {safe(ch, 4)} channels (an NVR)" if str(ch) not in ("", "0", "1", "None") else ""))
    v = b("GetP2p")
    if isinstance(v, dict):
        lines.append(f"P2P (Reolink's relay: its app reaches it from anywhere through Reolink's servers): {_on(v.get('enable'))}")
    v = b("GetUpnp")
    if isinstance(v, dict):
        lines.append(f"UPnP (it may open ports on the router by itself): {_on(v.get('enable'))}")
    v = b("GetNetPort")
    if isinstance(v, dict):
        ps = []
        for k, w in (("http", "HTTP (plain-http admin page)"), ("https", "HTTPS"), ("rtsp", "RTSP"),
                     ("onvif", "ONVIF"), ("rtmp", "RTMP")):
            if f"{k}Port" in v or f"{k}Enable" in v:
                ps.append(f"{w} {safe(v.get(k + 'Port'), 6)} {_on(v.get(k + 'Enable', 1))}")
        if "mediaPort" in v:
            ps.append(f"media (Reolink's client protocol) {safe(v.get('mediaPort'), 6)} on")
        lines.append("ports: " + " · ".join(ps))
    v = b("GetLocalLink")
    if isinstance(v, dict):
        st = v.get("static") if isinstance(v.get("static"), dict) else {}
        dns = v.get("dns") if isinstance(v.get("dns"), dict) else {}
        lines.append(f"network: {safe(v.get('type'), 12)}, link {safe(v.get('activeLink'), 12)}"
                     + (f", gateway {safe(st.get('gateway'), 40)}" if st.get("gateway") else "")
                     + (f", DNS {safe(dns.get('dns1'), 40)}" if dns.get("dns1") else ""))
    v = b("GetUser")
    if isinstance(v, list):
        us = [f"{safe(u.get('userName'), 32)} ({safe(u.get('level'), 12)})" for u in v[:12] if isinstance(u, dict)]
        lines.append(f"accounts: {len(v)} — " + ", ".join(us))
    v = b("GetPush")
    if isinstance(v, dict):
        lines.append(f"push notifications (through Reolink's cloud, to its app): {_on(_sched(v))}")
    v = b("GetEmail")
    if isinstance(v, dict):
        to = sum(1 for k in ("addr1", "addr2", "addr3") if str(v.get(k) or "").strip())
        lines.append(f"e-mail alerts: {_on(_sched(v))} — a mail server set: "
                     f"{'yes' if str(v.get('smtpServer') or '').strip() else 'no'}, {to} recipient{'s' if to != 1 else ''} set")
    v = b("GetFtp")
    if isinstance(v, dict):
        lines.append(f"FTP upload: {_on(_sched(v))} — a server set: "
                     f"{'yes' if str(v.get('server') or '').strip() else 'no'}")
    v = b("GetNtp")
    if isinstance(v, dict):
        lines.append(f"time: NTP {_on(v.get('enable'))}" + (f", {safe(v.get('server'), 60)}" if v.get("server") else ""))
    return "\n".join(lines)


# --- a Shelly -----------------------------------------------------------------------------------
def _host(v) -> str:
    """A server a device names, as host[:port] only (a path or a query may carry a key)."""
    v = str(v or "").strip()
    v = re.sub(r"^[a-z][a-z0-9+.-]*://", "", v, flags=re.I)
    v = v.rsplit("@", 1)[-1]          # never a user:password@ — first, whatever the password holds
    v = re.split(r"[/?#]", v, 1)[0]
    return safe(v, 80)


def shelly_gen(info: dict) -> int:
    g = str(info.get("gen") or "1")
    return int(g) if g.isdigit() and len(g) < 3 else 1


def shelly_reads(info: Optional[dict]) -> list:
    """[(name, path)] to read after /shelly: none when it has a login of its own (lanowl has no
    password for a Shelly)."""
    if not isinstance(info, dict):
        return []
    if shelly_gen(info) >= 2:
        return [] if info.get("auth_en") else [(m, f"/rpc/{m}") for m in
                                               ("Cloud.GetConfig", "Cloud.GetStatus", "Shelly.GetConfig")]
    return [] if info.get("auth") else [("settings", "/settings")]


def shelly_facts(info: Optional[dict], parts: dict, status: dict) -> str:
    """A Shelly's cloud links and who can switch it, from /shelly and either the RPC reads
    (generation 2 and later: Cloud.GetConfig, Cloud.GetStatus, Shelly.GetConfig) or /settings
    (generation 1). `parts`: what each read answered (None: no JSON); `status`: its HTTP status."""
    if not isinstance(info, dict):
        return ""
    gen = shelly_gen(info)
    lines = []
    if gen >= 2:
        lines.append(f"model {safe(info.get('app'), 40)} ({safe(info.get('model'), 40)}), generation {gen}, "
                     f"firmware {safe(info.get('ver'), 30)}")
        auth = bool(info.get("auth_en"))
    else:
        lines.append(f"model {safe(info.get('type'), 40)}, generation 1, firmware {safe(info.get('fw'), 50)}")
        auth = bool(info.get("auth"))
    if auth:
        lines.append("local login: on (lanowl has no password for it: only its /shelly page was read)")
        return "\n".join(lines)
    lines.append("local login: none — anyone who reaches it on the network can switch it and change its settings")
    if gen >= 2:
        cc, cs, cf = parts.get("Cloud.GetConfig"), parts.get("Cloud.GetStatus"), parts.get("Shelly.GetConfig")
        if isinstance(cc, dict):
            on = bool(cc.get("enable"))
            con = isinstance(cs, dict) and bool(cs.get("connected"))
            lines.append(f"Shelly cloud (its app and Shelly's servers can switch it from anywhere): "
                         + (f"on, {'connected' if con else 'not connected'}" if on else "off")
                         + (f" — server {_host(cc.get('server'))}" if on and cc.get("server") else ""))
        else:
            lines.append(f"Shelly cloud: not read (HTTP {status.get('Cloud.GetConfig')})")
        if isinstance(cf, dict):
            mq = cf.get("mqtt") if isinstance(cf.get("mqtt"), dict) else {}
            lines.append(f"MQTT: {'on, broker ' + _host(mq.get('server')) if mq.get('enable') else 'off'}")
            ws = cf.get("ws") if isinstance(cf.get("ws"), dict) else {}
            lines.append("outbound websocket (sends its events to a server and takes commands from it): "
                         + (f"on → {_host(ws.get('server'))}" if ws.get("enable") else "off"))
            ap = ((cf.get("wifi") or {}).get("ap") or {}) if isinstance(cf.get("wifi"), dict) else {}
            if isinstance(ap, dict) and ap:
                lines.append("its own Wi-Fi access point: "
                             + (("on, OPEN (no password)" if ap.get("is_open") else "on, with a password")
                                if ap.get("enable") else "off"))
            ble = cf.get("ble") if isinstance(cf.get("ble"), dict) else {}
            if ble:
                rpc = ble.get("rpc") if isinstance(ble.get("rpc"), dict) else {}
                lines.append(f"Bluetooth: {'on' if ble.get('enable') else 'off'}"
                             + (f"; control over Bluetooth: {'on' if rpc.get('enable') else 'off'}" if rpc else ""))
            dbg = ((cf.get("sys") or {}).get("debug") or {}) if isinstance(cf.get("sys"), dict) else {}
            outs = [k for k in ("websocket", "mqtt") if isinstance(dbg.get(k), dict) and dbg[k].get("enable")]
            udp = dbg.get("udp") if isinstance(dbg.get("udp"), dict) else {}
            if udp.get("addr"):
                outs.append(f"udp to {_host(udp['addr'])}")
            if outs:
                lines.append("debug log sent out by: " + ", ".join(outs))
        else:
            lines.append(f"its settings: not read (HTTP {status.get('Shelly.GetConfig')})")
    else:
        se = parts.get("settings")
        if not isinstance(se, dict):
            lines.append(f"its settings: not read (HTTP {status.get('settings')})")
            return "\n".join(lines)
        cl = se.get("cloud") if isinstance(se.get("cloud"), dict) else {}
        lines.append("Shelly cloud (its app and Shelly's servers can switch it from anywhere): "
                     + (f"on, {'connected' if cl.get('connected') else 'not connected'}" if cl.get("enabled") else "off"))
        mq = se.get("mqtt") if isinstance(se.get("mqtt"), dict) else {}
        lines.append(f"MQTT: {'on, broker ' + _host(mq.get('server')) if mq.get('enable') else 'off'}")
        co = se.get("coiot") if isinstance(se.get("coiot"), dict) else {}
        if co.get("enabled") and co.get("peer"):
            lines.append(f"CoIoT (its status sent to a peer): on → {_host(co.get('peer'))}")
        ap = se.get("wifi_ap") if isinstance(se.get("wifi_ap"), dict) else {}
        if ap:
            lines.append(f"its own Wi-Fi access point: {'on' if ap.get('enabled') else 'off'}")
    return "\n".join(lines)
