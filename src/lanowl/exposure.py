"""The daily security review: the MODEL finds what is exposed — not a list someone wrote.

A checklist someone wrote finds only what that person already knew to look for: a public host
can keep taking root passwords from the whole internet while every check written for it
passes. So:

  - code COLLECTS, read-only, what decides how exposed each machine is — who may log in and
    how, what listens, the firewall, which management services answer and from where, UPnP,
    an open resolver, the firmware's age — from every machine lanowl can log into. A router's
    forward chain and interface lists too (what may cross between its networks); a Cloudflare
    tunnel's routes one line each, and what listens behind each (for nginx: its routing, a
    whitelist of directives with the values of `set` and `if` hidden); how far back a machine's
    logs reach. Whether an MQTT broker takes a client without a login: one anonymous connect,
    never a subscribe or a publish. On a router, also what its forward chain lets into the LAN
    from each of its other networks, said in words, and once a day its connection table: who
    talks to the internet, what the internet reaches, what crosses between its networks
    (netfacts.py). A Reolink's settings (P2P, UPnP, its ports, accounts, push/mail/FTP) and a
    Shelly's cloud links, from their own APIs; Tailscale (funnel = a public door) and ZeroTier
    on a Linux machine;
  - it looks from OUTSIDE at what the internet can really reach: a public host (a VPS),
    scanned from here (TCP connect, rate-limited). The network itself is scanned from that
    host only if its public address is really the router's. Behind a provider's carrier-grade
    NAT (a 100.64.0.0/10 address on the router, another one seen from outside) the public
    address is the provider's box, shared, not ours to scan — and nothing inbound reaches the
    network through it anyway. Each remote site (sites.py) the same way: its public address is
    where the VPN hub sees its tunnel come from, scanned from the hub only if its router holds it;
  - the MODEL reads it all against what good looks like and names each problem with one of a
    fixed set of checks, so "VPS: ssh accepts passwords" keeps the same name every day however
    it is worded — which is what lets the owner dismiss it once. A dismissal of an exposed door
    keeps a print of that door (its tunnel routes, what its names answer, its open ports, its
    port forwards): when the door changes, the dismissal lapses and the owner is told;
  - its findings go on the Security tab, marked as the model's. Paging only from
    `exposure.page_from` (two weeks of watching what it finds first), and then only a NEW
    critical one, once.

Never read: a password, a key, a Wi-Fi passphrase, a password hash (only whether an account
has a password at all), an SNMP community. Everything read goes through records.scrub too.
Runs after the morning's update check, or from the Security tab.
"""
from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import re
import secrets
import shlex
import time
import xml.etree.ElementTree as ET
from typing import Optional

from . import netfacts as nf
from .access import sudo_sh
from .checks import _exec
from .model import router_host
from .gone import drop_rows, managed, say

try:
    import aiohttp  # type: ignore
except Exception:  # pragma: no cover
    aiohttp = None
from .records import scrub
from .report import _html, blabel, label, plural
from .reviews import MODEL_MAX, today_at

log = logging.getLogger("lanowl.exposure")

RECORD = "exposure"
# Every machine's facts go to the model whole: a cut lands on whatever its commands print last
# (on a router: the NAT rules, UPnP, DNS), and a review that never saw the port forwards cannot
# judge them. What has to fit is the prompt in the model's context. Estimated BEFORE the call
# (_plan): when it will not fit, the machines are reviewed in several calls — each with the
# network's routers (what every other machine is judged against) and the outside scan — and only a
# single machine too long for a call on its own is cut, at line and section boundaries, and said.
# Checked AFTER each call too (_review), where Ollama's own count says how much it took.
CHARS_PER_TOKEN = 3.0       # assumed until the model has measured its own (rec["ratio"])
CTX_SHARE = 0.6             # of num_ctx a prompt may take: the rest is for thinking and the answer
SHARED_SHARE = 0.5          # of that room the routers' facts (every call has them) may take
MIN_ROOM = 2000             # characters left for machines in a call, however small the context
# a finding's key, and the owner's dismissal of it, name their machine: exp:<ip>:<check>
KEY = re.compile(r"^exp:([0-9a-fA-F.:]+):([a-z_]+)$")
SEVERITIES = ("critical", "high", "warning", "info")

# The checks the model names a problem with. The key of a finding is machine + check: stable
# across rewordings, so a dismissal holds.
CHECKS = {
    "ssh_password_login": "ssh accepts passwords",
    "ssh_root_login": "root may log in over ssh",
    "no_firewall": "no firewall where one is needed",
    "internet_exposed": "a service reachable from the internet that should not be",
    "management_exposed": "a management service (ssh, web, winbox, api) reachable from where it should not be",
    "insecure_protocol": "telnet, ftp or plain-http management",
    "account": "an account without a password, a default or unexpected account, sudo without a password",
    "upnp": "UPnP lets devices open ports on their own",
    "open_resolver": "DNS answers the internet",
    "end_of_life": "firmware or OS no longer maintained",
    "weak_crypto": "old or weak crypto still allowed",
    "wifi": "an open or weakly protected Wi-Fi",
    "mqtt_anonymous": "an MQTT broker takes clients without a login",
    "log_retention": "logs kept too briefly to look back",
    "lan_crossing": "another network (guest, a neighbour's, a VPN or overlay) reaches LAN devices it should not",
    "cloud_link": "a cloud or relay link that reaches a device from outside (a maker's P2P or cloud, a Tailscale funnel, a pending login link)",
    "calls_out": "a device that should stay local talks to the internet, or the internet reaches a device",
    "other": "anything else",
}

# A Cloudflare tunnel's config (the JSON its metrics port serves, one line) -> one line per
# ingress rule: "route: <hostname or *> <path or -> -> <service>", and a note when that rule has
# cloudflared's own Access check — `originRequest.access.required` is the bare literal true (a team
# name alone checks nothing). Read from stdin by awk, which walks the JSON itself: there is no jq
# here, and cutting the config at a size lost the routes that came last. Rules are found by where
# they sit (…/ingress/[]), not by the order of their keys. The config is text a machine serves:
# its fields are printed with every space turned into "_" (a hostname must not be able to write
# another route's fields), and nothing nested deeper than 40 is a config — the walk stops there.
TUNNEL_ROUTES = r"""awk '
function ends(a, b) { return length(a) >= length(b) && substr(a, length(a) - length(b) + 1) == b }
function field(t) { gsub(/[ \t\r\n]/, "_", t); return t }
{ s = s $0 }
END {
  n = length(s); d = 0; v = 0; r = 0; bad = 0
  for (i = 1; i <= n; i++) {
    c = substr(s, i, 1)
    if (c == "\"") {
      t = ""
      for (i++; i <= n; i++) {
        c = substr(s, i, 1)
        if (c == "\\") { i++; t = t substr(s, i, 1); continue }
        if (c == "\"") break
        t = t c
      }
      if (ob[d] && !v) { pk[d] = t; continue }
      if (ob[d] && ends(pa[d], "ingress/[]")) {
        k = pk[d]
        if (k == "hostname") ho[r] = field(t); else if (k == "path") pt[r] = field(t); else if (k == "service") sv[r] = field(t)
      }
    } else if (c == "{" || c == "[") {
      if (d >= 40) { bad = 1; break }
      seg = (d == 0) ? "" : (ob[d] ? pk[d] : "[]")
      d++; pa[d] = pa[d - 1] "/" seg; ob[d] = (c == "{"); pk[d] = ""; v = 0
      if (ob[d] && ends(pa[d], "ingress/[]")) r++
    } else if (c == "}" || c == "]") { d--; v = 0 }
    else if (c == ":") v = 1
    else if (c == ",") v = 0
    else if (ob[d] && v && c ~ /[A-Za-z0-9-]/) {
      lit = c
      while (i < n && substr(s, i + 1, 1) ~ /[A-Za-z0-9.+-]/) { i++; lit = lit substr(s, i, 1) }
      if (pk[d] == "required" && lit == "true" && ends(pa[d], "ingress/[]/originRequest/access")) rq[r] = 1
    }
  }
  if (bad) exit
  for (j = 1; j <= r; j++)
    print "route: " (ho[j] == "" ? "*" : ho[j]) " " (pt[j] == "" ? "-" : pt[j]) " -> " sv[j] (rq[j] ? " (cloudflared checks Access itself)" : "")
}'"""

# nginx -T on stdin -> only what routes and guards a request. A WHITELIST of directives, by first
# word: everything else (proxy_set_header, add_header, ssl_*, the mime types…) is dropped, since
# those carry keys and tokens. Two directives stay with their VALUE hidden, so the review learns
# "a query argument is compared" without the secret it is compared to: `set $name <value>;` and
# `if ($arg_key != <value>) {`; the query string of a proxy_pass, return or auth_request URL is
# hidden too (`?<hidden>`). The text is cut into statements first (by ; { }, comments respected),
# so a one-line `location /x { if (...) {...} }` is filtered the same way as a spread-out one; the
# braces of the blocks that are kept stay balanced. Words are split the way nginx splits them: a
# quote opens a string only at the START of a word (`don't` and `it"s` are plain words), and a
# backslash makes the next character literal outside quotes as well as inside. The body of a
# `*_block { … }` (Lua, not nginx syntax) is skipped whole — strings and comments of its own
# respected — and only the block's name is shown; so is the body of a map, geo or split_clients
# block, whose entries start with words of the owner's choosing. Of the comments only nginx -T's own
# `# configuration file <path>:` markers are printed.
NGINX_ROUTING = r"""awk '
function ind(n,   t, i) { t = ""; for (i = 0; i < n; i++) t = t "  "; return t }
function iff(l,   x, a, lhs, op) {
  x = l; sub(/^if ?\( ?/, "", x)
  split(x, a, " "); lhs = a[1]; op = a[2]
  if (lhs !~ /^\$[A-Za-z0-9_]+$/) lhs = "<hidden>"
  if (op == "=" || op == "!=" || op == "~" || op == "~*" || op == "!~" || op == "!~*")
    return "if (" lhs " " op " <hidden>)"
  return "if (<hidden>)"
}
function noquery(x,   p, a, b) {
  p = index(x, "?"); if (p == 0) return x
  a = substr(x, 1, p - 1); x = a "?<hidden>"
  b = a; if (gsub(/"/, "&", b) % 2) x = x "\""
  b = a; if (gsub(sq, "&", b) % 2) x = x sq
  return x
}
function stmt(x, open,   w, out, nm) {
  gsub(/[ \t\r\n]+/, " ", x); sub(/^ /, "", x); sub(/ $/, "", x)
  w = x; sub(/[ (].*$/, "", w); out = ""
  if (hid) { if (open) { sp++; kept[sp] = 0 } return }
  if (open && index(" map geo split_clients match ", " " w " ") > 0) {
    print ind(kd) w " { <hidden> }"; sp++; kept[sp] = 0; hid = sp; return
  }
  if (w == "set" && x ~ /^set \$[A-Za-z0-9_]+/) { nm = x; sub(/^set /, "", nm); sub(/ .*$/, "", nm); out = "set " nm " <hidden>" }
  else if (w == "if" && x ~ /^if ?\(/) out = iff(x)
  else if (index(keep, " " w " ") > 0) { out = x; if (w == "proxy_pass" || w == "return" || w == "auth_request") out = noquery(x) }
  if (out != "") print ind(kd) out (open ? " {" : ";")
  if (open) { sp++; kept[sp] = (out != ""); if (out != "") kd++ }
}
function endblock() { if (sp > 0) { if (kept[sp]) { kd--; print ind(kd) "}" } if (sp == hid) hid = 0; sp-- } else print "}" }
# the end of a Lua long bracket ([[ ]], [==[ ]==]) that opens at i: the index of its last character
function longend(i,   n, lv, j, cl, k) {
  n = length(s); lv = 0; j = i + 1
  while (substr(s, j, 1) == "=") { lv++; j++ }
  cl = "]"; for (k = 0; k < lv; k++) cl = cl "="; cl = cl "]"
  for (j++; j <= n; j++) if (substr(s, j, 1) == "]" && substr(s, j, lv + 2) == cl) return j + lv + 1
  return n
}
# the closing brace of the `*_block {` that opens at i (a Lua body: strings, comments, braces)
function skipblock(i,   n, d, c, e) {
  n = length(s); d = 1
  for (i++; i <= n; i++) {
    c = substr(s, i, 1)
    if (c == "\"" || c == sq) {
      for (i++; i <= n; i++) { e = substr(s, i, 1); if (e == "\\") i++; else if (e == c) break }
    } else if (c == "-" && substr(s, i + 1, 1) == "-") {
      i += 2
      if (substr(s, i, 20) ~ /^\[=*\[/) i = longend(i)
      else while (i <= n && substr(s, i, 1) != "\n") i++
    } else if (c == "[" && substr(s, i + 1, 20) ~ /^=*\[/) i = longend(i)
    else if (c == "{") d++
    else if (c == "}") { d--; if (d == 0) return i }
  }
  return n
}
BEGIN { keep = " server listen server_name location proxy_pass return auth_basic auth_basic_user_file auth_request allow deny root alias autoindex include upstream "; sq = "\047" }
{ s = s $0 "\n" }
END {
  n = length(s); acc = ""; q = ""; bw = 1
  for (i = 1; i <= n; i++) {
    c = substr(s, i, 1)
    if (q != "") {
      acc = acc c
      if (c == "\\") { i++; acc = acc substr(s, i, 1) } else if (c == q) q = ""
    } else if (c == "\\") { i++; acc = acc c substr(s, i, 1); bw = 0 }
    else if ((c == "\"" || c == sq) && bw) { q = c; acc = acc c; bw = 0 }
    else if (c == "#" && bw) {
      j = index(substr(s, i), "\n"); line = (j ? substr(s, i, j - 1) : substr(s, i))
      if (line ~ /^# configuration file [^ ]+:$/) print line
      i += length(line)
    } else if (c == "{" && substr(s, i - 1, 1) == "$") {
      j = index(substr(s, i), "}"); if (j) { acc = acc substr(s, i, j); i += j - 1 } else acc = acc c
      bw = 0
    } else if (c == ";") { stmt(acc, 0); acc = ""; bw = 1 }
    else if (c == "{") {
      w = acc; sub(/^[ \t\r\n]+/, "", w); sub(/[ \t\r\n].*$/, "", w)
      if (w ~ /_block$/) { if (w ~ /^[a-z_]+$/) print ind(kd) w " { <hidden> }"; i = skipblock(i) }
      else stmt(acc, 1)
      acc = ""; bw = 1
    }
    else if (c == "}") { if (acc !~ /^[ \t\r\n]*$/) stmt(acc, 0); acc = ""; bw = 1; endblock() }
    else { acc = acc c; bw = (c == " " || c == "\t" || c == "\r" || c == "\n") }
  }
}'"""

LINUX = r"""export LC_ALL=C
echo "== os"; . /etc/os-release 2>/dev/null; echo "$PRETTY_NAME, kernel $(uname -r)"
echo "== sshd (effective settings)"
sshd -T 2>/dev/null | grep -Ei '^(port|listenaddress|permitrootlogin|passwordauthentication|kbdinteractiveauthentication|pubkeyauthentication|permitemptypasswords|authenticationmethods|allowusers|allowgroups|denyusers|maxauthtries|x11forwarding|permittunnel|gatewayports|allowtcpforwarding|gssapiauthentication|kerberosauthentication|allowagentforwarding|disableforwarding|subsystem|forcecommand|chrootdirectory) ' || echo "UNKNOWN: sshd -T did not run"
echo "== listening (proto local-address)"; ss -Htlnu 2>/dev/null | awk '{print $1, $5}' | sort -u
echo "== firewall"
command -v iptables >/dev/null && { iptables -S INPUT 2>&1 | head -40; iptables -S FORWARD 2>&1 | head -8; }
command -v nft >/dev/null && echo "nft: $(nft list ruleset 2>/dev/null | grep -cE 'accept|drop|reject') rule(s)"
command -v ufw >/dev/null && ufw status 2>&1 | head -12
echo "== accounts with a login shell"; awk -F: '$7 !~ /(nologin|false|sync|halt|shutdown)$/ {print $1" uid="$3" "$7}' /etc/passwd
echo "== account passwords (set / EMPTY; hashes never read)"
awk -F: '{s=$2; if (s=="") print $1": EMPTY PASSWORD"; else if (s !~ /^[!*x]/) print $1": set"}' /etc/shadow 2>/dev/null
echo "== sudo"; getent group sudo admin wheel 2>/dev/null; grep -rhE 'NOPASSWD' /etc/sudoers /etc/sudoers.d 2>/dev/null | grep -v '^[[:space:]]*#'
echo "== authorized ssh keys"; for d in /root /home/*; do f="$d/.ssh/authorized_keys"; [ -f "$f" ] && echo "$f: $(grep -cvE '^[[:space:]]*(#|$)' "$f") key(s)"; done
echo "== fail2ban"; systemctl is-active fail2ban 2>/dev/null || echo "not running / not installed"
echo "== automatic security updates"; systemctl is-active unattended-upgrades 2>/dev/null; grep -h Unattended /etc/apt/apt.conf.d/20auto-upgrades 2>/dev/null || echo "20auto-upgrades: none"
echo "== logs kept"
j=$(journalctl -q --no-pager -o short-iso 2>/dev/null | head -1 | cut -c1-25); [ -n "$j" ] && echo "journal from: $j"
journalctl --disk-usage 2>/dev/null
a=$(ls -1tr /var/log/auth.log* 2>/dev/null | head -1); [ -n "$a" ] && echo "oldest auth log: $a, last written $(date -r "$a" +%F 2>/dev/null)"
T=""; command -v timeout >/dev/null 2>&1 && T="timeout 10"
if command -v tailscale >/dev/null 2>&1; then
  echo "== tailscale (an overlay network; a FUNNEL is a public door from the internet)"
  $T tailscale version 2>/dev/null | head -1
  # a pending login link is a key: whoever opens it with their own account adds this machine to their tailnet
  $T tailscale status 2>&1 | head -20 | sed -E 's#https?://[^ ]+#<a pending login link, hidden: whoever opens it with their own account adds this machine to their tailnet>#g'
  echo "-- serve:"; $T tailscale serve status 2>&1 | head -12
  echo "-- funnel:"; $T tailscale funnel status 2>&1 | head -12
fi
if command -v zerotier-cli >/dev/null 2>&1; then
  echo "== zerotier (an overlay network)"
  $T zerotier-cli info 2>&1 | head -1
  $T zerotier-cli listnetworks 2>&1 | head -12
fi
p=$(ps -eo args 2>/dev/null | grep -m1 '^[c]loudflared')
if [ -n "$p" ]; then
  echo "== cloudflare tunnel (routes the INTERNET to services here; token never read)"
  echo "$p" | sed -E 's/(--token|token)[ =][^ ]+/\1 <hidden>/g; s/eyJ[A-Za-z0-9_-]{20,}/<hidden>/g' | cut -c1-160
  m=$(echo "$p" | sed -nE 's/.*--metrics ([^ ]+).*/\1/p')
  c=""; [ -n "$m" ] && c=$(curl -s -m5 "http://$m/config" | head -c 1000000)
  if [ -n "$c" ]; then
    r=$(printf '%s\n' "$c" | @TUNNEL_ROUTES@)
    if [ -n "$r" ]; then printf '%s\n' "$r"; else echo "(no routes could be read out of it; its first 3000 characters:)"; printf '%s\n' "$c" | head -c 3000; echo; fi
    # a route is judged by what is behind it, not by its front door: who listens on the
    # service's port, and, for nginx, what it sends where
    printf '%s\n' "$r" | awk '$1 == "route:" && $5 ~ /^https?:\/\/(127\.0\.0\.1|localhost|\[::1\]|0\.0\.0\.0)(:[0-9]+)?\/?$/ {print $5}' | sort -u | while read -r svc; do
      echo "== behind $svc"
      set -- $(echo "$svc" | sed -E 's#^(https?)://(\[::1\]|[^:/]+)(:([0-9]+))?/?$#\1 \4#')
      port=${2:-}; [ -n "$port" ] || { [ "$1" = https ] && port=443 || port=80; }
      proc=$(ss -Htlnp "sport = :$port" 2>/dev/null | sed -nE 's/.*users:\(\("([^"]+)".*/\1/p' | head -1)
      echo "listening on port $port: ${proc:-not found}"
      case "$proc" in
        nginx|docker-proxy)
          if [ "$proc" = nginx ] && command -v nginx >/dev/null 2>&1; then
            nginx -T 2>/dev/null | @NGINX_ROUTING@
          elif command -v docker >/dev/null 2>&1; then
            docker ps --format '{{.Names}} {{.Image}}' 2>/dev/null | while read -r cn img; do
              case "$img" in *nginx*) echo "# nginx in container $cn"; docker exec "$cn" nginx -T 2>/dev/null | @NGINX_ROUTING@;; esac
            done
          fi;;
      esac
    done
  fi
fi
""".replace("@TUNNEL_ROUTES@", TUNNEL_ROUTES).replace("@NGINX_ROUTING@", NGINX_ROUTING)

ESXI = r"""echo "== version"; vmware -vl
echo "== sshd"; ssh -V 2>&1; grep -Ei '^(PermitRootLogin|PasswordAuthentication|KbdInteractiveAuthentication|GSSAPIAuthentication|AllowTcpForwarding|AllowAgentForwarding|PermitTunnel|DisableForwarding|Subsystem)' /etc/ssh/sshd_config
echo "== firewall"; esxcli network firewall get
echo "== rulesets enabled (allowed from: All unless listed)"; esxcli network firewall ruleset list | grep -i true
esxcli network firewall ruleset allowedip list | grep -v ' All$' | grep -v '^---' | head -20
echo "== listening (proto local-address)"; esxcli network ip connection list | awk '$6=="LISTEN" {print $1, $4}' | sort -u | head -40
"""

# RouterOS: each group is one ssh command — a command RouterOS does not know fails the WHOLE
# line, so a v6/v7 difference must cost one group, not everything. Nothing that prints a
# secret: no /ppp secret, no wireless security profiles, no /snmp (its community), no scripts.
ROUTEROS = (
    "/system resource print; /system routerboard print; /system package update print",
    "/ip service print detail; /ip ssh print; /user print detail; /user group print",
    # NAT without the DYNAMIC rules: UPnP's are made by any device on the LAN, and a device chooses
    # their comments too — text for the model to read. The `upnp` check looks at UPnP itself.
    "/ip firewall filter print detail where chain=input; /ip firewall nat print detail where !dynamic",
    # what may cross between the router's own networks (guest, VPN, LAN), and which interface is which
    "/ip firewall filter print detail where chain=forward; /interface list print; /interface list member print",
    "/ip upnp print; /ip upnp interfaces print; /ip dns print; /ip cloud print",
    "/tool mac-server print; /tool mac-server mac-winbox print; "
    "/ip neighbor discovery-settings print; /ip socks print; /ip proxy print",
)

OPENWRT = r"""echo "== os"; grep -E 'DISTRIB_(DESCRIPTION|TARGET)' /etc/openwrt_release; cat /tmp/sysinfo/model 2>/dev/null
echo "== dropbear (ssh)"; uci -q show dropbear
echo "== web (uhttpd)"; uci -q show uhttpd | grep -E 'listen_http|redirect_https|rfc1918_filter' || echo "uhttpd: not installed"
echo "== firewall"; uci -q show firewall | grep -E "=(zone|rule|redirect|forwarding)$|\.(name|input|forward|src|dest|src_dport|dest_port|proto|target|family|enabled)="
echo "== listening (proto local-address)"; netstat -lntu 2>/dev/null | awk 'NR>2 {print $1, $4}' | sort -u
echo "== upnp"; uci -q show upnpd | grep -E 'enabled|enable_upnp|enable_natpmp' || echo "upnpd: not installed"
echo "== wifi (no keys)"; uci -q show wireless | grep -E "\.(ssid|encryption|disabled|mode|network)="
echo "== account passwords (set / EMPTY; hashes never read)"
awk -F: '{s=$2; if (s=="") print $1": EMPTY PASSWORD"; else if (s !~ /^[!*x]/) print $1": set"}' /etc/shadow
"""

SYSTEM = """You review the security of a home network for its owner, read on a phone. The facts \
below were read from the machines this morning by the monitor, read-only; take them as fact. \
Where a machine could not be read, it says so: that is not evidence of anything. The owner \
describes the network under THE NETWORK, at the end.

HOW TO READ IT:
- A PUBLIC host (a VPS, anything with its own internet address) is reachable from the whole \
internet on every port it listens on, unless its own firewall drops it; a provider firewall that \
filters nothing but ping is no firewall.
- Behind a carrier-grade NAT nothing on the internet can open a connection INTO the network \
through its address; behind an ordinary NAT, only through forwarded ports and UPnP.
- Remote access over WireGuard, ZeroTier or a similar overlay arrives from inside. But any \
CLOUDFLARE TUNNEL a machine runs is a door: each hostname the tunnel routes (its "ingress", in the \
facts) reaches the service behind it from the internet, and a connection through it arrives \
from 127.0.0.1. Such a route is guarded only if Cloudflare Access protects it — then the PUBLIC \
NAMES check shows a redirect to a cloudflareaccess.com login; otherwise anyone reaches the \
service (for ssh:// routes with Cloudflare's own client). Judge the service behind each route as \
if it were on the internet — by what it does, not by its front door: under "behind", the facts say \
what listens on the route's port and, for nginx, where it sends what (the values of `set` and `if` \
hidden: `if ($arg_key != <hidden>)` means a query argument is compared to a secret).
- On a router, the FORWARD chain decides what crosses between its interfaces, read top-down. A \
guest network should reach only the internet (plus anything the owner opened by port); a VPN or \
overlay interface that carries remote sites or other people's networks should not start \
connections into the LAN except from the owner's own devices. The interface lists say which \
interface is WAN, LAN, guest.
- Under "who may reach the LAN", the monitor has read the forward chain for you, rule by rule, for a \
NEW connection from each network that is neither LAN nor WAN: trust that reading. A rule that lets \
another network (a guest's, a neighbour's, a VPN or an overlay) reach a LAN device on EVERY \
protocol and port opens its admin pages and logins too; an interface that no rule drops reaches the \
whole LAN.
- The connection table is one moment of the day. Computers, phones and servers talking to the \
internet are normal; what matters is a device that should stay local (a camera, an NVR, an intercom, \
an IoT device) calling out, a device marked NEW, a device the internet reaches (a port forward or \
UPnP), and connections crossing into the LAN from another network.
- A camera's or NVR's P2P, a Shelly's cloud, a Tailscale funnel reach the device from outside \
through the maker's or Tailscale's servers, whatever the router does; a pending Tailscale login \
link lets whoever opens it add the machine to their own network. A Shelly without a local login \
can be switched by anything on the network that reaches it; a camera's plain-http admin page \
sends its password unencrypted.
- Under "packages inside its containers", the monitor has checked what npm and pip installed \
against OSV.dev, and worked out which Node-RED endpoints the routes above reach (and so which \
modules). A critical advisory with a fix, on an endpoint the internet reaches, is already told to \
the owner: do not repeat it. Judge what it marks NOT DECIDED from the routes and nginx above.
- What the owner says they chose on purpose (IoT on the main LAN, ssh kept reachable on a public \
host) is not a finding — but HOW something can be logged into still matters.

WHAT GOOD LOOKS LIKE: ssh by keys only, root not by password; a firewall on anything public; \
management (ssh, web UI, winbox, api, telnet, ftp) answering only from the LAN, the tunnels or the \
overlays — never from a WAN interface; no telnet, no ftp, no plain-http management from outside; \
no account without a password, no unexpected sudo without a password; UPnP off unless a device \
needs it; DNS not answering the internet; firmware and OS still getting security updates; Wi-Fi \
with WPA2 or better; logs that reach back days, not hours, on machines the internet can reach.

The OUTSIDE SCAN is what the internet reaches: an open port there on a public host is exposed \
to anyone. Its SITES are the owner's remote networks, each seen at the address its tunnel comes \
from and scanned only when its own router holds that address: name a finding about one by its \
router's address ("ip"). The PUBLIC NAMES are the owner's own hostnames, looked up and requested \
from outside. MQTT lists each broker lanowl connected to without a login: a broker that takes \
anonymous clients lets any device that reaches it read every topic and send commands on them.

Report only what the facts show — quote the fact. A risk the facts cannot show is not a finding. \
Do not report what is fine. Severity: "critical" = someone on the internet can get in or nearly \
(a password login open to the internet for root, an account without a password reachable from \
outside, a management service open to the internet); "high" = a real weakness one step from that; \
"warning" = worth fixing; "info" = worth knowing. Be sparing with critical.

Name each problem with ONE check from this list (the machine + the check is its name, so the same \
problem must get the same check every day): {checks}.

Reply with ONLY this JSON object, no prose, no code fence:
{{"summary": "<two sentences at most: how exposed the network is, the worst thing first — only what the owner has NOT accepted; never one of the accepted>",
 "findings": [{{"ip": "<the machine's address, exactly as given>", "check": "<one of the checks>",
   "severity": "critical"|"high"|"warning"|"info",
   "title": "<one short line: the problem, for a phone>",
   "evidence": "<the fact that shows it, quoted>",
   "fix": "<one concrete step>"}}]}}"""


def _q(s: str) -> str:
    return shlex.quote(s)


def top_ports(n: int = 1000, path: str = "/usr/share/nmap/nmap-services") -> list:
    """nmap's own most-used TCP ports, from its services file — the list `--top-ports` uses."""
    ports = []
    try:
        with open(path) as fh:
            for line in fh:
                p = line.split()
                if len(p) >= 3 and p[1].endswith("/tcp"):
                    try:
                        ports.append((float(p[2]), int(p[1].split("/")[0])))
                    except ValueError:
                        continue
    except OSError:
        return []
    ports.sort(reverse=True)
    return sorted({p for _, p in ports[:n]})


def parse_open(xml_text: str) -> list:
    """nmap -oX -> the open TCP ports, with the service nmap guesses by port number."""
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return []
    out = []
    for port in root.iter("port"):
        st = port.find("state")
        if st is not None and st.get("state") == "open":
            sv = port.find("service")
            out.append({"port": int(port.get("portid") or 0),
                        "service": sv.get("name") if sv is not None else ""})
    return out


def _cgnat(addr: str) -> bool:
    """The provider's shared NAT range (RFC 6598), where a carrier-grade NAT puts the router's
    WAN address. Not any private address: overlays (ZeroTier's 10.147.x, WireGuard tunnels)
    put private addresses on the router too."""
    try:
        return ipaddress.ip_address(addr) in ipaddress.ip_network("100.64.0.0/10")
    except ValueError:
        return False


# a WireGuard public key: 43 base64 characters and "="
WG_KEY = re.compile(r"^[A-Za-z0-9+/]{43}=$")


def parse_wg_peers(text: str) -> list:
    """`wg show all endpoints; echo ---; wg show all allowed-ips` → [(endpoint address, [allowed
    networks])], one per peer; "" for a peer that never connected.

    wireguard-tools 1.0.20210914 prints the interface's name on the FIRST line of its peers only
    (the later lines are "KEY<tab>endpoint"): a line of two fields belongs to the last interface
    seen. (Without tabs, a line that starts with a key does the same.)"""
    ends, nets, part, iface = {}, {}, 0, ""
    for line in (text or "").splitlines():
        if line.strip() == "---":
            part, iface = part + 1, ""
            continue
        tab = "\t" in line
        f = line.split("\t") if tab else line.split()
        if len(f) < 2:
            continue
        if len(f) == 2 or (not tab and WG_KEY.match(f[0])):
            f = [iface] + f
        else:
            iface = f[0].strip()
        peer = (iface, f[1].strip())
        if part == 0:
            ep = f[2].strip()
            ends[peer] = "" if ep in ("", "(none)") else ep.rsplit(":", 1)[0].strip("[]")
        else:
            ns = []
            for n in " ".join(f[2:]).split():
                try:
                    ns.append(ipaddress.ip_network(n, strict=False))
                except ValueError:
                    pass
            nets[peer] = ns
    return [(ends.get(p, ""), nets.get(p, [])) for p in sorted(set(ends) | set(nets))]


def endpoint_of(peers: list, ip: str) -> str:
    """Where the hub sees the tunnel come from for an address behind it: the endpoint of the
    peer whose allowed networks hold it most specifically (a catch-all 0.0.0.0/0 never counts)."""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return ""
    best, plen = "", 0
    for ep, nets in peers or []:
        for n in nets:
            if ep and a in n and n.prefixlen > plen:
                best, plen = ep, n.prefixlen
    return best


def _ros_refused(out: str) -> bool:
    """RouterOS's answer to a command it does not take."""
    return (out or "").lstrip().startswith(("bad command", "syntax error", "expected ", "input does not match"))


def _silent(rc, out: str) -> bool:
    """This ssh read gave no answer: not logged in, or ssh itself failed (255). Silence with any other
    code is an answer: there is nothing to list."""
    return rc is None or (rc == 255 and not (out or "").strip())


def _ros_unread(rc, out: str) -> bool:
    """...or RouterOS refused the command."""
    return _silent(rc, out) or _ros_refused(out)


def _global(addr: str) -> bool:
    try:
        return ipaddress.ip_address(addr.split("%")[0]).is_global
    except ValueError:
        return False


def clean(text: str) -> str:
    """A machine's facts as the model gets them: scrubbed of secrets, never cut."""
    return scrub(text or "").strip()


ROUTE = nf.ROUTE                    # a Cloudflare tunnel route line (netfacts)

# the look from outside is about names: DNS syntax only — a tunnel's config is text a machine
# (a container, a compromised app) wrote, and what is in it is looked up and requested from here
_LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$", re.I)
_TLD = re.compile(r"^[a-z][a-z0-9-]*$", re.I)
TUNNEL_NAMES_MAX = 50       # tunnel-derived names looked at in one review (the owner's own: all)
NAME_PARALLEL = 8           # looked at together, no more
NAME_CHECK_S = 15           # one name's whole look (lookup + one GET): past it, "no answer"


def valid_hostname(h: str) -> bool:
    """A public DNS name: two labels or more of letters, digits and "-" (1-63 characters, no "-" at
    either end), at most 253 characters in all, a top-level label that starts with a letter. That
    one rule is what keeps every address out — 127.0.0.1, 169.254.169.254 and the shortcuts a
    resolver still reads as one (127.1, 0x7f.1, 2130706433) — together with `localhost`, a name
    with no dot, and anything with a space, a slash or a wildcard."""
    labels = h.lower().split(".") if isinstance(h, str) else []
    return (len(labels) >= 2 and len(h) <= 253 and all(_LABEL.match(x) for x in labels)
            and bool(_TLD.match(labels[-1])) and labels[-1] != "localhost")


def tunnel_hostnames(facts: dict) -> list:
    """The hostnames the tunnels in these facts route to the internet (every machine's), for the
    look from outside: real DNS names only (valid_hostname) — a catch-all (*), a wildcard, an
    address, `localhost` have nothing to look up. Deduped, in order."""
    seen: dict = {}
    for f in (facts or {}).values():
        text = (f.get("text") or "") if f.get("ok") else ""
        for m in ROUTE.finditer(text):
            h = m.group(1).strip().lower()
            if valid_hostname(h):
                seen[h] = None
    return list(seen)


# a TCP listener on the MQTT port, as the machines' "listening" sections print it
MQTT_LISTEN = re.compile(r"^tcp6?\s+\S*:1883\s*$", re.M)
MQTT_WAIT_S = 5          # for the broker's answer to one anonymous connect


def nat_forwards(text: str) -> list:
    """The port forwards in a RouterOS NAT listing (`/ip firewall nat print detail`): the
    enabled dstnat rules that are not dynamic (UPnP's come and go on their own), one line each,
    without the index (it shifts when a rule is added elsewhere) or the comment. Sorted."""
    rules, cur = [], None
    for line in (text or "").splitlines():
        m = re.match(r"^\s*(\d+)\s+(?:([A-Z]+(?:\s+[A-Z]+)*)\s+)?(.*)$", line)
        if m:
            if cur:
                rules.append(cur)
            cur = [m.group(2) or "", "" if m.group(3).startswith(";;;") else m.group(3)]
        elif cur is not None and line[:1] in (" ", "\t") and line.strip():
            if not line.strip().startswith(";;;"):
                cur[1] += " " + line.strip()
        elif cur:
            rules.append(cur)
            cur = None
    if cur:
        rules.append(cur)
    return sorted({" ".join(r[1].split()) for r in rules
                   if "chain=dstnat" in r[1] and not set("DX") & set(r[0])})


def _route_parts(line: str) -> tuple:
    """A route line -> (host, path, service, Access checked by cloudflared)."""
    m = ROUTE.match(line)
    return (m.group(1), m.group(2), m.group(3), bool(m.group(4))) if m else (line, "", "", False)


def _route_words(host: str, path: str, service: str) -> str:
    """A route in words, scrubbed: its host, path and service are text a machine wrote, and the
    words go to Telegram."""
    return scrub(f"{host}{'' if path in ('', '-') else ' ' + path} → {service}")


def _forward_words(line: str) -> str:
    """A dstnat rule in a few plain words: "tcp 445 to 192.168.10.99:445"."""
    kv = dict(re.findall(r"([a-z-]+)=(\S+)", line))
    if "dst-port" in kv and "to-addresses" in kv:
        to = kv["to-addresses"] + (":" + kv["to-ports"] if kv.get("to-ports") else "")
        return f"{kv.get('protocol', 'any')} {kv['dst-port']} to {to}"
    return line[:100]


class Exposure:
    # a dismissal of one of these is tied to the door it was made for (_door_print)
    DOOR_CHECKS = ("internet_exposed", "management_exposed")

    def __init__(self, lanowl):
        self.a = lanowl
        c = lanowl.cfg.get("exposure") or {}
        self.enabled = bool(c.get("enabled", False))
        self.hosts = [dict(h) for h in (c.get("hosts") or []) if h.get("ip") and h.get("via")]
        self.page_from = str(c.get("page_from") or "")
        if self.page_from and self._pages_since() is None:
            log.warning("exposure: page_from is not a date (2026-11-30): %r — a new critical finding pages now",
                        self.page_from)
        sc = c.get("outside_scan") or {}
        self.scan_ports = int(sc.get("top_ports", 1000))
        self.scan_rate = int(sc.get("max_rate", 20))
        # the owner's own hostnames, looked at from outside: a tunnel's public names lead
        # inside, so what they answer is exposure too
        self.names = [str(n).strip().lower() for n in (c.get("public_names") or []) if str(n).strip()]
        self.timeout_s = float(c.get("model_timeout_s", 900))
        self._task: Optional[asyncio.Task] = None
        self._partial: set = set()      # the routers this review read only in part
        self._stats: dict = {}          # the last review's model calls: how many, the largest prompt
        try:
            self.rec = lanowl.state.load_record(RECORD) or {}
        except Exception:
            log.warning("exposure: record unreadable, starting empty", exc_info=True)
            self.rec = {}
        for k, dflt in (("facts", {}), ("findings", []), ("dismissed", {}), ("announced", []),
                        ("outside", {}), ("lapsed", []), ("cut", []), ("callers", {})):
            self.rec.setdefault(k, dflt)

    def _save(self):
        if not self.a._persist_alerts:
            return
        try:
            self.a.state.save_record(RECORD, self.rec)
        except Exception as e:
            log.warning("exposure: record not saved: %s", e)

    def _outside_ips(self) -> set:
        """The addresses the look from outside is about (the public host, each site's router):
        the review may name them too."""
        out = self.rec.get("outside") or {}
        return {x.get("ip") for x in out.values() if isinstance(x, dict)} \
            | {x.get("ip") for k in ("sites", "mqtt") for x in out.get(k) or [] if isinstance(x, dict)}

    def drop_gone(self) -> bool:
        """A machine this no longer reviews (taken out of the inventory, or its `security`
        switched off) takes its facts, its findings and the owner's dismissals of them with it
        (gone.py). What the look from outside names stays: it is not a machine's."""
        hosts = {h["ip"] for h in self.hosts} | managed(getattr(self.a, "inv", None), "security")
        watched = hosts | self._outside_ips()
        r = self.rec
        gone = set(drop_rows(r["facts"], hosts))
        gone |= {f.get("ip") for f in r["findings"] if f.get("ip") not in watched}
        r["findings"] = [f for f in r["findings"] if f.get("ip") in watched]
        r["cut"] = [c for c in r.get("cut") or [] if c.get("ip") in hosts]
        r["callers"] = {k: v for k, v in (r.get("callers") or {}).items() if k in hosts}
        for k in list(r["dismissed"]) + list(r["announced"]):
            m = KEY.match(k)
            if m and m.group(1) not in watched:
                r["dismissed"].pop(k, None)
                r["announced"] = [a for a in r["announced"] if a != k]
                gone.add(m.group(1))
        gone.discard(None)
        if gone:
            say(log, "exposure", gone, "reviewed")
            self._save()
        return bool(gone)

    # --- when ---------------------------------------------------------------------------
    @property
    def running(self) -> bool:
        return self._task is not None and not self._task.done()

    def due(self, now: float) -> bool:
        """Once a day, after the morning's update check has finished — or broke off, or is switched
        off: the review then goes by what was last known of the updates."""
        U = self.a.updates
        at = today_at(U.at, now)
        if not self.enabled or self.running or now < at or float(self.rec.get("last") or 0) >= at:
            return False
        if not U.enabled or float(U.rec.get("last_done") or 0) >= at:
            return True
        return float(U.rec.get("last") or 0) >= at and not U.running["check"]

    def start(self, reason: str) -> bool:
        if not self.enabled or self.running:
            return False
        self.rec["last"] = time.time()          # claimed now: a slow run must not start twice
        self._task = asyncio.ensure_future(self._guarded(reason))
        return True

    async def _guarded(self, reason: str):
        try:
            await self.run(reason)
        except asyncio.CancelledError:
            raise
        except Exception:
            log.exception("exposure: the review failed")
            self.rec["error"] = "the review failed — see lanowl's log"
            self._save()

    # --- collecting -----------------------------------------------------------------------
    def _name(self, ip: str, h: Optional[dict] = None) -> str:
        dev = self.a.inv.get(ip)
        return dev.name if dev is not None else str((h or {}).get("name") or ip)

    async def _facts(self, h: dict) -> dict:
        t0 = time.time()
        try:
            return await self._read(h)
        finally:
            if h["via"] in ("key", "sudo") and getattr(self.a, "hostlog", None) is not None:
                # its own sudo lands in the auth log the host-log triage reads: say so, with
                # the time, rather than hide it (hostlog.note_own)
                self.a.hostlog.note_own(h["ip"], t0, time.time(),
                                        "its daily security review (a read-only script, "
                                        + ("as root" if h["via"] == "key" else "via sudo") + ")")

    async def _read(self, h: dict) -> dict:
        ip, via = h["ip"], h["via"]
        acc = self.a.access
        if via in ("key", "sudo"):
            if via == "key":                                   # root, over lanowl's key
                rc, out, err = await self.a.actions._ssh_run(ip, "sh -c " + _q(LINUX), 90, root=True)
            else:                                              # the listed login + its sudo
                rc, out, err = await acc.ssh(ip, sudo_sh(LINUX), sudo_pw=True, timeout_s=90)
            # the packages inside its containers, as the morning's update check read them
            # (apppkgs.py): what the internet reaches, and what it could not decide
            u = getattr(self.a, "updates", None)
            fact = u.apps_fact(ip) if u is not None else ""
            if fact and rc is not None and (out or "").strip():
                out += "\n== packages inside its containers (lanowl's update check, OSV.dev)\n" + fact + "\n"
        elif via == "esxi":
            rc, out, err = await acc.ssh(ip, ESXI, timeout_s=90)
            # its patch level, as the morning's update check read it against Broadcom's table
            u = getattr(self.a, "updates", None)
            fact = u.esxi_fact(ip) if u is not None else ""
            if fact and rc is not None and (out or "").strip():
                out += f"\n== patch level\n{fact}\n"
        elif via == "openwrt":
            rc, out, err = await acc.ssh(ip, OPENWRT, timeout_s=60)
        elif via == "profile":                                 # the owner's own kind
            ok, v = await self.a.kinds.run(self.a, ip, "security")
            return {"ok": True, "text": clean(v)} if ok else {"ok": False, "error": v}
        elif via == "routeros":
            parts, errs = [], []
            for cmd in ROUTEROS:
                rc, out, err = await acc.ssh(ip, cmd, user_suffix="+ct", timeout_s=40)
                if _silent(rc, out):
                    self._partial.add(ip)
                if _ros_unread(rc, out):
                    errs.append(f"[{cmd.split(';')[0]} …: {(err or out or 'no answer').strip()[:120]}]")
                else:
                    parts.append(f"== {cmd}\n{out}")
            if not parts:
                return {"ok": False, "error": "; ".join(errs)[:300] or "no answer"}
            more = await self._router_more(ip)
            return {"ok": True, "text": clean("\n".join(parts + errs + more))}
        elif via == "reolink":
            return await self._read_reolink(ip)
        elif via == "shelly":
            return await self._read_shelly(ip)
        else:
            return {"ok": False, "error": f"unknown way to read it: {via}"}
        if rc is None or not (out or "").strip():
            return {"ok": False, "error": (err or "no answer").strip().splitlines()[-1][:200]
                    if (err or "").strip() else "no answer"}
        return {"ok": True, "text": clean(out)}

    def _who(self, ip: str) -> Optional[tuple]:
        """(name, group) of an address in the inventory, None for one it does not list."""
        d = self.a.inv.get(ip) if getattr(self.a, "inv", None) is not None else None
        return (d.name, getattr(d, "group", "") or "") if d is not None else None

    async def _router_more(self, ip: str) -> list:
        """A RouterOS router's forward chain read for the review, network by network, and its
        connection table (netfacts.py): lines for its facts. Read-only; the sections of the one
        ssh read are marked with a random tag, so nothing the router prints can make up one."""
        acc = self.a.access
        tag = secrets.token_hex(6)
        cmd = (f':put "== {tag} addr"; /ip address print terse; '
               f':put "== {tag} members"; /interface list member print terse; '
               f':put "== {tag} forward"; /ip firewall filter print terse where chain=forward; '
               f':put "== {tag} conns"; /ip firewall connection print count-only')
        rc, out, err = await acc.ssh(ip, cmd, user_suffix="+ct", timeout_s=40)
        if _silent(rc, out):
            self._partial.add(ip)
        if _ros_unread(rc, out) or not (out or "").strip():
            return [f"== who may reach the LAN: not read — {(err or out or 'no answer').strip()[:120]}"]
        sec = nf.tagged(out, tag)
        net = nf.networks(nf.terse(sec.get("addr", ""), "address"), nf.terse(sec.get("members", ""), "list"))
        rules = nf.terse(sec.get("forward", ""), "chain")
        lists = {}
        named = sorted({nf.neg_of(r[k])[1] for r in rules for k in ("src-address-list", "dst-address-list")
                        if r.get(k)})
        for name in named[:6]:
            if not re.fullmatch(r"[A-Za-z0-9_.:+-]{1,64}", name):
                continue
            rc, o, _ = await acc.ssh(ip, f'/ip firewall address-list print terse where list="{name}"',
                                     user_suffix="+ct", timeout_s=30)
            if not _ros_unread(rc, o):
                lists[name] = nf.terse(o, "list")[:200]
        lines = ["== who may reach the LAN (lanowl's reading of the forward chain above, top-down, for a NEW "
                 "connection from each of the router's other networks)"]
        lines += nf.read_forward(rules, net, lists, self._who)
        return lines + await self._connections(ip, sec.get("conns", ""), net)

    async def _connections(self, ip: str, count: str, net: dict) -> list:
        """The router's connection table, read once more over ssh: who talks to the internet now."""
        head = "== who talks to the internet now: the connection table "
        m = re.search(r"\d+", count)
        total = int(m.group()) if m else None
        if total is None:
            return [head + "could not be read"]
        if total > nf.CONN_MAX:
            return [head + f"holds {total} connections, more than lanowl reads ({nf.CONN_MAX})"]
        o = ""
        for props in ("protocol,src-address,dst-address,dst-port,reply-src-address",
                      "protocol,src-address,dst-address,reply-src-address"):        # RouterOS 6: no dst-port
            rc, o, _ = await self.a.access.ssh(
                ip, f"/ip firewall connection print terse without-paging proplist={props}",
                user_suffix="+ct", timeout_s=60)
            if not _ros_unread(rc, o):
                break
            o = ""
        if not (o or "").strip() and total:
            return [head + "could not be read"]
        return self._callers(ip, nf.terse(o), net, total)

    def _callers(self, ip: str, rows: list, net: dict, total: int) -> list:
        """The connection table's lines, and today's callers kept per router and day (the last
        nf.HISTORY days), for "new"."""
        hist = self.rec.setdefault("callers", {}).setdefault(ip, [])
        today = time.strftime("%Y-%m-%d")
        earlier = [h.get("ips") or [] for h in hist if h.get("day") != today]
        lines, now = nf.connections(rows, net, self._who, earlier, total)
        mine = next((h for h in hist if h.get("day") == today), None)
        if mine is None:
            hist.append({"day": today, "ips": now})
        else:
            mine["ips"] = sorted(set(mine.get("ips") or []) | set(now))
        del hist[:-(nf.HISTORY + 1)]
        return lines

    async def _read_reolink(self, ip: str) -> dict:
        """A Reolink camera's or NVR's settings, from its own API (one login, the Get reads,
        logout), and its firmware level as the morning's update check read it."""
        r = await self.a.actions.reboot._reolink(ip, [{"cmd": c, "action": 0, "param": {}}
                                                      for c in nf.REOLINK_READS])
        if r.get("error"):
            return {"ok": False, "error": str(r["error"])[:200]}
        text = nf.reolink_facts(r.get("value") or [])
        if not text:
            return {"ok": False, "error": "its API answered nothing lanowl reads"}
        u = getattr(self.a, "updates", None)
        fact = u.reolink_fact(ip) if u is not None else ""
        if fact:
            text += f"\n== firmware\n{fact}"
        return {"ok": True, "text": clean("== settings (its own API, read-only)\n" + text)}

    async def _get(self, url: str) -> tuple:
        """(HTTP status, JSON) of one read-only GET on the LAN; (None, None) when nothing answered."""
        if aiohttp is None:
            return None, None
        try:
            async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=8)) as s:
                async with s.get(url, allow_redirects=False) as r:
                    if r.content_length is not None and r.content_length > (1 << 20):
                        return r.status, None
                    data = b""
                    async for chunk in r.content.iter_chunked(65536):
                        data += chunk
                        if len(data) > (1 << 20):
                            return r.status, None
                    try:
                        return r.status, json.loads(data.decode("utf-8", "replace")) if r.status == 200 else None
                    except (ValueError, RecursionError):
                        return r.status, None
        except Exception:
            return None, None

    async def _read_shelly(self, ip: str) -> dict:
        """A Shelly's cloud links and who can switch it: /shelly, then its settings — the way its
        own app reads them, without a login."""
        st, info = await self._get(f"http://{ip}/shelly")
        if not isinstance(info, dict):
            return {"ok": False, "error": f"it did not answer (HTTP {st})" if st else "it did not answer"}
        parts, status = {}, {}
        for name, path in nf.shelly_reads(info):
            status[name], parts[name] = await self._get(f"http://{ip}{path}")
        text = nf.shelly_facts(info, parts, status)
        return {"ok": True, "text": clean("== settings (its own HTTP API, read-only)\n" + text)}

    def _public_host(self) -> str:
        """The server on the internet the network is looked at from: `actions.checks.vps`, else
        the first reviewed host lanowl reaches by its key at a public address."""
        vps = str(((self.a.cfg.get("actions") or {}).get("checks") or {}).get("vps") or "")
        if vps:
            return vps
        lans = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12",
                                                    "192.168.0.0/16", "100.64.0.0/10")]
        for h in self.hosts:
            try:
                addr = ipaddress.ip_address(h["ip"])
            except ValueError:
                continue
            if h["via"] == "key" and not any(addr in n for n in lans):
                return h["ip"]
        return ""

    async def _outside(self, facts: Optional[dict] = None) -> dict:
        """What the internet reaches: the public host scanned from here; the network from that
        host only when its public address is really on the router (never the provider's NAT);
        the owner's names — and every hostname a tunnel in `facts` routes — looked at."""
        out: dict = {"ts": time.time()}
        vps = self._public_host()
        if vps:
            rc, xml, err = await _exec(
                ["nmap", "-sT", "-Pn", "-n", "--top-ports", str(self.scan_ports),
                 "--max-rate", str(self.scan_rate), "-oX", "-", vps], 600)
            out["vps"] = ({"ip": vps, "open": parse_open(xml), "ports_tried": self.scan_ports}
                          if rc == 0 else {"ip": vps, "error": (err or "nmap failed").strip()[-200:]})
        # the owner's own names, always; a tunnel's (text a machine wrote) at most TUNNEL_NAMES_MAX
        tunnel = tunnel_hostnames(facts)
        names = list(dict.fromkeys(self.names + tunnel[:TUNNEL_NAMES_MAX]))
        if len(tunnel) > TUNNEL_NAMES_MAX:
            out["public_names_not_checked"] = (
                f"{len(tunnel) - TUNNEL_NAMES_MAX} more hostnames in tunnel routes were not looked at "
                f"(at most {TUNNEL_NAMES_MAX} are)")
        if names:
            sem = asyncio.Semaphore(NAME_PARALLEL)
            out["public_names"] = await asyncio.gather(*(self._look(n, sem) for n in names))
        seen, router_addrs = self._house_public(), await self._router_addrs()
        if not seen:
            out["home"] = {"note": "UNKNOWN: the network's public address is not known yet"}
        elif router_addrs is None:
            out["home"] = {"public_address": seen, "scanned": False,
                           "note": "UNKNOWN: the router's own addresses could not be read"}
        elif seen not in router_addrs:
            out["home"] = {"public_address": seen, "scanned": False,
                           **self._behind(seen, router_addrs, "the router", "the network")}
        else:
            out["home"] = await self._scan_from_hub(seen)
        sites = await self._sites_outside()
        if sites:
            out["sites"] = sites
        return out

    @staticmethod
    def _behind(pub: str, mine: set, router: str, place: str) -> dict:
        """What stands between the internet and a router that does not hold its public address."""
        wan = next((a for a in sorted(mine) if _cgnat(a)), "")
        if wan:
            return {"behind": "provider", "note": (
                f"behind the provider's NAT: {router}'s WAN address is {wan}, so {pub} is the "
                f"provider's, shared, and nothing on the internet can open a connection into {place}")}
        return {"behind": "box", "note": (
            f"behind another box: {router} holds no public address, so {pub} belongs to the "
            "box in front of it (a modem, the provider's router) — not scanned: it may be shared, "
            "and only that box's own port forwards could let anyone in")}

    async def _sites_outside(self) -> list:
        """Each remote site from outside, the way the network is looked at: its public address
        is where the VPN hub sees its tunnel come from (the peer whose allowed IPs hold the
        site's router), scanned from the hub only when the site's router holds that address
        itself. Behind its provider's NAT or another box (a modem, the provider's router) the
        address is not the site's to scan: shared, or a box lanowl cannot read."""
        sites = [s for s in (getattr(getattr(self.a, "sites", None), "sites", None) or [])
                 if s.get("router") and s.get("key") != "home"]
        if not sites:
            return []
        hub = self._public_host()
        peers = await self._hub_peers(hub) if hub else None
        out = []
        for s in sites:
            row = {"site": s["name"], "ip": s["router"]}
            pub = endpoint_of(peers, s["router"]) if peers else ""
            if not pub:
                row["note"] = ("UNKNOWN: no server on the internet to look from" if not hub else
                               "UNKNOWN: the hub's WireGuard could not be read" if peers is None else
                               "UNKNOWN: the hub knows no tunnel endpoint for its router")
                out.append(row)
                continue
            row["public_address"] = pub
            mine = await self._site_addrs(s)
            if mine is None:
                row.update(scanned=False, note="UNKNOWN: its router's own addresses could not be read")
            elif pub in mine:
                row.update(await self._scan_from_hub(pub))
                row["scanned"] = "error" not in row
            else:
                row.update(scanned=False, **self._behind(pub, mine, "its router", "the site"))
            out.append(row)
        return out

    async def _hub_peers(self, hub: str) -> Optional[list]:
        """The hub's WireGuard peers: [(endpoint address, [allowed networks])]. These two forms
        of `wg show` print public keys only, never the interface's private one. None = not read."""
        rc, out, err = await self.a.actions._ssh_run(
            hub, "wg show all endpoints; echo ---; wg show all allowed-ips", 30, root=True)
        if rc is None or "---" not in (out or ""):
            log.info("exposure: the hub's WireGuard peers not read: %s", (err or "no answer").strip()[-160:])
            return None
        return parse_wg_peers(out)

    async def _site_addrs(self, s: dict) -> Optional[set]:
        """The site router's own IPv4 addresses, over its login (as sites.py reads it)."""
        acc = self.a.access
        if s.get("kind") == "openwrt":
            rc, out, err = await acc.ssh(s["router"], "ip -4 -o addr show 2>/dev/null || ifconfig",
                                         timeout_s=25)
        elif s.get("kind") == "routeros":
            rc, out, err = await acc.ssh(s["router"], "/ip address print terse without-paging",
                                         user_suffix="+ct", timeout_s=30)
        else:
            return None
        if rc != 0:
            return None
        return set(re.findall(r"(?:address=|inet (?:addr:)?)(\d{1,3}(?:\.\d{1,3}){3})", out or "")) or None

    def _mqtt_brokers(self, facts: dict) -> list:
        """The brokers to try: the one lanowl itself is set up with, and every machine read today
        whose listening section shows a TCP listener on the MQTT port."""
        found = []
        c = self.a.cfg.get("mqtt") or {}
        if c.get("host"):
            try:
                found.append((str(c["host"]), int(c.get("port") or 1883)))
            except (TypeError, ValueError):
                pass
        found += [(ip, 1883) for ip, f in facts.items()
                  if f.get("ok") and MQTT_LISTEN.search(f.get("text") or "")]
        return list(dict.fromkeys(found))

    def _mqtt_anonymous(self, host: str, port: int) -> str:
        """One anonymous MQTT CONNECT, to see whether the broker takes a client with no login:
        "accepted", "refused (<why>)" or "no answer". Never a subscribe, never a publish — the
        client is dropped the moment the broker has answered. paho is blocking: call it in a thread."""
        try:
            import paho.mqtt.client as mqtt  # type: ignore
        except Exception:
            return "not checked: paho-mqtt not installed"
        got: dict = {}

        def on_connect(client, userdata, flags, rc, *a):
            got["rc"] = rc
        c = None
        try:
            try:
                c = mqtt.Client(mqtt.CallbackAPIVersion.VERSION1, client_id="lanowl-review")   # paho 2.x
            except AttributeError:
                c = mqtt.Client(client_id="lanowl-review")                                     # paho 1.x
            c.on_connect = on_connect
            c.connect(host, port, keepalive=10)
            end = time.time() + MQTT_WAIT_S
            while "rc" not in got and time.time() < end:
                if c.loop(timeout=0.5):                    # the connection is gone
                    break
        except Exception:
            return "no answer"
        finally:
            try:
                if c is not None:
                    c.disconnect()
            except Exception:
                pass
        if "rc" not in got:
            return "no answer"
        if got["rc"] == 0:
            return "accepted"
        why = str(getattr(mqtt, "connack_string", lambda r: f"code {r}")(got["rc"]))
        return f"refused ({why.split(': ', 1)[-1].rstrip('.').lower()})"

    async def _mqtt_check(self, facts: dict) -> list:
        """Each broker tried once, together (a silent one costs seconds, not minutes)."""
        brokers = self._mqtt_brokers(facts)
        res = await asyncio.gather(*(asyncio.to_thread(self._mqtt_anonymous, h, p) for h, p in brokers),
                                   return_exceptions=True)
        return [{"ip": h, "port": p,
                 "anonymous": r if isinstance(r, str) else f"not checked: {type(r).__name__}"}
                for (h, p), r in zip(brokers, res)]

    async def _look(self, name: str, sem: asyncio.Semaphore) -> dict:
        """One name's look, a few at a time, each within NAME_CHECK_S: a name that stalls (a DNS
        server or a host that never answers) is "no answer" for that name — the review goes on."""
        async with sem:
            try:
                return await asyncio.wait_for(self._name_check(name), NAME_CHECK_S)
            except asyncio.TimeoutError:
                return {"name": name, "resolves_to": "unknown",
                        "https": f"no answer (timed out after {NAME_CHECK_S:g}s)"}
            except Exception as e:
                return {"name": name, "https": f"not checked ({type(e).__name__})"}

    async def _name_check(self, name: str) -> dict:
        """One of the owner's hostnames from outside: what it resolves to, and what one HTTPS
        GET gets — without following a redirect, which is where Cloudflare Access would send a
        stranger to log in. A name that leads to a private address is not requested: what answers
        there is not what the internet gets, and a tunnel's config must not choose what lanowl opens."""
        out: dict = {"name": name}
        try:
            infos = await asyncio.get_running_loop().getaddrinfo(name, 443, proto=6)
            addrs = sorted({i[4][0] for i in infos})
            out["resolves_to"] = addrs[:4]
        except Exception as e:
            out["resolves_to"] = f"does not resolve ({type(e).__name__})"
            return out
        if not all(_global(a) for a in addrs):
            out["https"] = "not requested: from here the name leads to a private address, not to what the internet gets"
            return out
        if aiohttp is None:
            return out
        try:
            async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=12)) as s:
                async with s.get(f"https://{name}/", allow_redirects=False) as r:
                    body = (await r.content.read(4096)).decode("utf-8", "replace")
                    loc = r.headers.get("Location", "")
                    t = re.search(r"<title>([^<]{0,120})</title>", body, re.I)
                    out.update(https=r.status, server=r.headers.get("Server", "")[:100],
                               **({"redirects_to": loc[:160]} if loc else {}),
                               **({"title": t.group(1).strip()} if t else {}),
                               **({"body": "empty"} if not body.strip() else {}),
                               access_login=("cloudflareaccess.com" in loc))
        except Exception as e:
            out["https"] = f"no answer ({type(e).__name__})"
        return out

    def _house_public(self) -> str:
        h = next((x for x in (getattr(self.a.hostlog, "hosts", None) or []) if x.public), None)
        return str(getattr(h, "self_addr", "") or "") if h is not None else ""

    async def _router_addrs(self) -> Optional[set]:
        """The router's own addresses; None: not read."""
        try:
            from . import routeros
            r = await routeros.shared(self.a.cfg).read("ip/address")
            rows = (r.data or {}).get("json") or [] if r.ok and isinstance(r.data, dict) else []
            return {str(x.get("address", "")).split("/")[0] for x in rows} or None
        except Exception:
            return None

    async def _scan_from_hub(self, addr: str) -> dict:
        ports = " ".join(str(p) for p in top_ports(self.scan_ports))
        if not ports:
            return {"public_address": addr, "error": "no port list (nmap-services missing)"}
        vps = self._public_host()
        cmd = (f"command -v nc >/dev/null || {{ echo NO-NC; exit 0; }}; for p in {ports}; do echo $p; done | xargs -P 20 -I{{}} sh -c "
               + _q(f"nc -z -w 2 {addr} {{}} 2>/dev/null && echo OPEN {{}}") + "; true")
        rc, out, err = await self.a.actions._ssh_run(vps, cmd, 400)
        if rc != 0:                 # ssh's own 255 too: a hub out of reach has scanned nothing
            return {"public_address": addr, "error": (err or "no answer").strip()[-200:]}
        if "NO-NC" in (out or "").split():
            return {"public_address": addr, "error": f"{vps} has no nc (netcat) to look with"}
        return {"public_address": addr, "scanned_from": vps, "ports_tried": self.scan_ports,
                "open": sorted(int(x.split()[1]) for x in (out or "").splitlines()
                               if x.startswith("OPEN "))}

    # --- the review ---------------------------------------------------------------------------
    async def run(self, reason: str = "scheduled") -> list:
        t0 = time.time()
        log.info("exposure: reading %d machine(s) (%s)", len(self.hosts), reason)
        self._partial = set()
        res = await asyncio.gather(*(self._facts(h) for h in self.hosts), return_exceptions=True)
        facts = {}
        for h, r in zip(self.hosts, res):
            if isinstance(r, Exception):
                r = {"ok": False, "error": f"{type(r).__name__}: {r}"[:200]}
            facts[h["ip"]] = {"name": self._name(h["ip"], h), "kind": h["via"], "read": time.time(), **r}
        outside = await self._outside(facts)
        brokers = await self._mqtt_check(facts)
        if brokers:
            outside["mqtt"] = brokers
        # the model's sandboxes, proven with the review (daily is enough: their walls change
        # only when they restart) — and a fact for it: a sandbox that could reach out is
        # exposure too
        boxes = {}
        for key, sh in (("owner", getattr(self.a, "shell", None)),
                        ("audit", getattr(self.a, "shell_audit", None))):
            if sh is not None and sh.enabled:
                st = await sh.canary()
                boxes[key] = {"isolated": st.get("ok"), "why": st.get("why")}
        outside["model_sandboxes"] = boxes
        self.rec.update(facts=facts, outside=outside)
        self._stats = {}
        findings, summary, err = await self._review(facts, outside)
        self.rec["error"] = err
        unread, unseen = self._not_read(facts), self._not_seen(outside)
        if findings is not None:
            findings = self._keep_unread(findings, unread, unseen)
            self.rec["findings"] = findings
            self.rec["summary"] = summary
            self.rec["reviewed"] = time.time()
        self.rec["last_done"] = time.time()
        # a review that gave no findings (the facts did not fit, the model said nothing usable)
        # changes nothing: yesterday's findings stay, no dismissal is counted as missed, and nothing
        # is paged — the keys already announced stay announced, so a critical is not told twice
        if findings is not None:
            self._prune_dismissed(unread, unseen)
        self._lapse_changed_doors()
        if findings is not None:
            await self._announce()
        self.drop_gone()
        self._save()
        # each open finding's fix written out for the owner (fixes.py) — never run
        fx = getattr(self.a, "fixes", None)
        if fx is not None and findings is not None:
            fx.after_review()
        # the scan's CVE matches judged again with this morning's facts (cves.py) — what was
        # announced stays announced, so it pages only what is new
        c = getattr(self.a, "cves", None)
        if c is not None and c.after_review and ((self.a.updates.rec.get("scan") or {}).get("found")):
            c.start("after the security review")
        st = self._stats
        log.info("exposure: done in %.0fs — %d machine(s) read, review: %s finding(s) in %d call(s), "
                 "largest prompt %d tokens%s%s",
                 time.time() - t0, sum(1 for f in facts.values() if f.get("ok")),
                 len(findings) if findings is not None else "no", st.get("calls", 0), st.get("peak", 0),
                 f", {len(self.rec['cut'])} machine(s) cut to fit" if self.rec.get("cut") else "",
                 f" ({err})" if err else "")
        return findings or []

    def _not_read(self, facts: dict) -> set:
        """The machines that were not read today, or a router read only in part."""
        return {ip for ip, f in facts.items() if not f.get("ok")} | self._partial

    BLIND_S = 14 * 86400

    def _not_seen(self, outside: dict) -> set:
        """The addresses whose look from outside failed today — where it worked in the last two weeks:
        a site nobody can look at from outside is not "failed" every day, for good."""
        now, seen = time.time(), self.rec.setdefault("looked", {})
        rows = [outside.get("vps") or {}, *(outside.get("sites") or []),
                {**(outside.get("home") or {}), "ip": router_host(self.a.cfg)}]
        failed = {x["ip"] for x in rows if x.get("ip")
                  and (x.get("error") or str(x.get("note") or "").startswith("UNKNOWN"))}
        seen.update({x["ip"]: now for x in rows if len(x) > 1 and x.get("ip") and x["ip"] not in failed})
        return {ip for ip in failed if now - float(seen.get(ip) or 0) < self.BLIND_S}

    def _undecided(self, key: str, unread: set, unseen: set) -> bool:
        """Can today's review say nothing about this finding? Its machine was not read, or it is about
        a door and the look from outside failed."""
        m = KEY.match(key)
        return bool(m) and (m.group(1) in unread or m.group(1) in unseen
                            and m.group(2) in (*self.DOOR_CHECKS, "open_resolver"))

    def _keep_unread(self, findings: list, unread: set, unseen: set) -> list:
        """What was not looked at is not fixed: what was found there stays, until it is."""
        keys = {f["key"] for f in findings}
        kept = [f for f in self.rec["findings"] if f["key"] not in keys and self._undecided(f["key"], unread, unseen)]
        return sorted(findings + kept, key=lambda x: (SEVERITIES.index(x["severity"]), x["key"]))

    def context(self, facts: dict, outside: dict, part: Optional[tuple] = None) -> str:
        """The prompt's facts: today, the outside scan, what the owner accepted, then each machine.
        `part` = (i, n): this is call i of n, each reading some of the machines (_plan)."""
        lines = [f"TODAY: {time.strftime('%A %Y-%m-%d')}", ""]
        if part:
            lines += [f"PART {part[0]} OF {part[1]}: the facts are too long for one reading, so the machines "
                      "are reviewed in parts. Below: the network's routers (every part has them: the rest is "
                      "judged against them) and this part's machines — judge only what is shown here; the "
                      "other parts are read separately.", ""]
        lines += ["OUTSIDE SCAN (what the internet reaches):", json.dumps(outside, ensure_ascii=False, default=str), ""]
        dis = [f"{k} — {v.get('note') or 'no reason given'}" for k, v in self.rec["dismissed"].items()]
        if dis:
            # Still to be REPORTED while they hold: the code keeps a dismissed finding out of what
            # matters. Told "do not report these", a model obeys, the code reads the silence as
            # "fixed", and the owner's dismissals are forgotten.
            lines += ["ACCEPTED BY THE OWNER (known, and left as they are on purpose; the key is ip:check). "
                      "Still report each one that still holds, with the SAME ip and check — the monitor "
                      "keeps it out of what matters; leaving it out would read as if it were fixed. But the "
                      "SUMMARY leaves these out entirely: the owner has decided about them, and the "
                      "dashboard lists them once, as accepted. The summary is about what is NOT accepted, "
                      "the worst of it first — or says that nothing else is exposed:"]
            lines += [f"  {x}" for x in dis] + [""]
        for ip, f in facts.items():
            lines += self._block(ip, f)
        lines.append("Review it and return the JSON.")
        return "\n".join(lines)

    @staticmethod
    def _block(ip: str, f: dict) -> list:
        """One machine's lines in the prompt: its heading, its facts (or why there are none), a gap."""
        return [f"=== {f['name']} ({ip}) — read as {f['kind']}",
                f["text"] if f.get("ok") else f"COULD NOT BE READ: {f.get('error')}", ""]

    @classmethod
    def _size(cls, ip: str, f: dict) -> int:
        return len("\n".join(cls._block(ip, f))) + 1

    @staticmethod
    def _waterfill(sizes: list, cap: int) -> list:
        """How much of each of these sizes may stay when all of them together may take `cap`: the
        short ones whole, the rest an equal share of what is left."""
        left, out = max(cap, 0), [0] * len(sizes)
        order = sorted(range(len(sizes)), key=lambda i: sizes[i])
        for k, i in enumerate(order):
            out[i] = min(sizes[i], left // (len(order) - k))
            left -= out[i]
        return out

    @classmethod
    def _cut_text(cls, text: str, limit: int) -> tuple:
        """`text` cut to about `limit` characters at line boundaries: each "== " section keeps
        its start (the heading first), the long ones give up their ends — and a last line says how
        many lines are not shown. -> (text, lines not shown)."""
        lines = text.split("\n")
        if len(text) <= limit:
            return text, 0
        secs: list = []
        for ln in lines:
            if ln.startswith("== ") or not secs:
                secs.append([])
            secs[-1].append(ln)
        marker = "({} lines not shown: they did not fit the model's context)"
        allowed = cls._waterfill([sum(len(x) + 1 for x in sec) for sec in secs], limit - len(marker) - 8)
        kept = []
        for sec, room in zip(secs, allowed):
            used = 0
            for ln in sec:
                if used + len(ln) + 1 > room:
                    break
                kept.append(ln)
                used += len(ln) + 1
        hidden = len(lines) - len(kept)
        return "\n".join(kept + [marker.format(hidden)]), hidden

    def _fit(self, machines: dict, cap: int, cut: list) -> dict:
        """These machines' facts, together within `cap` characters of prompt: a machine over its
        share is cut (a copy: what is stored stays whole) and recorded in `cut`."""
        sizes = [self._size(ip, f) for ip, f in machines.items()]
        if sum(sizes) <= cap:
            return machines
        out = {}
        for (ip, f), size, room in zip(machines.items(), sizes, self._waterfill(sizes, cap)):
            if size > room and f.get("ok"):
                text, hidden = self._cut_text(f.get("text") or "", len(f.get("text") or "") - (size - room))
                if hidden:
                    f = {**f, "text": text}
                    cut.append({"machine": label(str(f.get("name") or ip), ip), "ip": ip, "lines": hidden})
            out[ip] = f
        return out

    def _ratio(self) -> float:
        """Characters per token: what the model measured last time, else CHARS_PER_TOKEN."""
        r = self.rec.get("ratio")
        return float(r) if isinstance(r, (int, float)) and not isinstance(r, bool) and 1.5 <= r <= 6.0 \
            else CHARS_PER_TOKEN

    def _gateways(self, facts: dict) -> set:
        """The machines every other one is judged against: the RouterOS routers (their forward
        chain, NAT and interface lists) and each remote site's router."""
        sites = getattr(getattr(self.a, "sites", None), "sites", None) or []
        routers = {s.get("router") for s in sites if isinstance(s, dict) and s.get("router")}
        return {ip for ip, f in facts.items() if f.get("kind") == "routeros" or ip in routers}

    def _plan(self, system: str, facts: dict, outside: dict, ctx: int) -> tuple:
        """-> ([the facts each model call reads], [what was cut to fit]).

        The prompt is estimated first: characters / ratio against CTX_SHARE of the context (room
        is left for the model's thinking and its answer). It fits: one call, as ever. It does not:
        the routers' facts and the outside scan go into EVERY call, and the other machines are
        packed into calls greedily, in order, so that routers + the group stay within the budget.
        A machine that cannot fit even alone (with the routers) is cut at line and section
        boundaries, and so are the routers when they alone take too much of the room."""
        if not ctx:
            return [facts], []
        budget = int(CTX_SHARE * ctx * self._ratio())
        base = len(system) + len(self.context({}, outside))
        if base + sum(self._size(ip, f) for ip, f in facts.items()) <= budget:
            return [facts], []
        base = len(system) + len(self.context({}, outside, (9, 9)))        # with the note of a part
        room, cut = max(budget - base, MIN_ROOM), []
        gate = self._gateways(facts)
        others = {ip: f for ip, f in facts.items() if ip not in gate}
        shared = self._fit({ip: f for ip, f in facts.items() if ip in gate},
                           int(SHARED_SHARE * room) if others else room, cut)
        left = room - sum(self._size(ip, f) for ip, f in shared.items())
        groups, cur, used = [], {}, 0
        for ip, f in others.items():
            f = self._fit({ip: f}, left, cut)[ip]
            n = self._size(ip, f)
            if cur and used + n > left:
                groups.append(cur)
                cur, used = {}, 0
            cur[ip] = f
            used += n
        if cur:
            groups.append(cur)
        return [{**shared, **g} for g in groups] or [shared], cut

    async def _review(self, facts: dict, outside: dict) -> tuple:
        if self.a.no_llm:
            return None, "", "no model (--no-llm)" if self.a._no_llm_cli else "the local model is switched off"
        system = SYSTEM.format(checks="; ".join(f"{k} ({v})" for k, v in CHECKS.items()))
        ag = self.a.agent
        ctx = int((getattr(ag, "options", None) or {}).get("num_ctx") or 0)
        if ctx and len(system) + len(self.context({}, outside, (9, 9))) > CTX_SHARE * ctx * self._ratio() / 2:
            outside = self._lean(outside)
        calls, cut = self._plan(system, facts, outside, ctx)
        n, found, summaries, ratios = len(calls), [], [], []
        self._stats = stats = {"calls": 0, "peak": 0}
        try:
            for i, sub in enumerate(calls, 1):
                text = self.context(sub, outside, (i, n) if n > 1 else None)
                # each call takes its own turn: a long review does not hold the model for others
                async with self.a.model_turn():
                    ag.last_ctx_peak = 0
                    v = await ag.ask_json(system, text, timeout_s=self.timeout_s)
                    used = int(getattr(ag, "last_ctx_peak", 0) or 0)
                stats["calls"] += 1
                stats["peak"] = max(stats["peak"], used)
                if used > 0:
                    ratios.append(min(6.0, max(1.5, (len(system) + len(text)) / used)))
                # Past its context Ollama drops the FRONT of the prompt without a word — the
                # instructions and the JSON shape — and what it answers is judged on what was left
                # of the facts. Such a review replaces NOTHING: yesterday's findings stay (run keeps
                # them when it gets None), and the error says why, in which call and which machine's
                # facts are the largest, so the cause is not hidden.
                if ctx and used >= 0.9 * ctx:
                    big = self._largest(sub)
                    where = f"; call {i} of {n}: " + ", ".join(label(str(f.get("name") or ip), ip)
                                                               for ip, f in sub.items()) if n > 1 else ""
                    full = (f"the facts did not fit the model's context ({used} of {ctx} tokens{where}"
                            + (f"; the largest: {big}" if big else "") + "): raise model.num_ctx")
                    log.warning("exposure: %s", full)
                    return None, "", "the local model was switched off" if self.a.no_llm else full
                if not isinstance(v, dict) or not isinstance(v.get("findings"), list):
                    return None, "", ("the local model was switched off" if self.a.no_llm
                                      else "the model gave no usable review"
                                      + (f" (call {i} of {n})" if n > 1 else ""))
                found.append(self.normalise(v["findings"], sub, set(facts)))
                summaries.append(" ".join(str(v.get("summary") or "").split()))
        finally:
            if ratios:           # the lowest this review saw: the cautious one
                self.rec["ratio"] = round(min(ratios), 2)
        # what was cut belongs to the review that stands: a failed one leaves yesterday's line
        self.rec["cut"] = cut
        if n == 1:
            return found[0], summaries[0][:400], ""
        return self._merge(found), self._join_summaries(summaries), ""

    @staticmethod
    def _lean(outside: dict) -> dict:
        """The outside look, shortened for a small context: each name keeps what it answers (its
        address, the HTTPS status, whether Access stood in front), not its page's title, server or
        redirect — text the answering host chose, as long as it likes."""
        out = dict(outside)
        keep = ("name", "resolves_to", "https", "access_login")
        out["public_names"] = [{k: n[k] for k in keep if k in n} for n in outside.get("public_names") or []
                               if isinstance(n, dict)]
        out["note"] = "shortened to fit the model: the names' titles, servers and redirects are left out"
        return out

    @staticmethod
    def _merge(parts: list) -> list:
        """The findings of several calls as one list: one per key, the most severe kept (the
        routers are in every call, and so are their findings)."""
        by: dict = {}
        for part in parts:
            for e in part:
                old = by.get(e["key"])
                if old is None or SEVERITIES.index(e["severity"]) < SEVERITIES.index(old["severity"]):
                    by[e["key"]] = e
        return sorted(by.values(), key=lambda x: (SEVERITIES.index(x["severity"]), x["key"]))

    @staticmethod
    def _join_summaries(parts: list) -> str:
        """The calls' summaries as one, each said once, within the same 400 characters — cut at a
        sentence when it has to be."""
        text = " ".join(dict.fromkeys(p for p in parts if p))
        if len(text) <= 400:
            return text
        head = text[:400]
        i = head.rfind(". ")
        return head[:i + 1] if i > 100 else head

    @staticmethod
    def _largest(facts: dict) -> str:
        """The machine whose facts are the longest, and by how much: "VPS (203.0.113.10) with
        21000 characters" — "" when no machine was read."""
        sizes = [(len(f.get("text") or ""), ip, f.get("name")) for ip, f in facts.items() if f.get("ok")]
        if not sizes:
            return ""
        n, ip, name = max(sizes)
        return f"{label(str(name or ip), ip)} with {n} characters"

    def normalise(self, raw: list, facts: dict, reviewed: Optional[set] = None) -> list:
        """The model's findings, held to the rules: a machine it was shown, a check from the list,
        a known severity — and one finding per machine + check (the worst, with the others'
        titles folded in)."""
        by: dict = {}
        # the machines of this call, and the outside look's addresses — but a machine the review
        # reads (`reviewed`) only from the call that holds its facts: another call never saw them
        known = set(facts) | (self._outside_ips() - (reviewed or set()))
        for f in raw:
            if not isinstance(f, dict):
                continue
            ip = str(f.get("ip") or "").strip()
            if ip not in known:
                continue
            chk = str(f.get("check") or "").strip().lower()
            chk = chk if chk in CHECKS else "other"
            sev = str(f.get("severity") or "").strip().lower()
            sev = sev if sev in SEVERITIES else "warning"
            e = {"key": f"exp:{ip}:{chk}", "ip": ip, "check": chk, "severity": sev,
                 "name": self._name(ip, facts.get(ip)),
                 # the title and the fix are told on the phone (_announce): whole, under the safety cap
                 "title": " ".join(str(f.get("title") or CHECKS[chk]).split())[:MODEL_MAX],
                 "evidence": " ".join(str(f.get("evidence") or "").split())[:300],
                 "fix": " ".join(str(f.get("fix") or "").split())[:MODEL_MAX]}
            old = by.get(e["key"])
            if old is None:
                by[e["key"]] = e
            elif SEVERITIES.index(sev) < SEVERITIES.index(old["severity"]):
                e["title"] = f"{e['title']}; {old['title']}"[:MODEL_MAX]
                by[e["key"]] = e
            else:
                old["title"] = f"{old['title']}; {e['title']}"[:MODEL_MAX]
        return sorted(by.values(), key=lambda x: (SEVERITIES.index(x["severity"]), x["key"]))

    # --- the owner's side -------------------------------------------------------------------------
    def dismiss(self, key: str, note: str = "") -> dict:
        """A finding of the last review — or, by its key (exp:<ip>:<check>), one the owner has
        already decided about that the last review did not raise."""
        m = KEY.match(str(key))
        if not any(f["key"] == key for f in self.rec["findings"]) and not (m and m.group(2) in CHECKS):
            return {"ok": False, "error": "no such finding"}
        d = {"ts": time.time(), "note": " ".join(str(note).split())[:300], "missed": 0}
        if m and m.group(2) in self.DOOR_CHECKS:
            d["print"] = self._door_print(m.group(1))
        self.rec["dismissed"][key] = d
        self._save()
        return {"ok": True}

    def undismiss(self, key: str) -> dict:
        if self.rec["dismissed"].pop(key, None) is None:
            return {"ok": False, "error": "it was not dismissed"}
        self._save()
        return {"ok": True}

    MISSES_TO_FORGET = 3

    def _prune_dismissed(self, unread=frozenset(), unseen=frozenset()):
        """A dismissal lasts until the owner undoes it — or the problem is gone: forgotten after
        MISSES_TO_FORGET reviews in a row without it, so it can come back if the problem does.
        Not after one: a model that leaves a finding out once has not proved it fixed. Nor counted
        when nobody could look."""
        if self.rec.get("reviewed") and self.rec.get("reviewed") >= self.rec.get("last", 0):
            keys = {f["key"] for f in self.rec["findings"]}
            for k, d in list(self.rec["dismissed"].items()):
                if k not in keys and self._undecided(k, unread, unseen):
                    continue
                d["missed"] = 0 if k in keys else int(d.get("missed") or 0) + 1
                if d["missed"] >= self.MISSES_TO_FORGET:
                    del self.rec["dismissed"][k]

    # --- a door the owner accepted must stay the door they accepted -------------------------------
    def _door_print(self, ip: str) -> dict:
        """What makes a machine reachable from the internet, from the current record, as a small
        JSON-able summary: its tunnel routes, what each name they serve answers from outside, its
        open ports where the internet was scanned (the public host, a site's router), its port
        forwards on a router. A part that could not be read today is left out: unknown, not
        changed."""
        f = (self.rec.get("facts") or {}).get(ip) or {}
        out = self.rec.get("outside") or {}
        pr: dict = {}
        text = f.get("text") if f.get("ok") else None
        routes = sorted({m.group(0).strip() for m in ROUTE.finditer(text or "")})
        # a tunnel that runs but whose routes could not be read today (its metrics port did not
        # answer) is unknown — not "every route removed"; no tunnel at all is no routes
        if text is not None and (routes or "== cloudflare tunnel" not in text):
            pr["routes"] = routes
            by = {n.get("name"): n for n in out.get("public_names") or [] if isinstance(n, dict)}
            names = {}
            for h in tunnel_hostnames({ip: f})[:TUNNEL_NAMES_MAX]:
                n = by.get(h) or {}
                # Cloudflare's own 5xx (the tunnel restarting, an outage) says nothing about the door
                answered = isinstance(n.get("https"), int) and n["https"] < 500
                names[h] = {"https": n["https"] if answered else None,
                            "access_login": bool(n.get("access_login")) if answered else None}
            pr["names"] = names
        if text is not None:
            if "/ip firewall nat print detail" in text:
                pr["forwards"] = nat_forwards(text)
        scan = out.get("vps") if (out.get("vps") or {}).get("ip") == ip else \
            next((x for x in out.get("sites") or [] if isinstance(x, dict) and x.get("ip") == ip), None)
        if isinstance(scan, dict) and isinstance(scan.get("open"), list):
            pr["open"] = sorted(p["port"] if isinstance(p, dict) else p for p in scan["open"])
        return pr

    @staticmethod
    def _door_changes(old: dict, new: dict) -> list:
        """What made the door WIDER between two prints, in plain words — only in what both could
        see. A door that got narrower (a route removed, Access put in front, a port closed) is not
        news and does not undo what the owner accepted: the print just follows it (_door_merge)."""
        out, told = [], set()
        if "routes" in old and "routes" in new:
            a = {r[:3]: r[3] for r in map(_route_parts, old["routes"])}
            b = {r[:3]: r[3] for r in map(_route_parts, new["routes"])}
            out += [f"a tunnel route was added: {_route_words(*k)}" for k in b if k not in a]
            for k in a:
                if k in b and a[k] and not b[k]:
                    told.add(k[0])
                    out.append(f"Cloudflare Access is no longer in front of {k[0]}")
        for n, nv in (new.get("names") or {}).items():
            ov = (old.get("names") or {}).get(n) or {}
            if n not in told and ov.get("access_login") is True and nv.get("access_login") is False:
                out.append(f"Cloudflare Access is no longer in front of {n}")
            o, w = ov.get("https"), nv.get("https")
            if None not in (o, w) and 200 <= w < 300 and not 200 <= o < 300:
                out.append(f"{n} now answers {w}, it answered {o}")
        if "open" in old and "open" in new:
            out += [f"port {p} is now open from the internet" for p in sorted(set(new["open"]) - set(old["open"]))]
        if "forwards" in old and "forwards" in new:
            out += [f"a port forward was added: {_forward_words(x)}" for x in new["forwards"] if x not in old["forwards"]]
        return out

    @staticmethod
    def _door_merge(old: dict, new: dict) -> dict:
        """The print to keep when nothing changed: today's, with what today could not see kept as
        it was."""
        merged = {**old, **{k: v for k, v in new.items() if k != "names"}}
        if "names" in new:
            names = dict((old.get("names") or {}))
            for n, nv in new["names"].items():
                ov = names.get(n) or {}
                names[n] = {k: nv[k] if nv.get(k) is not None else ov.get(k) for k in ("https", "access_login")}
            merged["names"] = names
        return merged

    def _lapse_changed_doors(self):
        """A dismissal covers one machine + one check, so it would also cover a NEW route on the
        same machine, or Access taken off another name. For internet_exposed and
        management_exposed it is tied to the door it was made for: when the print of that door
        changes, the dismissal lapses and the owner is told — once, all of them in one message.
        One made before the print existed just gets its print now. Nothing changed: nothing said."""
        lapsed = []
        for key, d in list(self.rec["dismissed"].items()):
            m = KEY.match(key)
            if not m or m.group(2) not in self.DOOR_CHECKS:
                continue
            ip, cur = m.group(1), self._door_print(m.group(1))
            old = d.get("print")
            changed = self._door_changes(old, cur) if isinstance(old, dict) else []
            if not changed:
                d["print"] = self._door_merge(old, cur) if isinstance(old, dict) else cur
                continue
            del self.rec["dismissed"][key]
            f = next((x for x in self.rec["findings"] if x["key"] == key), None)
            lapsed.append({"ts": time.time(), "key": key,
                           "name": (self.rec["facts"].get(ip) or {}).get("name") or self._name(ip),
                           "title": (f or {}).get("title") or CHECKS[m.group(2)], "changed": changed[:10]})
        if not lapsed:
            return
        self.rec["lapsed"] = (self.rec.get("lapsed") or []) + lapsed
        self.rec["lapsed"] = self.rec["lapsed"][-20:]
        # this message IS the news about these doors: _announce must not page them again today
        self.rec["announced"] += [it["key"] for it in lapsed if it["key"] not in self.rec["announced"]]
        crit = any(f["key"] == it["key"] and f["severity"] == "critical"
                   for it in lapsed for f in self.rec["findings"])
        blocks = [("🔴" if crit else "🟡") + " <b>Security review</b> — a door you accepted got wider:"]
        # one block a machine: two accepted checks on it (internet_exposed and management_exposed)
        # lapse on the same change, and the change is said once
        machines = {}
        for it in lapsed:
            ip = KEY.match(it["key"]).group(1)
            m = machines.setdefault(ip, {"name": it["name"], "changed": []})
            m["changed"] += [c for c in it["changed"] if c not in m["changed"]]
        for ip, m in list(machines.items())[:5]:
            lines = [_html(scrub(c)) for c in m["changed"][:5]]
            if len(m["changed"]) > 5:
                lines.append(f"and {plural(len(m['changed']) - 5, 'more change')}")
            blocks.append(f"{blabel(m['name'], ip)}\n" + "\n".join(lines))
        if len(machines) > 5:
            blocks.append(f"and {plural(len(machines) - 5, 'more machine')}")
        blocks.append("<i>It is not accepted any more; the next review judges it again.</i>")
        self.a._emit_telegram("critical" if crit else "digest", "\n\n".join(blocks), event={"category": "security"})

    def paging(self, now: Optional[float] = None) -> bool:
        """The trial: until `page_from` the findings stay on the dashboard and the weekly review.
        Not a date: it pages — a typing mistake must not silence it for good."""
        return (now or time.time()) >= (self._pages_since() or 0)

    def _pages_since(self) -> Optional[float]:
        try:
            return time.mktime(time.strptime(self.page_from, "%Y-%m-%d"))
        except ValueError:
            return None

    async def _announce(self):
        new = [f for f in self.rec["findings"] if f["severity"] == "critical"
               and f["key"] not in self.rec["dismissed"] and f["key"] not in self.rec["announced"]]
        # a key that went away is forgotten, so it pages again if it comes back
        keys = {f["key"] for f in self.rec["findings"]}
        self.rec["announced"] = [k for k in self.rec["announced"] if k in keys]
        if not new or not self.paging():
            return
        # a finding with the owl's fix is a block of its own (name line, the fact, "→ fix");
        # one without stays a one-line "• " item
        blocks = ["🔴 <b>Security review</b> " + time.strftime("%H:%M") + " — new and critical:"]
        for f in new[:5]:
            if f.get("fix"):
                blocks.append(f"{blabel(f['name'], f['ip'])}\n{_html(f['title'])}\n→ {_html(f['fix'])}")
            elif blocks[-1].startswith("• "):
                blocks[-1] += f"\n• {blabel(f['name'], f['ip'])}: {_html(f['title'])}"
            else:
                blocks.append(f"• {blabel(f['name'], f['ip'])}: {_html(f['title'])}")
        if len(new) > 5:
            blocks.append(f"and {len(new) - 5} more, on the Security tab")
        blocks.append("<i>The owl's review of this morning's facts — the Security tab has the evidence.</i>")
        self.a._emit_telegram("critical", "\n\n".join(blocks), event={"category": "security"})
        self.rec["announced"] += [f["key"] for f in new]

    # --- reading ------------------------------------------------------------------------------
    def view(self) -> dict:
        # the print of a door (_door_print) is for the review's own comparison: not shown
        d = {k: {a: b for a, b in v.items() if a != "print"} for k, v in self.rec["dismissed"].items()}
        return {"enabled": self.enabled, "running": self.running, "last": self.rec.get("last_done"),
                "reviewed": self.rec.get("reviewed"), "summary": self.rec.get("summary") or "",
                "error": self.rec.get("error") or "", "cut": self.rec.get("cut") or [], "paging": self.paging(),
                "page_from": self.page_from,
                "findings": [{**f, **({"dismissed": d[f["key"]]} if f["key"] in d else {})}
                             for f in self.rec["findings"]],
                "machines": [{"ip": ip, "name": f["name"], "ok": f.get("ok"),
                              "error": f.get("error")} for ip, f in self.rec["facts"].items()],
                "outside": self.rec.get("outside") or {},
                "lapsed": self.rec.get("lapsed") or []}

    def weekly_lines(self) -> list:
        if not self.enabled or not self.rec.get("reviewed"):
            return []
        fs = [f for f in self.rec["findings"] if f["key"] not in self.rec["dismissed"]]
        if not fs:
            return ["🔎 Security review: nothing exposed that the owl could find."]
        worst = fs[0]      # plain text: the weekly review escapes its lines itself
        return [f"🔎 Security review: {plural(len(fs), 'finding')}, the worst {worst['severity']}:",
                f"• {label(worst['name'], worst['ip'])}: {worst['title']}"]
