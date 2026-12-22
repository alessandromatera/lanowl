"""The packages inside the containers: what npm and pip installed, against OSV.dev.

The morning check (updates.py, after containers.py) reads, in every running container whose image is
a Node.js or a Python one (its `NODE_VERSION` / `PYTHON_VERSION`, or a command that starts with
node / python: containers.runtime_of), what is installed, by one fixed read-only script run with `docker exec`:

  - npm: npm's own record of the installed tree (`node_modules/.package-lock.json`), else
    `package-lock.json`, else each `package.json` under `node_modules` (a global install, such as
    Node-RED's own); npm is not run, nothing is written, the container makes no network call;
  - pip: each installed package's own record (`*.dist-info/METADATA`) in site-packages;
  - Node-RED: its port and HTTP root (three keys of settings.js, read as text, never run), which
    module has which node types, and of its flows only each node's id, type, tab, wires and links,
    and an `http in` node's path and method — never function code, credentials or other settings.

What leaves the network: a package's name and version, to OSV.dev (in batches), and the advisories'
ids, to read them; the name of a module, to the npm registry, to see what its newest version asks
for. Only packages from the public registries: one installed from a file, a folder, a git URL or
another registry is never sent (its name may say whose it is). Never an address, a host, a
container name, a folder or anything of a flow.

Which of them the internet can reach is worked out from the security review's last reading
(exposure.py): each tunnel route, the nginx behind it and where its locations send what; a
Node-RED `http in` whose path a route leads to is internet-facing, and so is every module whose
nodes a message from it reaches (wires, link nodes, subflows). What cannot be decided (an nginx
regex location, a route with a path pattern, a port nothing claims) is said as that, and handed to
the review.

What is said (updates.py): a CRITICAL advisory that has a fixed version, in a package an
internet-facing flow uses, is a message of its own, once. The rest is on the container's row of
the dashboard and counted in the weekly review. The first audit says it all in one summary.
lanowl changes no package: a palette update can change how the flows behave.
"""
from __future__ import annotations

import asyncio
import base64
import ipaddress
import json
import logging
import re
import urllib.parse
from typing import Optional

from . import containers as ct, netfacts as nf
from .model import parse_json

log = logging.getLogger("lanowl.apppkgs")

# --- reading the containers --------------------------------------------------------------------------------
READ_JS = r"""
'use strict';
// lanowl reads what npm installed in this container. It only reads files: nothing is written, nothing
// goes on the network, npm is not run. What it prints, one JSON value a line:
//   P=  a project (a folder with package.json and node_modules): its own name, version, dependencies
//   K=  an installed package: [project, path, name, version, from the public registry 1/0/2 unknown,
//       {dependency: range}] — from npm's record of the installed tree (node_modules/.package-lock.json),
//       else package-lock.json, else each package.json under node_modules
//   N=  a Node-RED user folder: its port and HTTP root (three keys of settings.js, read as text,
//       never run), which module has which node types (.config.nodes.json)
//   F=  a node of its flows: [id, type, tab, wires, links, disabled, url, method] — nothing else of
//       a node is read (no function code, no credentials, no other settings)
//   L=  the ports this container's processes listen on
const fs = require('fs');
const R = process.argv[2] || '';          // a folder standing for / (lanowl's tests); "" in a container
const MAXPKG = 8000, MAXPROJ = 12, MAXNODES = 30000, MAXFILE = 64 * 1024 * 1024;
const out = (k, v) => process.stdout.write(k + '=' + JSON.stringify(v) + '\n');
const S = (v, n) => (typeof v === 'string' ? v.slice(0, n) : '');
function st(p) { try { return fs.statSync(R + p); } catch (e) { return null; } }
function isDir(p) { const s = st(p); return !!s && s.isDirectory(); }
function isFile(p) { const s = st(p); return !!s && s.isFile(); }
function ls(p) { try { return fs.readdirSync(R + p).sort(); } catch (e) { return []; } }
function text(p) { const s = st(p); if (!s || !s.isFile() || s.size > MAXFILE) return null; try { return fs.readFileSync(R + p, 'utf8'); } catch (e) { return null; } }
function json(p) { const t = text(p); if (t === null) return null; try { return JSON.parse(t); } catch (e) { return null; } }
function deps(o) {
  const d = {};
  for (const k of ['dependencies', 'optionalDependencies', 'peerDependencies']) {
    const x = o && o[k];
    if (!x || typeof x !== 'object' || Array.isArray(x)) continue;
    for (const n of Object.keys(x).slice(0, 500)) if (typeof x[n] === 'string' && !(n in d)) d[n.slice(0, 214)] = x[n].slice(0, 200);
  }
  return d;
}
const REG = /^https:\/\/registry\.(npmjs\.org|yarnpkg\.com)\//;
const TOOLS = ['npm', 'corepack', 'yarn', 'pnpm', 'npx'];

// --- the projects -------------------------------------------------------------------------------
const cands = [], seen = new Set();
const add = (p, g) => { if (p && !seen.has(p)) { seen.add(p); cands.push([p.replace(/\/+$/, '') || '/', g]); } };
for (const g of ['/usr/local/lib/node_modules', '/usr/lib/node_modules', '/opt/node_modules']) {
  for (const n of ls(g)) {
    if (TOOLS.includes(n) || n.startsWith('.')) continue;
    if (n.startsWith('@')) { for (const m of ls(g + '/' + n)) add(g + '/' + n + '/' + m, true); } else add(g + '/' + n, true);
  }
}
for (const d of ['/usr/src/node-red', '/data', '/app', '/usr/src/app', '/usr/app', '/srv', '/opt', '/usr/src', '/home', '/root']) {
  add(d, false);
  for (const n of ls(d)) {
    if (n === 'node_modules') continue;
    add(d + '/' + n, false);
    if (d === '/home' || d === '/srv' || d === '/opt') for (const m of ls(d + '/' + n)) if (m !== 'node_modules') add(d + '/' + n + '/' + m, false);
  }
}
for (const pid of ls('/proc')) {
  if (!/^\d+$/.test(pid) || +pid === process.pid) continue;
  try { add(fs.readlinkSync('/proc/' + pid + '/cwd'), false); } catch (e) { }
}
const projects = cands.filter(([p, g]) => isFile(p + '/package.json') && isDir(p + '/node_modules')
  && (g || !p.includes('/node_modules/'))).slice(0, MAXPROJ);
const nrDirs = cands.map(c => c[0]).filter(p => isFile(p + '/.config.nodes.json')).slice(0, 4);

let total = 0;
projects.forEach(([root, g], i) => {
  const pj = json(root + '/package.json') || {};
  let src = '', cut = false, n = 0;
  const emit = (path, name, ver, reg, dd) => {
    if (total >= MAXPKG) { cut = true; return; }
    total++; n++;
    out('K', [i, S(path, 600), S(name, 214), S(ver, 64), reg, dd]);
  };
  const hidden = json(root + '/node_modules/.package-lock.json');
  const lock = hidden ? null : json(root + '/package-lock.json');
  const pk = (hidden && hidden.packages) || (lock && lock.lockfileVersion >= 2 && lock.packages) || null;
  if (pk && typeof pk === 'object') {
    src = hidden ? 'hidden' : 'lock';
    for (const path of Object.keys(pk)) {
      const e = pk[path];
      if (!path || !e || typeof e !== 'object' || e.dev || !path.startsWith('node_modules/')) continue;
      if (!hidden && !isFile(root + '/' + path + '/package.json')) continue;      // in the lock, not installed
      const name = typeof e.name === 'string' ? e.name : path.slice(path.lastIndexOf('node_modules/') + 13);
      const reg = e.link ? 0 : typeof e.resolved === 'string' ? (REG.test(e.resolved) ? 1 : 0) : 2;
      emit(path, name, e.version, reg, deps(e));
    }
  } else {
    src = 'walk';
    const walk = (rel, depth) => {
      if (depth > 12) return;
      for (const n1 of ls(root + '/' + rel)) {
        if (n1.startsWith('.')) continue;
        const names = n1.startsWith('@') ? ls(root + '/' + rel + '/' + n1).map(m => n1 + '/' + m) : [n1];
        for (const nm of names) {
          const path = rel + '/' + nm;
          const p = json(root + '/' + path + '/package.json');
          if (!p) continue;
          const reg = typeof p._resolved === 'string' ? (REG.test(p._resolved) ? 1 : 0) : 2;
          emit(path, typeof p.name === 'string' ? p.name : nm, p.version, reg, deps(p));
          if (isDir(root + '/' + path + '/node_modules')) walk(path + '/node_modules', depth + 1);
        }
      }
    };
    walk('node_modules', 0);
  }
  out('P', {i: i, dir: S(root, 300), name: S(pj.name, 214), version: S(pj.version, 64), global: !!g,
            link: g && (() => { try { return fs.lstatSync(R + root).isSymbolicLink(); } catch (e) { return false; } })(), deps: deps(pj), src: src, n: n, cut: cut,
            from: typeof pj._resolved === 'string' ? (REG.test(pj._resolved) ? 1 : 0) : 2});
});

// --- Node-RED ------------------------------------------------------------------------------------
nrDirs.forEach(dir => {
  const keys = {};
  for (const line of (text(dir + '/settings.js') || '').split('\n')) {
    const m = /^\s*(uiPort|httpNodeRoot|flowFile)\s*:\s*(.*?)\s*,?\s*(\/\/.*)?$/.exec(line);
    if (m && !(m[1] in keys)) keys[m[1]] = m[2];
  }
  let port = null, psrc = 'default';
  const up = keys.uiPort;
  if (up !== undefined) {
    const env = /process\.env\.PORT/.test(up) && /^\d{1,5}$/.test(process.env.PORT || '') ? +process.env.PORT : null;
    const lit = /(\d{1,5})\s*$/.exec(up);
    if (env !== null) { port = env; psrc = 'PORT'; } else if (lit) { port = +lit[1]; psrc = 'uiPort'; } else psrc = 'unknown';
  } else if (/^\d{1,5}$/.test(process.env.PORT || '')) { port = +process.env.PORT; psrc = 'PORT'; } else port = 1880;
  let root = '/';
  const hr = keys.httpNodeRoot;
  if (hr !== undefined) { const m = /^(['"`])([^'"`]*)\1$/.exec(hr); root = m ? m[2] : hr === 'false' ? false : null; }
  let flow = '';
  const ff = keys.flowFile;
  if (ff !== undefined) { const m = /^(['"`])([^'"`/]*)\1$/.exec(ff); flow = m ? m[2] : ''; }
  if (!flow) {
    let host = ''; try { host = require('os').hostname(); } catch (e) { }
    flow = [`flows_${host}.json`, 'flows.json'].find(f => /^[A-Za-z0-9_.-]+$/.test(f) && isFile(dir + '/' + f)) || '';
  }
  const types = {};
  const cn = json(dir + '/.config.nodes.json') || {};
  for (const mod of Object.keys(cn).slice(0, 300)) {
    const t = [], ns = (cn[mod] && cn[mod].nodes) || {};
    for (const set of Object.keys(ns)) if (ns[set] && ns[set].enabled !== false && Array.isArray(ns[set].types)) for (const x of ns[set].types) if (typeof x === 'string' && t.length < 200) t.push(x.slice(0, 80));
    types[mod.slice(0, 214)] = t;
  }
  let nodes = 0, fcut = false;
  let fl = flow ? json(dir + '/' + flow) : null;
  if (fl && !Array.isArray(fl) && Array.isArray(fl.flows)) fl = fl.flows;
  const ids = v => (Array.isArray(v) ? v.filter(x => typeof x === 'string').slice(0, 200).map(x => x.slice(0, 40)) : []);
  out('N', {dir: S(dir, 300), project: projects.findIndex(p => p[0] === dir), port: port, port_src: psrc, root: root,
            flow: flow, read: Array.isArray(fl), types: types});
  if (Array.isArray(fl)) for (const nd of fl) {
    if (!nd || typeof nd !== 'object') continue;
    if (nodes >= MAXNODES) { fcut = true; break; }
    nodes++;
    const ty = S(nd.type, 80);
    let wires = Array.isArray(nd.wires) ? nd.wires.slice(0, 50).map(ids) : [];
    if (ty === 'subflow') wires = [[].concat(...(Array.isArray(nd.in) ? nd.in : []).map(x => (x && Array.isArray(x.wires) ? x.wires.map(w => w && w.id) : [])))].map(ids);
    out('F', [S(nd.id, 40), ty, S(nd.z, 40), wires, ids(nd.links), !!(nd.d || (ty === 'tab' && nd.disabled)),
              ty === 'http in' ? S(nd.url, 300) : '', ty === 'http in' ? S(nd.method, 10) : '']);
  }
  if (fcut) out('X', 'flows cut');
});

// --- the ports its processes listen on ------------------------------------------------------------
const ino = new Set();
let ok = true;
for (const pid of ls('/proc')) {
  if (!/^\d+$/.test(pid) || +pid === process.pid) continue;
  try { for (const fd of fs.readdirSync('/proc/' + pid + '/fd')) { const m = /^socket:\[(\d+)\]$/.exec(fs.readlinkSync('/proc/' + pid + '/fd/' + fd)); if (m) ino.add(m[1]); } }
  catch (e) { try { if (fs.readFileSync('/proc/' + pid + '/cmdline').length) ok = false; } catch (e2) { } }
}
const own = new Set(), all = new Set();
let net = false;
for (const f of ['/proc/net/tcp', '/proc/net/tcp6']) {
  let t = ''; try { t = fs.readFileSync(f, 'utf8'); net = true; } catch (e) { continue; }
  for (const l of t.split('\n').slice(1)) {
    const c = l.trim().split(/\s+/);
    if (c.length > 9 && c[3] === '0A') { const p = parseInt(c[1].split(':').pop(), 16); all.add(p); if (ino.has(c[9])) own.add(p); }
  }
}
out('L', {ok: ok && net, own: [...own].sort((a, b) => a - b).slice(0, 200), all: [...all].sort((a, b) => a - b).slice(0, 500)});
out('E', total);
"""
READ_PY = r"""
# lanowl reads what pip installed in this container: the name and version in each package's own
# record (*.dist-info/METADATA, *.egg-info/PKG-INFO) under the interpreter's site-packages and the
# usual virtual environments. Only reads files; pip is not run; nothing goes on the network. A
# package installed from a file, a folder or a URL (it has a direct_url.json) is marked as not from
# the public index. Then the ports this container's processes listen on.
import glob
import json
import os
import re
import sys

R = sys.argv[2] if len(sys.argv) > 2 else ""
MAXPKG = 8000


def out(k, v):
    sys.stdout.write(k + "=" + json.dumps(v) + "\n")


dirs = []
if not R:
    for p in sys.path:
        if p.endswith("site-packages") and os.path.isdir(p) and p not in dirs:
            dirs.append(p)
for pat in ("/usr/local/lib/python3*/site-packages", "/usr/lib/python3*/site-packages",
            "/opt/venv/lib/python3*/site-packages", "/opt/*/lib/python3*/site-packages",
            "/opt/*/.venv/lib/python3*/site-packages", "/venv/lib/python3*/site-packages",
            "/app/.venv/lib/python3*/site-packages", "/app/venv/lib/python3*/site-packages",
            "/usr/src/app/.venv/lib/python3*/site-packages", "/srv/*/.venv/lib/python3*/site-packages",
            "/home/*/.local/lib/python3*/site-packages", "/root/.local/lib/python3*/site-packages"):
    for d in sorted(glob.glob(R + pat)):
        d = d[len(R):]
        if d not in dirs:
            dirs.append(d)
total = 0
for i, d in enumerate(dirs[:12]):
    n = 0
    try:
        names = sorted(os.listdir(R + d))
    except OSError:
        names = []
    for di in names:
        if total >= MAXPKG:
            break
        if di.endswith(".dist-info"):
            meta = R + d + "/" + di + "/METADATA"
        elif di.endswith(".egg-info"):
            meta = R + d + "/" + di + ("/PKG-INFO" if os.path.isdir(R + d + "/" + di) else "")
        else:
            continue
        name = ver = ""
        try:
            with open(meta, encoding="utf-8", errors="replace") as f:
                for line in f:
                    if not line.strip():
                        break
                    m = re.match(r"(Name|Version):\s*(\S+)", line)
                    if m and m.group(1) == "Name" and not name:
                        name = m.group(2)
                    elif m and m.group(1) == "Version" and not ver:
                        ver = m.group(2)
        except OSError:
            continue
        if not name or not ver:
            continue
        reg = 0 if os.path.exists(R + d + "/" + di + "/direct_url.json") else 1
        total += 1
        n += 1
        out("K", [i, di[:300], name[:214], ver[:64], reg, {}])
    out("P", {"i": i, "dir": d[:300], "name": "", "version": "", "global": False, "link": False,
              "deps": {}, "src": "site", "n": n, "cut": total >= MAXPKG, "kind": "pip"})

ino, ok = set(), True
for pid in (os.listdir("/proc") if os.path.isdir("/proc") else []):
    if not pid.isdigit() or int(pid) == os.getpid():
        continue
    try:
        for fd in os.listdir("/proc/" + pid + "/fd"):
            m = re.match(r"socket:\[(\d+)\]$", os.readlink("/proc/" + pid + "/fd/" + fd))
            if m:
                ino.add(m.group(1))
    except OSError:
        try:
            with open("/proc/" + pid + "/cmdline", "rb") as f:
                if f.read():
                    ok = False
        except OSError:
            pass
own, allp, net = set(), set(), False
for fn in ("/proc/net/tcp", "/proc/net/tcp6"):
    try:
        with open(fn) as f:
            rows = f.read().splitlines()[1:]
        net = True
    except OSError:
        continue
    for l in rows:
        c = l.split()
        if len(c) > 9 and c[3] == "0A":
            p = int(c[1].split(":")[-1], 16)
            allp.add(p)
            if c[9] in ino:
                own.add(p)
out("L", {"ok": ok and net, "own": sorted(own)[:200], "all": sorted(allp)[:500]})
out("E", total)
"""
_JS64 = base64.b64encode(READ_JS.encode()).decode()
_PY64 = base64.b64encode(READ_PY.encode()).decode()
OUT_CAP = 6_000_000                 # bytes of one container's answer
MAX_PKGS = 8000                     # a container's packages, read
MAX_PROJECTS = 12
MAX_NODES = 20000                   # a Node-RED's flow nodes, read
MAX_HTTP_IN = 100                   # its `http in` nodes followed
MAX_DOORS = 50                      # ways in to one Node-RED followed
_HEXID = re.compile(r"[0-9a-f]{12,64}")
_NONCE = re.compile(r"[0-9a-f]{16}")
_NPM_NAME = re.compile(r"(?:@[a-z0-9][a-z0-9._~-]*/)?[A-Za-z0-9][A-Za-z0-9._~-]*")
METHODS = ("get", "post", "put", "delete", "patch", "head", "options", "all")


def read_command(targets: list, nonce: str) -> str:
    """The one command that reads every target container: [(container id, runtime)], ids in hex
    (anything else is left out — no name ever goes into the shell). The scripts travel as base64
    arguments, the same text every day. Each container's answer starts with a header carrying
    `nonce`, printed by the machine's shell, never by the container: one container cannot pass
    its output off as another's."""
    if not _NONCE.fullmatch(nonce or ""):
        raise ValueError("bad nonce")
    parts = ["export LC_ALL=C", "command -v docker >/dev/null 2>&1 || exit 0",
             "T=''", "command -v timeout >/dev/null 2>&1 && T='timeout 90'",
             f"N='{_JS64}'", f"Y='{_PY64}'",
             """J='eval(Buffer.from(process.argv[1],"base64").toString("utf8"))'""",
             "Q='import base64,sys;exec(base64.b64decode(sys.argv[1]))'"]
    for cid, rt in targets:
        if not isinstance(cid, str) or not _HEXID.fullmatch(cid):
            continue
        if rt == "node":
            parts.append(f'echo; echo "== CT {nonce} {cid} node"; $T docker exec {cid} node -e "$J" "$N" 2>&1 '
                         f'| head -c {OUT_CAP}')
        elif rt == "python":
            parts.append(f'echo; echo "== CT {nonce} {cid} python"; {{ $T docker exec {cid} python3 -I -c "$Q" "$Y" '
                         f'2>/dev/null || $T docker exec {cid} python -I -c "$Q" "$Y"; }} 2>&1 | head -c {OUT_CAP}')
    return "; ".join(parts)


_clean = ct._text                   # free text off a container: one line, nothing invisible, cut


def _path(v) -> str:
    """An HTTP path off a container: printable ASCII only, no space."""
    return re.sub(r"[^\x21-\x7e]", "", v)[:300] if isinstance(v, str) else ""


def _ids(v) -> list:
    return [x[:40] for x in v if isinstance(x, str)][:200] if isinstance(v, list) else []


def _deps(v) -> dict:
    """{dependency: range}: only names of npm's form (a module's name is shown and may be asked
    for); the range is kept to compare, never shown or sent."""
    return {k: _clean(r, 200) for k, r in list(v.items())[:500]
            if isinstance(k, str) and len(k) <= 214 and _NPM_NAME.fullmatch(k) and isinstance(r, str)} \
        if isinstance(v, dict) else {}


def parse_read(out: str, nonce: str) -> dict:
    """read_command's answer -> {container id: {runtime, projects, pkgs, nr, ports, done, said}}.
    Read defensively: a container prints what it likes, and none of it is trusted — only the
    machine's own headers (with this run's nonce) start a container's answer; a line that is not
    one of the reader's, or not readable, is skipped; free text is made one plain line."""
    res: dict = {}
    cur = None
    head = f"== CT {nonce} "
    for line in (out or "").split("\n"):
        if line.startswith("== CT "):
            w = line.split()
            if line.startswith(head) and len(w) == 5 and _HEXID.fullmatch(w[3]) and w[4] in ("node", "python"):
                cur = res[w[3]] = {"runtime": w[4], "projects": [], "pkgs": [], "nr": [], "ports": None,
                                   "done": False, "said": [], "cut": False}
                continue
        if cur is None or len(line) > ct.MAX_LINE:
            continue
        k, sep, v = line.partition("=")
        if not sep or k not in ("P", "K", "N", "F", "L", "E", "X"):
            if line.strip() and len(cur["said"]) < 3:
                cur["said"].append(_clean(line, 160))
            continue
        try:
            j = json.loads(v)
        except (ValueError, RecursionError):
            continue
        if k == "K" and isinstance(j, list) and len(j) == 6 and isinstance(j[0], int) and len(cur["pkgs"]) < MAX_PKGS:
            if all(isinstance(x, str) for x in j[1:4]) and j[4] in (0, 1, 2):
                cur["pkgs"].append({"p": j[0], "path": j[1][:600], "name": j[2][:214], "version": j[3][:64],
                                    "reg": j[4], "deps": _deps(j[5])})
        elif k == "P" and isinstance(j, dict) and isinstance(j.get("i"), int) and len(cur["projects"]) < MAX_PROJECTS:
            name = j.get("name") if isinstance(j.get("name"), str) and _NPM_NAME.fullmatch(j["name"]) else ""
            cur["projects"].append({"i": j["i"], "dir": _clean(j.get("dir"), 300), "name": name[:214],
                                    "version": _clean(j.get("version"), 64), "global": j.get("global") is True,
                                    "link": j.get("link") is True, "deps": _deps(j.get("deps")),
                                    "src": _clean(j.get("src"), 10), "n": j["n"] if isinstance(j.get("n"), int) else 0,
                                    "cut": j.get("cut") is True, "kind": "pip" if j.get("kind") == "pip" else "npm",
                                    "from": j["from"] if j.get("from") in (0, 1, 2) else 2})
        elif k == "N" and isinstance(j, dict) and len(cur["nr"]) < 4:
            port = j.get("port")
            root = j.get("root")
            types = j.get("types") if isinstance(j.get("types"), dict) else {}
            cur["nr"].append({"dir": _clean(j.get("dir"), 300),
                              "project": j["project"] if isinstance(j.get("project"), int) else -1,
                              "port": port if isinstance(port, int) and 0 < port < 65536 else None,
                              "port_src": _clean(j.get("port_src"), 10),
                              "root": _path(root)[:200] if isinstance(root, str) else (False if root is False else None),
                              "flow": _clean(j.get("flow"), 120), "read": j.get("read") is True,
                              "types": {m: [_clean(x, 80) for x in ts if isinstance(x, str)][:200]
                                        for m, ts in list(types.items())[:300]
                                        if isinstance(m, str) and len(m) <= 214 and _NPM_NAME.fullmatch(m)
                                        and isinstance(ts, list)},
                              "nodes": [], "cut": False})
        elif k == "F" and isinstance(j, list) and len(j) == 8 and cur["nr"]:
            nodes = cur["nr"][-1]["nodes"]
            if len(nodes) >= MAX_NODES:
                cur["nr"][-1]["cut"] = True
            elif isinstance(j[0], str) and isinstance(j[1], str):
                m = j[7].lower() if isinstance(j[7], str) else ""
                nodes.append({"id": j[0][:40], "type": _clean(j[1], 80), "z": j[2][:40] if isinstance(j[2], str) else "",
                              "wires": [_ids(w) for w in j[3][:50]] if isinstance(j[3], list) else [],
                              "links": _ids(j[4]), "d": j[5] is True, "url": _path(j[6]),
                              "method": m if m in METHODS else ""})
        elif k == "L" and isinstance(j, dict):
            cur["ports"] = {"ok": j.get("ok") is True,
                            "own": [p for p in j.get("own") or [] if isinstance(p, int)][:200],
                            "all": [p for p in j.get("all") or [] if isinstance(p, int)][:500]}
        elif k == "E":
            cur["done"] = True
        elif k == "X":
            cur["cut"] = True
            if cur["nr"]:
                cur["nr"][-1]["cut"] = True
    return res


# --- versions and ranges ----------------------------------------------------------------------------
_SV = re.compile(r"v?(\d{1,9})\.(\d{1,9})\.(\d{1,9})(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?")
_REL = (1,)


def _prekey(pre: Optional[str]) -> tuple:
    if not pre:
        return _REL
    return (0,) + tuple((0, int(x), "") if x.isdigit() else (1, 0, x) for x in pre.split("."))


def skey(v) -> Optional[tuple]:
    """A semantic version's sort key (npm's order: a pre-release before its release), else None."""
    m = _SV.fullmatch(str(v or "").strip())
    if not m:
        return None
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)), _prekey(m.group(4)))


_PEP = re.compile(r"v?(\d+(?:\.\d+)*)(?:[._-]?(a|b|c|rc|alpha|beta|pre|preview)[._-]?(\d*))?"
                  r"(?:(?:[._-]?(post|rev|r)[._-]?(\d*))|-(\d+))?(?:[._-]?(dev)[._-]?(\d*))?(?:\+[a-z0-9._-]+)?")


def pkey(v) -> Optional[tuple]:
    """A Python version's sort key (PEP 440, the common forms), else None."""
    m = _PEP.fullmatch(str(v or "").strip().lower())
    if not m:
        return None
    rel = tuple(int(x) for x in m.group(1).split("."))[:8]
    rel = rel + (0,) * (8 - len(rel))
    rank = {"a": 0, "alpha": 0, "b": 1, "beta": 1, "c": 2, "rc": 2, "pre": 2, "preview": 2}
    post = m.group(5) or m.group(6)
    dev = m.group(7) is not None
    if m.group(2):
        pre = (0, rank[m.group(2)], int(m.group(3) or 0))
    elif dev and not (m.group(4) or m.group(6)):
        pre = (-1, 0, 0)
    else:
        pre = (1, 0, 0)
    return rel + (pre, int(post or 0) if (m.group(4) or m.group(6)) else -1,
                  int(m.group(8) or 0) if dev else 1 << 30)


def vkey(eco: str, v) -> Optional[tuple]:
    return skey(v) if eco == "npm" else pkey(v)


_PART = re.compile(r"v?=?\s*(\d+|[xX*])(?:\.(\d+|[xX*]))?(?:\.(\d+|[xX*]))?(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?")
_ANY = []                           # a comparator set that takes every version
_NONE = [("<", (0, 0, 0, (0, (0, 0, ""))), None)]


def _partial(s: str) -> Optional[tuple]:
    s = s.strip()
    if s in ("", "*", "x", "X"):
        return (None, None, None, None)
    m = _PART.fullmatch(s)
    if not m:
        return None
    nums = [None if g is None or g in "xX*" else int(g) for g in m.groups()[:3]]
    for i in range(1, 3):                       # 1.x.3 is 1.x
        if nums[i - 1] is None:
            nums[i] = None
    return nums[0], nums[1], nums[2], m.group(4) if nums[2] is not None else None


def _k(a: int, b: int, c: int, pre=None) -> tuple:
    return (a, b, c, _prekey(pre) if pre != "0" else (0, (0, 0, "")))


def _comparators(tok: str) -> Optional[list]:
    """One comparator of a range (`^1.2.3`, `~1.2`, `>=1.2.0`, `1.x`) as [(op, key, pre)], where
    pre is (major, minor, patch) when the version written had a pre-release; None when unreadable."""
    m = re.fullmatch(r"(\^|~>?|>=|<=|>|<|=)?\s*(.*)", tok.strip())
    op, p = m.group(1) or "", _partial(m.group(2))
    if p is None:
        return None
    M, n, P, pre = p
    tag = (M, n, P) if pre else None
    if op in ("", "="):
        if M is None:
            return _ANY
        if n is None:
            return [(">=", _k(M, 0, 0), None), ("<", _k(M + 1, 0, 0, "0"), None)]
        if P is None:
            return [(">=", _k(M, n, 0), None), ("<", _k(M, n + 1, 0, "0"), None)]
        return [("=", _k(M, n, P, pre), tag)]
    if op == "^":
        if M is None:
            return _ANY
        if n is None:
            return [(">=", _k(M, 0, 0), None), ("<", _k(M + 1, 0, 0, "0"), None)]
        if P is None:
            hi = _k(M + 1, 0, 0, "0") if M else _k(0, n + 1, 0, "0")
            return [(">=", _k(M, n, 0), None), ("<", hi, None)]
        hi = _k(M + 1, 0, 0, "0") if M else _k(0, n + 1, 0, "0") if n else _k(0, 0, P + 1, "0")
        return [(">=", _k(M, n, P, pre), tag), ("<", hi, None)]
    if op.startswith("~"):
        if M is None:
            return _ANY
        if n is None:
            return [(">=", _k(M, 0, 0), None), ("<", _k(M + 1, 0, 0, "0"), None)]
        return [(">=", _k(M, n, P or 0, pre), tag), ("<", _k(M, n + 1, 0, "0"), None)]
    if op == ">":
        if M is None:
            return _NONE
        if n is None:
            return [(">=", _k(M + 1, 0, 0), None)]
        if P is None:
            return [(">=", _k(M, n + 1, 0), None)]
        return [(">", _k(M, n, P, pre), tag)]
    if op == ">=":
        return _ANY if M is None else [(">=", _k(M, n or 0, P or 0, pre), tag)]
    if op == "<":
        if M is None:
            return _NONE
        return [("<", _k(M, n or 0, P or 0, pre if P is not None else "0"), tag)]
    if op == "<=":
        if M is None:
            return _ANY
        if n is None:
            return [("<", _k(M + 1, 0, 0, "0"), None)]
        if P is None:
            return [("<", _k(M, n + 1, 0, "0"), None)]
        return [("<=", _k(M, n, P, pre), tag)]
    return None


def _range_sets(rng: str) -> Optional[list]:
    """An npm range as comparator sets (one of them must hold), or None when it is not a range of
    versions (a URL, a file, git, a tag such as `latest`)."""
    r = (rng or "").strip()
    a = re.fullmatch(r"npm:(?:@[^@/\s]+/)?[^@\s]+(?:@(.*))?", r)
    if a:
        r = (a.group(1) or "").strip()
    if re.search(r"://|^(file|git|github|gitlab|bitbucket|link|workspace|portal|patch|http)[:+]", r) \
            or re.fullmatch(r"[\w.-]+/[\w.-]+(#.*)?", r) or re.fullmatch(r"[A-Za-z][\w.-]*", r):
        return None
    sets = []
    for alt in r.split("||"):
        alt = alt.strip()
        h = re.fullmatch(r"(\S+)\s+-\s+(\S+)", alt)
        if h:
            lo, hi = _partial(h.group(1)), _partial(h.group(2))
            if lo is None or hi is None:
                return None
            cs = [] if lo[0] is None else [(">=", _k(lo[0], lo[1] or 0, lo[2] or 0, lo[3]),
                                            (lo[0], lo[1], lo[2]) if lo[3] else None)]
            if hi[0] is not None:
                cs += ([("<=", _k(hi[0], hi[1], hi[2], hi[3]), (hi[0], hi[1], hi[2]) if hi[3] else None)]
                       if hi[2] is not None else [("<", _k(hi[0], hi[1] + 1, 0, "0"), None)]
                       if hi[1] is not None else [("<", _k(hi[0] + 1, 0, 0, "0"), None)])
            sets.append(cs)
            continue
        toks = re.findall(r"(?:\^|~>?|>=|<=|>|<|=)?\s*[^\s<>=^~]+|(?:\^|~>?|>=|<=|>|<|=)$", alt)
        cs = []
        for t in toks or [""]:
            c = _comparators(t)
            if c is None:
                return None
            cs += c
        sets.append(cs)
    return sets


def satisfies(version: str, rng: str) -> Optional[bool]:
    """Does an npm range take this version? None when either cannot be read."""
    v = skey(version)
    sets = _range_sets(rng)
    if v is None or sets is None:
        return None
    for cs in sets:
        ok = True
        for op, k, _ in cs:
            if not (v >= k if op == ">=" else v > k if op == ">" else v < k if op == "<"
                    else v <= k if op == "<=" else v == k):
                ok = False
                break
        if ok and v[3] != _REL:               # a pre-release only where the range names one of its version
            ok = any(tag == v[:3] for _, _, tag in cs)
        if ok:
            return True
    return False


# --- one project's tree -----------------------------------------------------------------------------------
def _resolve(by_path: dict, frm: str, name: str) -> Optional[str]:
    """Where Node finds `name` required from the package at `frm` ("" the project itself): its own
    node_modules, then each one above."""
    base = frm
    while True:
        cand = f"{base}/node_modules/{name}" if base else f"node_modules/{name}"
        if cand in by_path:
            return cand
        if not base:
            return None
        i = base.rfind("/node_modules/")
        base = base[:i] if i >= 0 else ""


def tree(project: dict, pkgs: list) -> dict:
    """{parents: {path: [(parent path or "", range)]}, modules: {path: set of top-level modules},
    top: {module: path}} of one npm project. A global install (Node-RED's own) is one module: itself."""
    by_path = {p["path"]: p for p in pkgs}
    parents: dict = {}
    edges: dict = {}
    for p in pkgs:
        out = edges.setdefault(p["path"], [])
        for d, r in p["deps"].items():
            t = _resolve(by_path, p["path"], d)
            if t:
                out.append(t)
                parents.setdefault(t, []).append((p["path"], r))
    top = {}
    for d, r in project["deps"].items():
        t = _resolve(by_path, "", d)
        if t:
            top[d] = t
            parents.setdefault(t, []).append(("", r))
    modules: dict = {}
    if project["global"]:
        for p in pkgs:
            modules[p["path"]] = {project["name"]}
        return {"parents": parents, "modules": modules, "top": top}
    for mod, start in top.items():
        seen, todo = {start}, [start]
        while todo:
            x = todo.pop()
            modules.setdefault(x, set()).add(mod)
            for y in edges.get(x, ()):
                if y not in seen:
                    seen.add(y)
                    todo.append(y)
    return {"parents": parents, "modules": modules, "top": top}


_PY_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")


def sendable(kind: str, p: dict, parents: list) -> bool:
    """May this package's name and version go to OSV? From the public registry (npm's record says
    so), or — when nothing records where it came from — asked for by its dependents as a version
    range, never as a file, a folder or a URL; and a name and a version of the usual form."""
    if kind == "pip":
        return p["reg"] == 1 and bool(_PY_NAME.fullmatch(p["name"])) and len(p["name"]) <= 214 \
            and pkey(p["version"]) is not None
    if not _NPM_NAME.fullmatch(p["name"]) or len(p["name"]) > 214 or skey(p["version"]) is None:
        return False
    if p["reg"] == 1:
        return True
    if p["reg"] == 0:
        return False
    return bool(parents) and all(_range_sets(r) is not None for _, r in parents)


# --- OSV: what is affected, and what fixes it ---------------------------------------------------------------
OSV_BATCH = "https://api.osv.dev/v1/querybatch"
OSV_VULN = "https://api.osv.dev/v1/vulns/"
NPM_REG = "https://registry.npmjs.org/"
_VID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,79}")
BATCH = 1000
MAX_BATCHES = 40                    # requests of one run's batch, the pages of long answers included
MAX_VULN_READS = 300
MAX_MODULE_READS = 40


def _pyname(n: str) -> str:
    return re.sub(r"[-_.]+", "-", n).lower()


def compact_vuln(v: dict) -> Optional[dict]:
    """An OSV entry, kept small for the record: its advisory (id, level, score, summary), its ids,
    and the version events of each npm / PyPI package it names."""
    if not isinstance(v, dict) or not isinstance(v.get("id"), str):
        return None
    adv = ct.parse_advisories([v])
    if not adv:
        return None
    ev: dict = {}
    for a in (v.get("affected") or [])[:40]:
        pk = a.get("package") if isinstance(a, dict) else None
        if not isinstance(pk, dict) or pk.get("ecosystem") not in ("npm", "PyPI") or not isinstance(pk.get("name"), str):
            continue
        name = pk["name"] if pk["ecosystem"] == "npm" else _pyname(pk["name"])
        key = f"{pk['ecosystem']}|{name}"
        for r in a.get("ranges") or []:
            if not isinstance(r, dict) or r.get("type") not in ("SEMVER", "ECOSYSTEM"):
                continue
            es = [[k, str(e[k])[:64]] for e in r.get("events") or [] if isinstance(e, dict)
                  for k in ("introduced", "fixed", "last_affected") if k in e]
            if es and len(ev.setdefault(key, [])) < 20:
                ev[key].append(es[:40])
    ids = sorted({v["id"]} | {x for x in v.get("aliases") or [] if isinstance(x, str)})[:20]
    return {"m": str(v.get("modified") or "")[:40], "ids": ids, **adv[0], "ev": ev}


def fixed_for(cv: dict, eco: str, name: str, version: str) -> tuple:
    """(fixed version or "", affected?) of one installed version, by the entry's version events:
    the fix of the range it sits in; "" when that range has no fix (or only a last affected one)."""
    key = f"{eco}|{name if eco == 'npm' else _pyname(name)}"
    v = vkey(eco, version)
    if v is None:
        return "", False
    best, nofix, hit = None, False, False
    for es in (cv.get("ev") or {}).get(key) or []:
        intro = None
        for kind, ver in es:
            if kind == "introduced":
                intro = (0, 0, 0, (0, (0, 0, ""))) if ver == "0" and eco == "npm" else \
                    (0,) * 8 + ((-2, 0, 0), -1, 0) if ver == "0" else vkey(eco, ver)
                continue
            if intro is None:
                continue
            k = vkey(eco, ver)
            if k is not None and v >= intro and (v < k if kind == "fixed" else v <= k):
                hit = True
                if kind == "fixed" and (best is None or k > best[0]):
                    best = (k, ver)
                elif kind == "last_affected":
                    nofix = True
            intro = None
        if intro is not None and v >= intro:
            hit, nofix = True, True
    if nofix or best is None:
        return "", hit
    return best[1], True


def merge_advisories(entries: list) -> list:
    """[(compact entry, fix)] of one package -> one advisory per flaw (an entry under a GHSA and a
    CVE is one), worst first: {id, level, score, summary, fix}. A flaw's fix is the highest any of
    its entries names."""
    groups: list = []
    for cv, fix in entries:
        ids = set(cv.get("ids") or [])
        for g in groups:
            if g["ids"] & ids:
                g["ids"] |= ids
                if ct._LEVEL_RANK[cv["level"]] < ct._LEVEL_RANK[g["level"]]:
                    g["level"] = cv["level"]
                if (cv.get("score") or 0) > (g["score"] or 0):
                    g["score"] = cv["score"]
                if cv["id"].startswith("CVE-") and not g["id"].startswith("CVE-"):
                    g["id"] = cv["id"]
                g["summary"] = g["summary"] or cv.get("summary") or ""
                g["fixes"].append(fix)
                break
        else:
            groups.append({"ids": ids, "id": cv["id"], "level": cv["level"], "score": cv.get("score"),
                           "summary": cv.get("summary") or "", "fixes": [fix]})
    out = []
    for g in groups:
        fixes = [f for f in g["fixes"] if f]
        out.append({"id": g["id"], "level": g["level"], "score": g["score"], "summary": g["summary"],
                    "fixes": fixes})
    out.sort(key=lambda a: (ct._LEVEL_RANK[a["level"]], -(a["score"] or 0), a["id"]))
    return out


class AppLookups(ct.Lookups):
    """OSV's batch query, its entries, and the npm registry — each asked once a run."""

    async def batch(self, queries: list) -> Optional[list]:
        """[{name, ecosystem, version}] -> [[(id, modified)] for each], None if OSV did not answer. One
        whose pages did not all fit in MAX_BATCHES requests is None by itself: the others stand."""
        res: list = [[] for _ in queries]
        todo = [(i, "") for i in range(len(queries))]      # (which query, its next page's token)
        for _ in range(MAX_BATCHES):
            if not todo:
                return res
            chunk, todo = todo[:BATCH], todo[BATCH:]
            body = {"queries": [{"package": {"name": queries[i]["name"], "ecosystem": queries[i]["ecosystem"]},
                                 "version": queries[i]["version"], **({"page_token": tok} if tok else {})}
                                for i, tok in chunk]}
            st, _, data = await self._call("POST", OSV_BATCH, {"Content-Type": "application/json"}, ct.CAP,
                                           json.dumps(body).encode())
            if st != 200:
                return None
            try:
                j = parse_json(data)
            except ValueError:
                return None
            rs = j.get("results") if isinstance(j, dict) else None
            if not isinstance(rs, list) or len(rs) != len(chunk):
                return None
            for (i, _), r in zip(chunk, rs):
                r = r if isinstance(r, dict) else {}
                res[i] += [(x["id"], str(x.get("modified") or "")[:40]) for x in r.get("vulns") or []
                           if isinstance(x, dict) and isinstance(x.get("id"), str) and _VID.fullmatch(x["id"])]
                if isinstance(r.get("next_page_token"), str) and r["next_page_token"] and len(res[i]) < 200:
                    todo.append((i, r["next_page_token"]))
        for i, _ in todo:
            res[i] = None
        return res

    async def vuln(self, vid: str) -> Optional[dict]:
        if not _VID.fullmatch(vid or ""):
            return None
        return await self._once(("vuln", vid), lambda: self._get_json(OSV_VULN + urllib.parse.quote(vid, safe="")))

    async def module(self, name: str) -> Optional[dict]:
        """What a module's newest version on the npm registry is, and asks for: {version, deps}."""
        if not _NPM_NAME.fullmatch(name or "") or len(name) > 214:
            return None
        return await self._once(("npm", name), lambda: self._module(name))

    async def _module(self, name: str) -> Optional[dict]:
        j = await self._get_json(NPM_REG + urllib.parse.quote(name, safe="@") .replace("/", "%2f") + "/latest")
        if not isinstance(j, dict) or skey(j.get("version")) is None:
            return None
        return {"version": j["version"], "deps": _deps({**(j.get("optionalDependencies") or {}),
                                                         **(j.get("dependencies") or {})}
                                                        if isinstance(j.get("dependencies") or {}, dict)
                                                        and isinstance(j.get("optionalDependencies") or {}, dict) else {})}

    async def _get_json(self, url: str):
        st, _, data = await self._call("GET", url, {"Accept": "application/json"}, ct.CAP)
        if st != 200:
            return None
        try:
            return parse_json(data)
        except ValueError:
            return None


# --- where the internet comes in: the review's facts ------------------------------------------------------
ROUTE = nf.ROUTE
LOOPBACK = ("127.0.0.1", "localhost", "::1", "0.0.0.0", "::")


NGINX_DEPTH = 12                    # blocks nested deeper than this are not read


def _nginx(lines: list) -> dict:
    """The routing nginx -T printed (exposure.NGINX_ROUTING: one statement a line) -> {servers,
    upstreams}. A server: its ports, names, whether it is the default, its locations, a `return`
    of its own; a location: its modifier and path, where proxy_pass sends it, a return, its guards."""
    root: dict = {"kind": "", "args": [], "stmts": [], "kids": []}
    stack, deep = [root], 0             # deep: blocks opened past NGINX_DEPTH, skipped whole
    for raw in lines[:20000]:
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        if s == "}":
            if deep:
                deep -= 1
            elif len(stack) > 1:
                stack.pop()
            continue
        if s.endswith("{"):
            if deep or len(stack) > NGINX_DEPTH:
                deep += 1
                continue
            w = s[:-1].split()
            node = {"kind": w[0] if w else "", "args": w[1:], "stmts": [], "kids": []}
            stack[-1]["kids"].append(node)
            stack.append(node)
        elif not deep:
            w = s.rstrip(";").split()
            if w:
                stack[-1]["stmts"].append(w)

    def walk(n):
        todo = [n]
        while todo:
            x = todo.pop()
            yield x
            todo += reversed(x["kids"])
    ups = {}
    for n in walk(root):
        if n["kind"] == "upstream" and n["args"]:
            ups[n["args"][0]] = [s[1] for s in n["stmts"] if len(s) > 1 and s[0] == "server"][:8]

    def guards(n) -> list:
        g = []
        for s in n["stmts"]:
            if s[0] in ("auth_basic", "auth_request") and len(s) > 1 and s[1] != "off":
                g.append("a login (auth_basic)" if s[0] == "auth_basic" else "a check by another service (auth_request)")
            elif s[0] == "deny":
                g.append("address rules (allow/deny)")
        for k in n["kids"]:
            if k["kind"] == "if" and any(s[0] == "return" for s in k["stmts"]):
                g.append("a check of the request (if … return)")
        return sorted(set(g))

    def locs(n, out, inherited):
        todo = [(k, inherited) for k in reversed(n["kids"])]
        while todo and len(out) < 300:
            k, inh = todo.pop()
            if k["kind"] != "location" or not k["args"]:
                continue
            a = k["args"]
            mod, path = (a[0], a[1]) if len(a) > 1 and a[0] in ("=", "^~", "~", "~*") else ("", a[0])
            if path.startswith("@"):
                continue
            proxy = next((s[1] for s in k["stmts"] if s[0] == "proxy_pass" and len(s) > 1), None)
            ret = any(s[0] == "return" for s in k["stmts"])
            if_proxy = any(s[0] == "proxy_pass" for i in k["kids"] if i["kind"] == "if" for s in i["stmts"])
            g = sorted(set(inh + guards(k)))
            out.append({"mod": mod, "path": path, "proxy": proxy, "ret": ret, "if_proxy": if_proxy, "guards": g})
            todo += [(x, g) for x in reversed(k["kids"])]
    servers = []
    for n in walk(root):
        if n["kind"] != "server":
            continue
        ports, default = [], False
        for s in n["stmts"]:
            if s[0] == "listen" and len(s) > 1 and not s[1].startswith("unix:"):
                m = re.search(r"(?:^|:)(\d{1,5})$", s[1])
                if m:
                    ports.append(int(m.group(1)))
                default = default or any(x in ("default_server", "default") for x in s[2:])
        names = [w for s in n["stmts"] if s[0] == "server_name" for w in s[1:]]
        ls: list = []
        locs(n, ls, guards(n))
        servers.append({"ports": ports or [80], "names": names, "default": default, "locs": ls,
                        "ret": any(s[0] == "return" for s in n["stmts"])})
    return {"servers": servers, "upstreams": ups}


def parse_facts(text: str) -> dict:
    """One machine's facts (exposure.LINUX's answer) -> {routes, behind: {port: process},
    nginx: {"" (the machine's own) or a container's name: _nginx}}. The routing of an nginx is
    printed under each route it serves: the first print is kept."""
    routes = [{"host": m.group(1), "path": m.group(2), "service": m.group(3), "access": bool(m.group(4))}
              for m in ROUTE.finditer(text or "")]
    behind: dict = {}
    blocks: dict = {}
    for sec in re.split(r"(?m)^(?=== )", text or ""):
        if not sec.startswith("== behind "):
            continue
        key, cur = None, None
        for line in sec.splitlines()[1:]:
            m = re.match(r"listening on port (\d{1,5}): (\S+)", line)
            if m:
                behind.setdefault(int(m.group(1)), m.group(2))
                key, cur = "", []
                continue
            m = re.match(r"# nginx in container (\S+)", line)
            if m:
                if cur and key not in blocks:
                    blocks[key] = cur
                key, cur = m.group(1), []
                continue
            if cur is not None:
                cur.append(line)
        if cur and key is not None and key not in blocks:
            blocks[key] = cur
    return {"routes": routes, "behind": behind, "nginx": {k: _nginx(v) for k, v in blocks.items() if v}}


def _split_service(svc: str) -> Optional[tuple]:
    """(scheme, host, port, path) of a tunnel route's or a proxy_pass's address; None for what is
    not one (http_status:404, a unix socket)."""
    try:
        u = urllib.parse.urlsplit(svc)
    except ValueError:
        return None
    if not u.scheme or not u.hostname:
        return None
    try:
        port = u.port or {"http": 80, "https": 443, "ssh": 22, "rdp": 3389}.get(u.scheme)
    except ValueError:
        return None
    return u.scheme, u.hostname.lower(), port, (u.path if svc.split("//", 1)[-1].find("/") >= 0 else None)


def _literal_prefix(rx: str) -> Optional[str]:
    """A tunnel route's path pattern that is just `^/literal` (or `/literal`): the literal; else None."""
    m = re.fullmatch(r"\^?(/[A-Za-z0-9/_.~-]*)(\.\*)?", rx or "")
    return m.group(1) if m else None


_TOK = re.compile(r"(:[A-Za-z0-9_]+\??|\*)")


def _tokens(t: str) -> list:
    """An `http in` path (Express: `:name` one segment, `*` anything) as tokens: a character,
    None for a segment, "*" for anything."""
    out: list = []
    for part in _TOK.split(t[:300]):
        if part.startswith(":"):
            out.append(None)
        elif part == "*":
            out.append("*")
        else:
            out.extend(part)
    return out


def _glob(t: str, s: str) -> bool:
    """Does request path `s` match `http in` path `t`? In time linear in each (the path is the
    container's text: no regex is built from it)."""
    if len(s) > 600:
        return False
    n = len(s)
    run, nxt = [0] * (n + 1), n          # run[i]: where the segment that starts at i ends
    for i in range(n, -1, -1):
        if i < n and s[i] == "/":
            nxt = i
        run[i] = nxt
    cur = [False] * (n + 1)
    cur[0] = True
    for tok in _tokens(t):
        new = [False] * (n + 1)
        if tok == "*":
            first = next((i for i in range(n + 1) if cur[i]), None)
            for j in range(first, n + 1):
                new[j] = True
        elif tok is None:
            diff = [0] * (n + 2)
            for i in range(n):
                if cur[i] and run[i] > i:
                    diff[i + 1] += 1
                    diff[run[i] + 1] -= 1
            acc = 0
            for j in range(n + 1):
                acc += diff[j]
                new[j] = acc > 0
        else:
            for i in range(n):
                if cur[i] and s[i] == tok:
                    new[i + 1] = True
        cur = new
        if not any(cur):
            return False
    return cur[n]


def _can_start(t: str, prefix: str) -> Optional[str]:
    """A request path that matches `http in` path `t` and starts with `prefix`, or None."""
    segs, pre = t.split("/"), prefix.split("/")
    filled = []
    for i, s in enumerate(segs):
        if s.startswith(":") or s == "*":
            filled.append(pre[i] if i < len(pre) and pre[i] else "x")
        else:
            filled.append(s)
    cand = "/".join(filled)
    if cand.startswith(prefix):
        return cand
    if "*" in t and _glob(t, prefix + "x"):
        return prefix + "x"
    return None


def pick_location(locs: list, x: str) -> tuple:
    """(the location nginx picks for request path `x`, why it cannot be told): an exact `=` one,
    else the longest prefix — a `^~` one is final, else the regex locations come first, which
    lanowl does not evaluate: "" when no location matches."""
    for lo in locs:
        if lo["mod"] == "=" and lo["path"] == x:
            return lo, ""
    pref = [lo for lo in locs if lo["mod"] in ("", "^~") and x.startswith(lo["path"])]
    best = max(pref, key=lambda lo: len(lo["path"])) if pref else None
    if best is not None and best["mod"] == "^~":
        return best, ""
    rx = next((lo for lo in locs if lo["mod"] in ("~", "~*")), None)
    if rx is not None:
        return None, f"a regex location in nginx ({rx['mod']} {mask_path(rx['path'])[:60]})"
    return best, ""


def _pick_servers(servers: list, port: int, host: str) -> list:
    on = [s for s in servers if port in s["ports"]]
    if not on:
        return []
    exact = [s for s in on if host in s["names"]]
    if exact:
        return exact[:1]
    wild = [s for s in on for n in s["names"] if n.startswith("*.") and host.endswith(n[1:])]
    if wild:
        return wild[:1]
    d = [s for s in on if s["default"]]
    return (d or on)[:1]


def doors(machines: dict) -> list:
    """Every way in from the internet the review's facts show, to a port of a machine (or a
    container of it): [{m, port, ctr, route, path_re, nginx: {server, loc} or None, guards, why}].
    `machines`: {ip: {facts: parse_facts(...) or None, containers: [rows]}}."""
    out = []

    def ctr_named(ip, name):
        for c in (machines.get(ip) or {}).get("containers") or []:
            if name in (c.get("name"), c.get("service")):
                return c
        return None

    def target(ip, host, port, own_ctr=None):
        """(machine, port, container name) an address names, seen from `ip` (or from inside
        container `own_ctr`, whose loopback is its own unless it shares the machine's network)."""
        if host in LOOPBACK or host.strip("[]") in LOOPBACK:
            if own_ctr is not None and own_ctr.get("net") != "host":
                return None
            return ip, port, ""
        try:
            a = ipaddress.ip_address(host.strip("[]"))
            return (str(a), port, "") if str(a) in machines else None
        except ValueError:
            pass
        c = ctr_named(ip, host)
        return (ip, port, c["name"]) if c is not None else None

    for t_ip, m in machines.items():
        f = m.get("facts")
        if not f:
            continue
        for r in f["routes"]:
            sp = _split_service(r["service"])
            if sp is None or sp[0] == "ssh" or sp[2] is None:
                continue
            tg = target(t_ip, sp[1], sp[2])
            if tg is None:
                continue
            route = f"{r['host']}{'' if r['path'] == '-' else ' ' + mask_path(r['path'])}"
            base = {"route": route, "path_re": None if r["path"] == "-" else r["path"],
                    "guards": ["Cloudflare Access"] if r["access"] else [], "http": sp[0] in ("http", "https")}
            mi, port, cn = tg
            mf = (machines.get(mi) or {}).get("facts") or {}
            proc = (mf.get("behind") or {}).get(port) if mi == t_ip else None
            served = []
            if not cn and proc in ("nginx", "docker-proxy") and base["http"]:
                for key, ng in (mf.get("nginx") or {}).items():
                    nc = ctr_named(mi, key) if key else None
                    lport = port
                    if nc is not None and nc.get("net") != "host":
                        lport = next((p["ctr"] for p in nc.get("ports") or [] if p.get("host") == port), None)
                        if lport is None:
                            continue
                    for srv in _pick_servers(ng["servers"], lport, r["host"]):
                        served.append((nc, srv, ng))
            if not served:
                out.append({**base, "m": mi, "port": port, "ctr": cn, "nginx": None, "why": ""})
                continue
            for nc, srv, ng in served:
                if srv["ret"]:
                    continue
                for lo in srv["locs"]:
                    if lo["ret"] and not lo["proxy"]:
                        continue
                    if lo["if_proxy"] or (lo["proxy"] and "$" in lo["proxy"]):
                        out.append({**base, "m": mi, "port": None, "ctr": "", "nginx": None,
                                    "why": f"nginx location {mask_path(lo['path'])[:60]} picks where to send a request as it runs"})
                        continue
                    if not lo["proxy"]:
                        continue
                    pp = _split_service(lo["proxy"])
                    if pp is None:
                        continue
                    hosts = ng["upstreams"].get(pp[1]) if pp[1] in ng["upstreams"] else None
                    addrs = [(h.rsplit(":", 1)[0], int(h.rsplit(":", 1)[1]) if re.search(r":\d{1,5}$", h) else pp[2])
                             for h in hosts] if hosts is not None else [(pp[1], pp[2])]
                    for h, p2 in addrs:
                        t2 = target(mi, h.lower(), p2, nc)
                        if t2 is None:
                            continue
                        out.append({**base, "m": t2[0], "port": t2[1], "ctr": t2[2],
                                    "nginx": {"locs": srv["locs"], "loc": lo, "uri": pp[3],
                                              "where": f"nginx location {lo['mod'] + ' ' if lo['mod'] else ''}{mask_path(lo['path'])}"},
                                    "guards": sorted(set(base["guards"] + lo["guards"])), "why": ""})
    return out


def _hits(door: dict, ip: str, c: dict, ports: Optional[set], http_port: Optional[int]) -> Optional[bool]:
    """Does a door lead to this container? None: cannot be told (its ports are not known)."""
    if door["m"] != ip or door["port"] is None:
        return False
    if door["ctr"]:
        if door["ctr"] != c["name"]:
            return False
        return True if (http_port == door["port"] or (ports is not None and door["port"] in ports)) else \
            (None if ports is None and http_port is None else False)
    if c.get("net") == "host":
        if http_port == door["port"] or (ports is not None and door["port"] in ports):
            return True
        return None if ports is None and http_port is None else False
    return any(p.get("host") == door["port"] for p in c.get("ports") or [])


def endpoint_reach(door: dict, t: str) -> tuple:
    """(yes / no / undecided, why) for an `http in` at absolute path pattern `t` behind a door."""
    x = t
    ng = door.get("nginx")
    if ng is not None:
        lo, uri = ng["loc"], ng["uri"]
        if lo["mod"] in ("~", "~*"):
            return "undecided", f"a regex location in nginx ({lo['mod']} {mask_path(lo['path'])[:60]})"
        if lo["mod"] == "=":
            if uri is not None and not _glob(t, uri):
                return "no", ""
            if uri is None and not _glob(t, lo["path"]):
                return "no", ""
            x = lo["path"]
        else:
            if uri is not None:
                c = _can_start(t, uri)
                if c is None:
                    return "no", ""
                x = lo["path"] + c[len(uri):]
            else:
                c = _can_start(t, lo["path"])
                if c is None:
                    return "no", ""
                x = c
            got, why = pick_location(ng["locs"], x)
            if why:
                return "undecided", why
            if got is not lo:
                return "no", ""
    if door.get("path_re"):
        lit = _literal_prefix(door["path_re"])
        if lit is None:
            return "undecided", f"a tunnel route with a path pattern ({mask_path(door['path_re'])[:60]})"
        if not x.startswith(lit) and _can_start(x, lit) is None:
            return "no", ""
    return "yes", ""


def mask_path(p: str) -> str:
    """A path as lanowl keeps, shows and sends it: a segment that looks like a key (long, or a
    token-like mix of letters and digits) is hidden — an obscure webhook path is a secret."""
    out = []
    for s in (p or "").split("/"):
        tokenish = len(s) >= 12 and re.search(r"\d", s) and re.search(r"[A-Za-z]", s) \
            and not re.fullmatch(r"[A-Za-z]+(?:[-_.][A-Za-z0-9]+)*", s)
        out.append("<hidden>" if not s.startswith(":") and s != "*" and (len(s) >= 24 or tokenish) else s)
    return "/".join(out)


def _join_root(root: str, url: str) -> str:
    u = url if url.startswith("/") else "/" + url
    r = (root or "/").rstrip("/")
    return (r + u) if r else u


def flow_index(nodes: list) -> tuple:
    """(nodes by id, disabled tabs, each tab's or subflow's nodes): built once for a flow file."""
    inside: dict = {}
    for n in nodes:
        inside.setdefault(n["z"], []).append(n["id"])
    return {n["id"]: n for n in nodes}, {n["id"] for n in nodes if n["type"] == "tab" and n["d"]}, inside


def flow_reach(nodes: list, starts: list, index: Optional[tuple] = None) -> set:
    """The node types a message from these `http in` nodes reaches: wires, link nodes (out → in,
    a call and what returns to it), a subflow's own nodes; a disabled node or tab stops it."""
    by_id, off_tabs, inside = index or flow_index(nodes)
    types, seen, todo = set(), set(), list(starts)
    while todo:
        i = todo.pop()
        if i in seen:
            continue
        seen.add(i)
        n = by_id.get(i)
        if n is None or n["d"] or n["z"] in off_tabs:
            continue
        types.add(n["type"])
        nxt = [w for port in n["wires"] for w in port]
        if n["type"] in ("link out", "link call"):
            nxt += n["links"]
        if n["type"].startswith("subflow:"):
            nxt += inside.get(n["type"][8:], [])
        todo += [w for w in nxt if w not in seen]
    return types


# --- one run ------------------------------------------------------------------------------------------------------
_FACING_RANK = {"yes": 0, "unknown": 1, "no": 2}


def _ctr_port(d: dict, c: dict) -> Optional[int]:
    """The port inside the container a door arrives at."""
    if d["ctr"] or c.get("net") == "host":
        return d["port"]
    return next((p.get("ctr") for p in c.get("ports") or [] if p.get("host") == d["port"]), None)


def reach_of(ip: str, c: dict, read: dict, all_doors: list, attributed: dict) -> dict:
    """{facing, nr, endpoints, modules: {module: {reach, via}}, doors, why} of one container: does a
    way in from the internet lead to it — for a Node-RED, to which `http in`, and so to which
    modules' nodes."""
    lp = read.get("ports") or {}
    if c.get("net") == "host":
        ports = set(lp["own"]) if lp.get("ok") else None
    else:
        ports = set(lp.get("all") or []) if lp else None
    nrs = [n for n in read.get("nr") or [] if n.get("read")]
    http_port = next((n["port"] for n in nrs if n["port"] is not None and n["root"] is not False), None)
    res = {"facing": "no", "nr": bool(nrs), "endpoints": [], "modules": {}, "doors": [], "why": "", "partial": ""}
    mine = []
    for d in all_doors:
        if d["m"] == ip and d["port"] is None and d.get("why"):
            res["facing"], res["why"] = "unknown", res["why"] or d["why"]
            continue
        h = _hits(d, ip, c, ports, http_port)
        if h:
            mine.append(d)
        elif h is None and not attributed.get((d["m"], d["port"])):
            res["facing"] = "unknown"
            res["why"] = res["why"] or f"a way in reaches port {d['port']} of this machine, and what listens there is not known"

    def words(d):
        return d["route"] + (f" → {d['nginx']['where']}" if d.get("nginx") else "") + \
            (f" (behind {', '.join(d['guards'])})" if d.get("guards") else "")
    res["doors"] = sorted({words(d) for d in mine})[:4]
    if not nrs:
        if mine:
            res["facing"] = "yes"
        return res
    any_yes = False
    for nr in nrs:
        if nr["root"] is False:
            continue
        if nr["port"] is None:
            if mine:
                res["facing"], res["why"] = "unknown", "Node-RED's port is not known"
            continue
        to_nr = [d for d in mine if _ctr_port(d, c) == nr["port"]]
        if len(to_nr) > MAX_DOORS:
            res["partial"] = f"{len(to_nr)} ways in lead to it; the first {MAX_DOORS} were followed"
            to_nr = to_nr[:MAX_DOORS]
        if nr.get("cut"):
            res["partial"] = f"its flows have more than {MAX_NODES} nodes; the rest were not read"
        index = flow_index(nr["nodes"])
        off_tabs = index[1]
        mods_of_type = {t: m for m, ts in nr["types"].items() for t in ts}
        ins = [n for n in nr["nodes"] if n["type"] == "http in" and not n["d"] and n["z"] not in off_tabs]
        if len(ins) > MAX_HTTP_IN:
            res["partial"] = f"it has {len(ins)} http in nodes; the first {MAX_HTTP_IN} were followed"
        for n in ins[:MAX_HTTP_IN]:
            t = _join_root(nr["root"] or "/", n["url"])
            best, via, why = "no", "", ""
            for d in to_nr:
                r, w = endpoint_reach(d, t)
                if r == "yes" or (r == "undecided" and best == "no"):
                    best, via, why = r, words(d), w
                if r == "yes":
                    break
            if best == "no":
                continue
            ep = {"url": mask_path(t)[:200], "method": (n["method"] or "get").upper()[:8], "reach": best,
                  "via": via[:200], "why": why[:200]}
            res["endpoints"].append(ep)
            kind = "yes" if best == "yes" else "unknown"
            any_yes = any_yes or kind == "yes"
            for ty in flow_reach(nr["nodes"], [n["id"]], index):
                m = mods_of_type.get(ty)
                if not m:
                    continue
                cur = res["modules"].get(m)
                if cur is None or _FACING_RANK[kind] < _FACING_RANK[cur["reach"]]:
                    cur = res["modules"][m] = {"reach": kind, "via": []}
                w = f"{ep['method']} {ep['url']}"
                if cur["reach"] == kind and len(cur["via"]) < 3 and w not in cur["via"]:
                    cur["via"].append(w)
    if any_yes:
        res["facing"] = "yes"
    elif res["endpoints"] and res["facing"] == "no":
        res["facing"] = "unknown"
        res["why"] = next((e["why"] for e in res["endpoints"] if e["why"]), "")
    res["endpoints"] = sorted(res["endpoints"], key=lambda e: (e["reach"] != "yes", e["url"]))[:40]
    return res


def _safe(fn, arg):
    """A parse of the review's facts (machine-written text) that fails is no facts, not a failed audit."""
    try:
        return fn(arg)
    except Exception as e:
        log.info("apppkgs: %s: %s: %s", fn.__name__, type(e).__name__, e)
        return None


def _reach_safe(ip, c, rd, all_doors, attributed) -> dict:
    try:
        return reach_of(ip, c, rd, all_doors, attributed)
    except Exception as e:
        log.info("apppkgs: reach of %s: %s: %s", c.get("name"), type(e).__name__, e)
        return {"facing": "unknown", "nr": False, "endpoints": [], "modules": {}, "doors": [],
                "why": "lanowl could not work out what reaches it"}


class Audit:
    """The audit of one run: `run` for every machine's read containers."""

    def __init__(self, http, cache: dict):
        self.web = AppLookups(http, budget=MAX_VULN_READS + MAX_MODULE_READS + MAX_BATCHES)
        self.unread = ""
        self.cache = cache            # the record's OSV entries, by id: read again only when modified

    async def run(self, reads: dict, rows: dict, facts: dict, unread: tuple = ()) -> dict:
        """reads: {ip: {container id: parse_read's}} · rows: {ip: [container rows]} · facts: {ip:
        the review's facts text} · unread: the machines with ways in from the internet whose facts are
        missing today -> {ip: {container name: result}}."""
        machines = {ip: {"facts": _safe(parse_facts, facts.get(ip)) if facts.get(ip) else None,
                         "containers": rows.get(ip) or []} for ip in set(rows) | set(facts)}
        all_doors = _safe(doors, machines)
        broken = [ip for ip in facts if facts.get(ip) and machines[ip]["facts"] is None]
        if all_doors is None or broken or unread:
            # the facts of a tunnel's machine say where the internet comes in, for every machine
            self.unread = "the security review's facts could not be read, so what reaches it is not known"
        # the containers read that are still on a row: (ip, row, what was read)
        ctrs = [(ip, c, per[c["id"]]) for ip, per in reads.items() for c in rows.get(ip) or [] if c["id"] in (per or {})]
        results: dict = {}
        for ip, c, rd in ctrs:
            results.setdefault(ip, {})[c["name"]] = self._read_state(rd)
        ctrs = [x for x in ctrs if x[2]["done"]]
        work, public_mods = await self._work(ctrs)
        vulns = await self._ask(work)
        if vulns is None:
            for per in results.values():
                for r in per.values():
                    if r["state"] == "ok":
                        r.update(state="error", why="OSV.dev did not answer")
            return results
        # a container with a package whose advisories did not all come: only that one is not checked
        cut = {key for key, p, k, _, _ in work if vulns.get((_eco(p), k["name"], k["version"]), ()) is None}
        for ip, name in cut:
            results[ip][name].update(state="error", why="OSV.dev's answer about its packages is too long")
        work = [w for w in work if w[0] not in cut]
        ctrs = [x for x in ctrs if (x[0], x[1]["name"]) not in cut]
        vul, sent, kept = self._affected(work, vulns)
        asks = await self._modules(vul, public_mods)
        attributed = self._attributed(ctrs, machines)
        for ip, c, rd in ctrs:
            await asyncio.sleep(0)
            key, rc = (ip, c["name"]), _reach_safe(ip, c, rd, all_doors or [], attributed)
            if self.unread:
                rc["partial"] = self.unread
            items = [self._item(e, rc, asks) for e in (vul.get(key) or {}).values()]
            items.sort(key=lambda v: (ct._LEVEL_RANK[v["level"]], not v["fix"], _FACING_RANK[v["facing"]],
                                      v["name"], v["version"]))
            counts = {lv or "unrated": sum(1 for v in items if v["level"] == lv)
                      for lv in ("critical", "high", "medium", "low", "")}
            counts["fixable"] = sum(1 for v in items if v["fix"])
            results[ip][c["name"]].update(
                sent=sent.get(key, 0), kept=kept.get(key, 0), counts=counts, total=len(items),
                vuln=items[:60], facing=rc["facing"], why_facing=rc["why"][:200], partial=rc.get("partial", "")[:200],
                endpoints=rc["endpoints"], doors=rc["doors"])
        return results

    @staticmethod
    async def _work(ctrs: list) -> tuple:
        """([(container's key, project, package, its dependents, its modules)], the top-level modules from
        the public registry: those whose newest version may be asked for)."""
        work: list = []
        public_mods: set = set()
        for ip, c, rd in ctrs:
            by_proj: dict = {}
            for k in rd["pkgs"]:
                by_proj.setdefault(k["p"], []).append(k)
            for i, p in {p["i"]: p for p in rd["projects"]}.items():
                pk = by_proj.get(i, [])
                await asyncio.sleep(0)
                tr: dict = {"parents": {}, "modules": {}}
                if p["kind"] == "npm":
                    tr = tree(p, pk)
                    if p["global"] and p["name"] and p["version"]:
                        # a global install: from the registry unless npm recorded otherwise
                        # (an older npm writes `_resolved`), or it is a link to a folder
                        own = 0 if p["link"] or p.get("from") == 0 else 1
                        pk = pk + [{"p": i, "path": "", "name": p["name"], "version": p["version"],
                                    "reg": own, "deps": {}}]
                        tr["modules"][""] = {p["name"]}
                        if own:
                            public_mods.add(p["name"])
                    by_path = {k["path"]: k for k in pk}
                    public_mods |= {m for m, path in tr["top"].items()
                                    if path in by_path and sendable("npm", by_path[path], tr["parents"].get(path, []))}
                work += [((ip, c["name"]), p, k, tr["parents"].get(k["path"], []), tr["modules"].get(k["path"], set()))
                         for k in pk]
        return work, public_mods

    async def _ask(self, work: list) -> Optional[dict]:
        """{(ecosystem, name, version): [advisory ids], or None when they were not all read} of what may
        be sent, each asked once, and the entries not read yet (or changed) read into the cache. None:
        OSV did not answer."""
        asked = list(dict.fromkeys((_eco(p), k["name"], k["version"]) for _, p, k, parents, _ in work
                                   if sendable(p["kind"], k, parents)))
        got = await self.web.batch([{"ecosystem": e, "name": n, "version": v} for e, n, v in asked]) if asked else []
        if got is None:
            return None
        need = {vid for vs in got for vid, mod in vs or []
                if vid not in self.cache or (mod and self.cache[vid].get("m") != mod)}
        todo = sorted(need)[:MAX_VULN_READS]
        for vid, v in zip(todo, await asyncio.gather(*(self.web.vuln(x) for x in todo))):
            cv = compact_vuln(v) if v is not None else None
            if cv is not None:
                self.cache[vid] = cv
        live = {vid for vs in got for vid, _ in vs or []}
        for vid in list(self.cache):
            if vid not in live:
                del self.cache[vid]
        return {q: None if vs is None else [vid for vid, _ in vs] for q, vs in zip(asked, got)}

    def _affected(self, work: list, vulns: dict) -> tuple:
        """({container's key: {(name, version): entry}}, packages asked for by container, packages
        kept back by container)."""
        vul: dict = {}
        sent: dict = {}
        kept: dict = {}
        for key, p, k, parents, mods in work:
            eco = _eco(p)
            vids = vulns.get((eco, k["name"], k["version"]))
            if vids is None:
                kept[key] = kept.get(key, 0) + 1
                continue
            sent[key] = sent.get(key, 0) + 1
            if not vids:
                continue
            entries = [(self.cache[vid], fixed_for(self.cache[vid], eco, k["name"], k["version"])[0])
                       if vid in self.cache else
                       ({"id": vid, "ids": [vid], "level": "", "score": None,
                         "summary": "(the advisory could not be read)"}, "") for vid in vids]
            ent = vul.setdefault(key, {}).setdefault((k["name"], k["version"]), {
                "name": k["name"], "version": k["version"], "kind": p["kind"], "advs": merge_advisories(entries),
                "modules": set(), "parents": [], "top": False, "global": p["global"]})
            ent["modules"] |= mods
            ent["parents"] += parents
            ent["top"] = ent["top"] or any(pp == "" for pp, _ in parents) or k["path"] == ""
        return vul, sent, kept

    async def _modules(self, vul: dict, public_mods: set) -> dict:
        """Each package's fix, and {module: its newest version and what that asks for} where an update
        of the tree alone does not bring it."""
        asks: dict = {}
        for pk in vul.values():
            for e in pk.values():
                e["fix"] = _fix_of(e["advs"], _eco(e))
                e["in_range"] = _in_range(e)
                if e["kind"] == "npm" and e["fix"] and e["in_range"] is not True:
                    asks.update({mod: None for mod in sorted(e["modules"] & public_mods)[:3]})
        mods = sorted(asks)[:MAX_MODULE_READS]       # at once, four at a time (Lookups' semaphore)
        asks.update(zip(mods, await asyncio.gather(*map(self.web.module, mods))))
        return asks

    @staticmethod
    def _attributed(ctrs: list, machines: dict) -> dict:
        """{(ip, port): True} of the ports whose owner is known: a container read, or a process of the
        machine the review named."""
        known: dict = {}
        for ip, c, rd in ctrs:
            lp = rd.get("ports") or {}
            ports = {n["port"] for n in rd.get("nr") or [] if n.get("read") and n.get("port")}
            ports |= set(lp.get("own") or []) if lp.get("ok") else set()
            ports |= {p.get("host") for p in c.get("ports") or []}
            known.update({(ip, p): True for p in ports})
        for ip, m in machines.items():
            known.update({(ip, port): True for port, proc in ((m.get("facts") or {}).get("behind") or {}).items()
                          if proc not in ("not", "not found", "")})
        return known

    @staticmethod
    def _read_state(rd: dict) -> dict:
        if not rd["done"]:
            said = next((s for s in rd["said"] if s), "")
            return {"state": "error", "why": ("it could not be read: " + said[:120]) if said
                    else "it could not be read (no answer)"}
        projs = [{"dir": p["dir"], "name": p["name"], "kind": p["kind"], "n": p["n"], "src": p["src"],
                  "nr": any(n["project"] == p["i"] for n in rd["nr"])} for p in rd["projects"]]
        nr = [{"dir": n["dir"], "port": n["port"], "root": mask_path(n["root"]) if isinstance(n["root"], str) else n["root"],
               "read": n["read"],
               "nodes": len(n["nodes"])} for n in rd["nr"]]
        return {"state": "ok" if projs else "none", "why": "", "projects": projs[:12], "nr": nr,
                "kinds": sorted({p["kind"] for p in projs}), "cut": rd["cut"] or any(p.get("cut") for p in rd["projects"])}

    @staticmethod
    def _item(e: dict, rc: dict, asks: dict) -> dict:
        advs = e["advs"]
        worst = advs[0] if advs else {"id": "", "level": "", "score": None, "summary": ""}
        mods = sorted(e["modules"])
        via: list = []
        if rc.get("nr") and e["kind"] == "npm" and not (rc["facing"] == "unknown" and not rc["endpoints"]):
            hit = [rc["modules"][m] for m in mods if m in rc["modules"]]
            facing = "yes" if any(h["reach"] == "yes" for h in hit) else \
                "unknown" if hit else "no"
            for h in hit:
                if h["reach"] == facing:
                    via += [x for x in h["via"] if x not in via]
        else:
            facing = rc["facing"]
        if facing == "no" and rc.get("partial"):
            facing = "unknown"
        return {"name": e["name"], "version": e["version"], "kind": e["kind"], "level": worst["level"],
                "score": worst["score"], "id": worst["id"], "summary": worst["summary"][:140],
                "ids": [a["id"] for a in advs][:6], "n": len(advs), "fix": e["fix"],
                "nofix": [a["id"] for a in advs if not a["fixes"]][:4],
                "modules": mods[:4], "facing": facing, "via": via[:3],
                "why": (rc.get("why") or rc.get("partial") or "")[:200] if facing == "unknown" else "",
                "how": _how(e, asks)}


def _eco(p: dict) -> str:
    return "npm" if p["kind"] == "npm" else "PyPI"


def _fix_of(advs: list, eco: str = "npm") -> str:
    """The version that fixes every advisory of a package, "" when one of them has none."""
    if not advs or any(not a["fixes"] for a in advs):
        return ""
    best = None
    for a in advs:
        for f in a["fixes"]:
            k = vkey(eco, f)
            if k is not None and (best is None or k > best[0]):
                best = (k, f)
    return best[1] if best else ""


def _in_range(e: dict) -> Optional[bool]:
    """Do all its dependents ask for a range the fix is in? None when not known (pip, a range
    that is not one)."""
    if e["kind"] != "npm" or not e["fix"] or not e["parents"]:
        return None
    vals = [satisfies(e["fix"], r) for _, r in e["parents"]]
    if any(v is False for v in vals):
        return False
    return None if any(v is None for v in vals) else True


def _how(e: dict, asks: dict) -> str:
    """What the fix takes, in a few words: within the ranges already asked for, the module itself,
    or what each module's newest version asks for (the first module it says something sure of)."""
    if not e["fix"]:
        return "no fixed version yet"
    w = f"fixed in {e['fix']}"
    if e["kind"] == "pip":
        return w
    if e["in_range"] is True:
        return (f"{w}, within the ranges already asked for (a fresh install of {sorted(e['modules'])[0]} gets it)"
                if e["global"] and e["modules"] else f"{w}, within the ranges already asked for (an npm update installs it)")
    if e["top"]:
        return f"{w}: update {e['name']} itself"
    unsure = ""
    for mod in sorted(e["modules"])[:3]:
        a = asks.get(mod)
        if a is None:
            continue
        r = a["deps"].get(e["name"])
        if r is not None and satisfies(e["fix"], r) is not None:
            return (f"{w}; {mod} {a['version']} (its newest) accepts it" if satisfies(e["fix"], r)
                    else f"{w}; {mod} {a['version']} (its newest) still asks for {e['name']} {r[:30]}")
        if r is None and any(pp == "node_modules/" + mod for pp, _ in e["parents"]):
            return f"{w}; {mod} {a['version']} (its newest) no longer depends on it"
        unsure = unsure or f"{w}; whether {mod} {a['version']} (its newest) still brings an affected one is not known"
    return unsure or w


# --- what is said -----------------------------------------------------------------------------------------------
def told(v: dict) -> bool:
    """Its own message: critical, with a fixed version, on an internet-facing flow."""
    return v["level"] == "critical" and bool(v["fix"]) and v["facing"] == "yes"


def _key(ip: str, c: dict, v: dict) -> str:
    return f"ctr:{ip}:{ct.kpart(c.get('name', ''))}:pkg:{ct.kpart(v['name'])}:{ct.kpart(v['version'])}"


def unsure(ip: str, c: dict, key: str) -> bool:
    """Is this package's finding missing only because what reaches it is not known today?"""
    return any(v["facing"] == "unknown" and v["level"] == "critical" and v["fix"] and _key(ip, c, v) == key
               for v in (c.get("apps") or {}).get("vuln") or [])


def findings(ip: str, who: str, c: dict) -> list:
    """One container's package findings for updates.findings(): only what is told — the rest is
    on its row and in the weekly review. A key per package and version; a new advisory for it
    lifts a dismissal (its fingerprint)."""
    a = c.get("apps") or {}
    out = []
    for v in a.get("vuln") or []:
        if not told(v):
            continue
        name = c.get("name", "")
        out.append({"key": _key(ip, c, v),
                    "ip": ip, "page": True, "critical": True, "pkg": v, "fp": sorted(v["ids"]),
                    "container": name, "image": c.get("image", ""), "running": c.get("running", ""),
                    "text": f"{who}: container {name}: {_kind(v)} package {v['name']} {v['version']} — critical "
                            f"advisory {v['id']}, {v['how']}; on an internet-facing flow"
                            + (f" ({', '.join(v['via'][:2])})" if v["via"] else "")})
    return out


def _kind(v: dict) -> str:
    return "npm" if v["kind"] == "npm" else "pip"


def words(a: dict, why: bool = True) -> str:
    """The container row's line on its packages."""
    if not a:
        return ""
    kinds = " and ".join(a.get("kinds") or ["npm"])
    head = f"{kinds} packages"
    if a.get("state") == "error":
        w = f"{head}: could not check: {a.get('why') or 'unknown'}"
    elif a.get("state") == "none":
        w = f"{head}: none found"
    else:
        c = a.get("counts") or {}
        n = a.get("total", 0)
        if not n:
            w = f"{head}: {a.get('sent', 0)} checked, none with a known advisory"
        else:
            lv = [f"{c[k]} {k}" for k in ("critical", "high", "medium", "low", "unrated") if c.get(k)]
            w = f"{head}: {n} with known advisories ({', '.join(lv)}; {c.get('fixable', 0)} with a fix)"
            t = sum(1 for v in a.get("vuln") or [] if told(v))
            if t:
                w += f" — {t} critical on an internet-facing flow"
        if a.get("kept"):
            w += f"; {a['kept']} not from the public registry, not checked"
    if a.get("carried"):
        w += f" (could not check today{': ' + a['carried_why'] if why and a.get('carried_why') else ''}; this is the last result)"
    return w


def view(a: dict) -> Optional[dict]:
    """The dashboard's part: the words and the packages, worst first."""
    if not a:
        return None
    return {"words": words(a), "state": a.get("state"), "facing": a.get("facing", "no"), "total": a.get("total", 0),
            "told": sum(1 for v in a.get("vuln") or [] if told(v)),
            "endpoints": [e for e in a.get("endpoints") or [] if e["reach"] == "yes"][:12],
            "vuln": [{k: v.get(k) for k in ("name", "version", "kind", "level", "id", "summary", "n", "fix",
                                            "modules", "facing", "via", "how", "why")}
                     for v in (a.get("vuln") or [])[:60]]}


def carry(new: dict, old: Optional[dict]) -> dict:
    """A container that could not be read today, or OSV that did not answer, keeps yesterday's
    result: it would be forgotten and told again the day it answers."""
    if new.get("state") != "error" or not old or old.get("state") != "ok":
        return new
    return {**old, "carried": True, "carried_why": new.get("why", "")[:160]}


def first_summary(hosts: dict, name_of) -> str:
    """The first audit, said once and whole (HTML for Telegram)."""
    from .report import _html, blabel
    lines = []
    for ip, h in hosts.items():
        for c in h.get("containers") or []:
            a = c.get("apps")
            if not a or a.get("state") != "ok":
                continue
            lines.append(f"{blabel(name_of(ip), ip)}: container {_html(c['name'])} — {_html(words(a))}")
            for v in [v for v in a.get("vuln") or [] if told(v)][:5]:
                lines.append(f"  🔴 {_html(v['name'])} {_html(v['version'])}: {_html(v['id'])} — {_html(v['how'])}"
                             + (f" ({_html(', '.join(v['via'][:2]))})" if v["via"] else ""))
    if not lines:
        return ""
    return ("📦 <b>Packages inside containers</b> — the first check\n\n" + "\n".join(lines[:30])
            + "\n\n<i>From OSV.dev, for the versions installed. From now on only a critical advisory "
              "with a fix, in a package an internet-facing flow uses, is a message of its own; the "
              "rest is on the dashboard (the machine's containers) and in the weekly review. lanowl "
              "changes no package.</i>")


def weekly_lines(hosts: dict, name_of) -> list:
    """The weekly review's lines: each container's count, worst first."""
    from .report import label
    rows = []
    for ip, h in hosts.items():
        for c in h.get("containers") or []:
            a = c.get("apps")
            if a and a.get("state") == "ok" and a.get("total"):
                cs = a.get("counts") or {}
                rows.append((-(cs.get("critical") or 0), -(a.get("total") or 0),
                             f"• {label(name_of(ip), ip)}: {c['name']} — {a['total']} with known advisories "
                             f"({cs.get('critical', 0)} critical, {cs.get('high', 0)} high; "
                             f"{cs.get('fixable', 0)} with a fix)"))
    if not rows:
        return []
    return ["📦 Packages inside containers:"] + [r[2] for r in sorted(rows)[:4]]


def fact(c: dict) -> list:
    """The security review's lines on one container's packages (exposure.py): what the internet
    can reach, and what lanowl could not decide — the model judges that."""
    a = c.get("apps")
    if not a or a.get("state") != "ok":
        return []
    out = [f"container {c['name']}: {words(a, why=False)}"]
    for e in (a.get("endpoints") or [])[:6]:
        out.append(f"  endpoint {e['method']} {e['url']}: "
                   + ("internet-facing via " + e["via"] if e["reach"] == "yes"
                      else f"NOT DECIDED by lanowl ({e['why']}), via {e['via']}"))
    if a.get("partial"):
        out.append(f"  not followed whole: {a['partial']}")
    if a.get("facing") == "unknown" and a.get("why_facing"):
        out.append(f"  whether the internet reaches it: not decided ({a['why_facing']})")
    for v in [v for v in a.get("vuln") or [] if v["level"] in ("critical", "high") and v["fix"]
              and v["facing"] == "unknown"][:6]:
        out.append(f"  {v['level']} {v['id']} in {v['name']} {v['version']} (in {', '.join(v['modules']) or 'the app'}), "
                   f"{v['how']}; reach not decided")
    # each line one line, indented under the section: nothing here can start a fact of its own
    # (a `route:` or a `== ` section) in what the review and tomorrow's audit read back
    return ["  " + _clean(x, 400) for x in out]
