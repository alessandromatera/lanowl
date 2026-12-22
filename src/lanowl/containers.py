"""Docker containers on the machines the update check reads — what is old, and the Update you approve.

For every Linux machine of the update check that runs Docker, the morning check reads (over the
login it already uses) the running containers and their images, asks each image's registry
whether the tag has moved, and says only what is worth saying:

  - the APP's version changed (the image label `org.opencontainers.image.version`, else a
    `<NAME>_VERSION` or `VERSION` of the image's environment, else a pinned version tag): a
    message once, with the one command you would run;
  - a pinned version tag (`2025.3.1`, `v1.2.3`, `1.27-alpine`) has a newer tag of the same
    shape: the same;
  - an advisory (OSV.dev, a small fixed table of images) names the version that runs: a
    critical one is a message of its own, once; the others ride in the morning's findings;
  - a rebuild with the same app version (moving tags like `latest`) and a local build whose
    base image moved are counted in the weekly review, and nowhere else.

The check only reads: the command run on the machine is one fixed string (no name of a container
or an image is ever put into a shell). lanowl tells you; with your approval — the Update button on
the dashboard, the card on Telegram — it updates ONE container (`update_offer`, `run_update`, at
the end of this module): pull, recreate, health check, and the old image put back by itself if
the container does not come back. Nothing is pulled or restarted without that approval. The
per-container result below keeps what the Update needs: the container id, the image id, the
compose project, service, folder and files, and the health status.

What leaves the network: the image's repository and tag, to its registry (anonymous, the
registry's own token); and a package name and a version, to OSV.dev. Never an address, a host
or a container name. Registries and OSV answer for anyone, are read with a size cap and a
timeout, and are untrusted: a failure is a quiet "could not check" for that image.

The per-container result (`Containers.check`), as the record and the dashboard keep it:
  name, id, image, image_id, state, health, service, project, workdir, config_files
  status    current | app | tag | rebuilt | local | unchecked
  running   the app version that runs ("" unknown)      new      the one the tag has now
  src       where each version was read: label, <NAME>_VERSION, VERSION or tag (new_src: the new one's)
  tag       the running tag                              tag_new  a newer pinned tag, if any
  moved     did the tag's digest move (None: not known)  base     {ref, moved} of a local build
  reason    why it could not be checked, or what a local build lacks
  advisories [{id, level, score, summary}]  (high and critical only)   adv_other  the rest, counted
  hint      the command you would run
"""
from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import json
import logging
import math
import re
import shlex
import time
import urllib.parse
from typing import Optional

from .model import parse_json

log = logging.getLogger("lanowl.containers")

# --- reading the machine ---------------------------------------------------------------------------
# One fixed command. `docker ps -q` prints hex ids only (kept to that before they are used), and
# the inspects are Go templates printing one JSON line each: a hostile name or label is a JSON
# string there, never a line of its own and never part of a shell command. Nothing is pulled,
# started, stopped or removed.
_CT = ('CT={"id":{{json .ID}},"name":{{json .Name}},"image":{{json .Config.Image}},'
       '"image_id":{{json .Image}},"state":{{json .State.Status}},"started":{{json .State.StartedAt}},'
       '"health":{{if .State.Health}}{{json .State.Health.Status}}{{else}}""{{end}},'
       '"labels":{{json .Config.Labels}},"net":{{json .HostConfig.NetworkMode}},'
       '"ports":{{json .NetworkSettings.Ports}},'
       # the first word of its entrypoint and of its command only (node? python?): what follows may
       # be a token
       '"cmd0":{{with .Config.Entrypoint}}{{index . 0 | json}}{{else}}""{{end}},'
       '"cmd1":{{with .Config.Cmd}}{{index . 0 | json}}{{else}}""{{end}}}')
_IMG = ('IMG={"id":{{json .ID}},"tags":{{json .RepoTags}},"digests":{{json .RepoDigests}},'
        '"created":{{json .Created}},"os":{{json .Os}},"arch":{{json .Architecture}},'
        '"variant":{{json .Variant}},"labels":{{json .Config.Labels}},"env":{{json .Config.Env}}}')
DOCKER = ("export LC_ALL=C; command -v docker >/dev/null 2>&1 || { echo DOCKER=missing; exit 0; }; "
          "ids=$(docker ps -q 2>/dev/null) || { echo \"DOCKER=error $(docker ps -q 2>&1 >/dev/null "
          "| head -n 1 | cut -c1-200)\"; exit 0; }; "
          "ids=$(printf '%s\\n' \"$ids\" | grep -E '^[0-9a-f]{12,64}$'); "
          "[ -n \"$ids\" ] || { echo DOCKER=none; exit 0; }; "
          "echo DOCKER=ok; "
          f"docker container inspect --format '{_CT}' $ids 2>/dev/null; "
          f"docker image inspect --format '{_IMG}' "
          "$(docker container inspect --format '{{.Image}}' $ids 2>/dev/null | sort -u) 2>/dev/null")

MAX_CONTAINERS = 100                # a machine's, read
MAX_LINE = 200_000                  # a line of the machine's answer, parsed
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
L_VERSION = "org.opencontainers.image.version"
L_BASE_NAME = "org.opencontainers.image.base.name"
L_BASE_DIGEST = "org.opencontainers.image.base.digest"
L_SOURCE = "org.opencontainers.image.source"
C_SERVICE = "com.docker.compose.service"
C_PROJECT = "com.docker.compose.project"
C_WORKDIR = "com.docker.compose.project.working_dir"
C_FILES = "com.docker.compose.project.config_files"

# what a machine prints is free text: no control character, no line or paragraph separator, no
# direction mark or invisible character may reach a message, the record or the review's prompt
_CTRL = re.compile(r"[\x00-\x1f\x7f-\x9f\u00ad\u061c\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufe00-\ufe0f\ufeff\U000e0000-\U000e007f]")
_NAME = re.compile(r"[^A-Za-z0-9_.-]")
_SVC = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}")
_DIR = re.compile(r"/[A-Za-z0-9_./@+-]{1,200}")
_IMAGE_ARG = re.compile(r"[a-z0-9][a-z0-9._/:@-]{0,250}")


def _text(v, n: int = 200) -> str:
    """A string off the machine: one line, control and invisible characters gone, cut. Anything
    else is nothing."""
    return " ".join(_CTRL.sub(" ", v).split())[:n] if isinstance(v, str) else ""


def kpart(v) -> str:
    """A piece of a finding's key: letters, digits, `_ . + -` only (a key is split on ':')."""
    return re.sub(r"[^A-Za-z0-9_.+-]", "_", str(v or ""))[:60]


def parse_docker(out: str) -> dict:
    """DOCKER's lines -> {state, reason, containers: [...]}.

    state: ok · none (Docker runs nothing) · missing (no docker) · error (reason says why). A
    container carries what its image said (tags, digests, platform, labels) when the machine
    could inspect it; `have_image` says whether it did. Read defensively: a line that is not JSON,
    a field of the wrong type, a hostile name — never an exception."""
    state, reason = "", ""
    cts, imgs = [], {}
    for line in (out or "").splitlines():
        if len(line) > MAX_LINE:
            continue
        k, _, v = line.partition("=")
        if k == "DOCKER":
            state, _, reason = v.partition(" ")
            reason = _text(reason)
        elif k in ("CT", "IMG"):
            try:
                j = parse_json(v)
            except ValueError:
                continue
            if isinstance(j, dict):
                if k == "CT":
                    cts.append(j)
                elif isinstance(j.get("id"), str):
                    imgs[j["id"]] = j
    if state not in ("ok", "none", "missing", "error"):
        return {"state": "error", "reason": "no answer from Docker", "containers": []}
    if state == "error":
        reason = _why_docker(reason)
    out_c = []
    for j in cts[:MAX_CONTAINERS]:
        cid = _text(j.get("id"), 64)[:12]
        labels = j.get("labels") if isinstance(j.get("labels"), dict) else {}
        im = imgs.get(j.get("image_id")) if isinstance(j.get("image_id"), str) else None
        il = (im or {}).get("labels") if isinstance((im or {}).get("labels"), dict) else {}
        out_c.append({
            "id": cid, "name": _NAME.sub("_", _text(j.get("name"), 80).lstrip("/"))[:64] or cid,
            "image": _text(j.get("image"), 300), "image_id": _text(j.get("image_id"), 80),
            "state": _text(j.get("state"), 20), "health": _text(j.get("health"), 20),
            "started": _text(j.get("started"), 40),
            "service": _text(labels.get(C_SERVICE), 64), "project": _text(labels.get(C_PROJECT), 64),
            "workdir": _text(labels.get(C_WORKDIR), 300), "config_files": _text(labels.get(C_FILES), 500),
            "have_image": im is not None,
            "tags": [_text(t, 300) for t in _list((im or {}).get("tags")) if isinstance(t, str)][:10],
            "digests": [d for d in ((str(x).partition("@")[2]) for x in _list((im or {}).get("digests"))
                                    if isinstance(x, str)) if DIGEST.fullmatch(d)][:10],
            "created": _text((im or {}).get("created"), 40),
            "os": _text((im or {}).get("os"), 20), "arch": _text((im or {}).get("arch"), 20),
            "variant": _text((im or {}).get("variant"), 20),
            "version": clean_version(il.get(L_VERSION)), "env_versions": env_versions((im or {}).get("env")),
            # compose stamps the images it builds with its own labels: a local build, whatever
            # the RepoDigests say (the containerd image store gives a built image one)
            "compose_built": bool(il.get(C_PROJECT)),
            "base_name": _text(il.get(L_BASE_NAME), 300),
            "base_digest": il.get(L_BASE_DIGEST) if isinstance(il.get(L_BASE_DIGEST), str)
            and DIGEST.fullmatch(il[L_BASE_DIGEST]) else "",
            "source": _text(il.get(L_SOURCE), 300),
            "net": _text(j.get("net"), 64), "ports": published(j.get("ports")),
            "runtime": runtime_of(env_versions((im or {}).get("env")), [j.get("cmd0"), j.get("cmd1")])})
    return {"state": state, "reason": reason, "containers": out_c}


def _list(v) -> list:
    return v if isinstance(v, list) else []


def published(v) -> list:
    """Docker's `NetworkSettings.Ports` -> [{host, ctr}]: the machine's port each container port is
    published on (tcp only)."""
    out = []
    for k, binds in (v.items() if isinstance(v, dict) else []):
        m = re.fullmatch(r"(\d{1,5})/tcp", str(k))
        if not m:
            continue
        for b in binds if isinstance(binds, list) else []:
            hp = str((b or {}).get("HostPort") or "") if isinstance(b, dict) else ""
            if hp.isdigit() and 0 < int(hp) < 65536 and len(out) < 40:
                out.append({"host": int(hp), "ctr": int(m.group(1))})
    return out


NODE_CMDS = ("node", "nodejs")
PY_CMDS = ("python", "python3", "gunicorn", "uvicorn", "hypercorn", "celery")


def runtime_of(envv: dict, first_words: list) -> str:
    """node, python or "": what a container runs, by its image's environment (`NODE_VERSION`,
    `PYTHON_VERSION`), else the first word of its entrypoint or command — for apppkgs.py."""
    names = set(envv or {})
    if "NODE_VERSION" in names:
        return "node"
    if "PYTHON_VERSION" in names:
        return "python"
    for w in first_words or []:
        b = str(w or "").rsplit("/", 1)[-1]
        if b in NODE_CMDS:
            return "node"
        if b in PY_CMDS or re.fullmatch(r"python3(\.\d+)?", b):
            return "python"
    return ""


def _why_docker(said: str) -> str:
    """Docker's own complaint, as a short plain reason."""
    if re.search(r"permission denied", said, re.I):
        return "its login may not use Docker (permission denied; it needs the docker group)"
    if re.search(r"cannot connect|is the docker daemon running|no such file", said, re.I):
        return "Docker is not running"
    return ("Docker said: " + said[:120]) if said else "Docker did not answer"


_ENV_VERSION = re.compile(r"(?:[A-Z][A-Z0-9_]*)?VERSION")      # NGINX_VERSION, NODE_VERSION, VERSION


def env_versions(env) -> dict:
    """{NAME: version} of an image's environment, only the entries named like `NGINX_VERSION` or
    `VERSION` whose value is a version. The rest of an image's environment may hold anything:
    it is never kept, shown or logged."""
    out: dict = {}
    for item in env if isinstance(env, list) else []:
        name, _, value = item.partition("=") if isinstance(item, str) else ("", "", "")
        if _ENV_VERSION.fullmatch(name) and len(out) < 8:
            v = clean_version(value)
            if v:
                out[name] = v
    return out


def version_sources(repo: str, label: str, env: dict, tagver: str = "") -> list:
    """[(source, version)] a machine's or a registry's image says its app's version by, most
    trusted first: its label, then `<NAME>_VERSION` in its environment (NAME the repository's last
    part, upper case, `-` as `_`: NGINX_VERSION, NODE_VERSION), then plain `VERSION`, then a pinned
    version tag."""
    base = repo.rsplit("/", 1)[-1].upper().replace("-", "_")
    out = []
    if label:
        out.append(("label", label))
    for name in (f"{base}_VERSION", "VERSION"):
        if (env or {}).get(name) and name not in [s for s, _ in out]:
            out.append((name, env[name]))
    if tagver:
        out.append(("tag", tagver))
    return out


def pick_versions(running: list, new: list) -> tuple:
    """(running version, its source, new version, its source) compared like with like: the first
    source both sides have; when they share none, each side's own best (the caller then compares
    loosely)."""
    have = dict(new)
    for src, v in running:
        if src in have:
            return v, src, have[src], src
    r, n = (running or [("", "")])[0], (new or [("", "")])[0]
    return r[1], r[0], n[1], n[0]


# --- image names and versions ------------------------------------------------------------------------
HUB_HOSTS = ("docker.io", "index.docker.io", "registry-1.docker.io")
_PATH = re.compile(r"[a-z0-9][a-z0-9._-]*(?:/[a-z0-9][a-z0-9._-]*)*")
_TAG = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._-]{0,127}")
_HOST = re.compile(r"[a-z0-9][a-z0-9.-]*(?::\d{1,5})?")
_IMAGE_ID = re.compile(r"(?:sha256:)?[0-9a-f]{12,64}")


def parse_ref(ref: str) -> Optional[dict]:
    """`[host/]repo[:tag][@digest]` -> {host, repo, tag, digest}, or None for what is no name
    (an image id, junk). Docker Hub is host `docker.io`, its official images under `library/`;
    a name with no tag and no digest is `latest`."""
    ref = (ref or "").strip()
    if not ref or len(ref) > 300 or _IMAGE_ID.fullmatch(ref):
        return None
    digest = ""
    if "@" in ref:
        ref, _, digest = ref.partition("@")
        if not DIGEST.fullmatch(digest):
            return None
    tag = ""
    last = ref.rsplit("/", 1)[-1]
    if ":" in last:
        tag = last.rpartition(":")[2]
        ref = ref[:-len(tag) - 1]
        if not _TAG.fullmatch(tag):
            return None
    parts = ref.split("/")
    host = "docker.io"
    if len(parts) > 1 and ("." in parts[0] or ":" in parts[0] or parts[0] == "localhost"):
        host, parts = parts[0].lower(), parts[1:]
    path = "/".join(parts)
    if host in HUB_HOSTS:
        host = "docker.io"
        if "/" not in path:
            path = "library/" + path
    if not _PATH.fullmatch(path) or not _HOST.fullmatch(host):
        return None
    return {"host": host, "repo": path, "tag": tag or ("" if digest else "latest"), "digest": digest}


def table_key(ref: dict) -> str:
    """The name an image is known by, whatever registry holds it: `nginx`, `jellyfin/jellyfin`."""
    r = ref["repo"]
    return r[len("library/"):] if r.startswith("library/") else r


def public_host(host: str) -> bool:
    """A registry (or a token service) lanowl may ask: a public name. Not an address, not
    `localhost`, not a name with no dot or one the house keeps for itself — what a container's
    image or a registry's answer says must never aim lanowl at the house network."""
    h = re.sub(r":\d+$", "", (host or "").lower())
    if not h or "." not in h or h.startswith(".") or h.endswith("."):
        return False
    # a name of ASCII letters, digits, dots and dashes whose last label starts with a letter:
    # that keeps out every address a resolver still reads as one (192.168.2570, 127.1,
    # 0xc0.0xa8.0x0a.0x0a) and the full-width digits a URL library turns into plain ones
    if not re.fullmatch(r"[a-z0-9.-]+", h) or not re.fullmatch(r"[a-z][a-z0-9-]*", h.rsplit(".", 1)[-1]):
        return False
    try:
        ipaddress.ip_address(h.strip("[]"))
        return False
    except ValueError:
        pass
    return not h.endswith((".local", ".lan", ".home", ".internal", ".localdomain", ".home.arpa",
                           ".intranet", ".corp", ".private", ".localhost"))


def safe_url(url: str) -> bool:
    """https, to a public name: where a registry may send lanowl (a token service, a blob's store)."""
    try:
        u = urllib.parse.urlsplit(url)
        return u.scheme == "https" and bool(u.hostname) and public_host(u.netloc.rpartition("@")[2])
    except ValueError:
        return False


_PRE = re.compile(r"(?:^|[^a-z])(rc|beta|alpha|dev|nightly|snapshot|preview|pre|canary|unstable|test|edge)"
                  r"(?:[^a-z]|$)", re.I)
_TAG_VER = re.compile(r"(v?)(\d{1,6}(?:\.\d{1,6}){0,3})([-_+][A-Za-z0-9._+-]*)?")
_VER = re.compile(r"\d[A-Za-z0-9._+~-]{0,63}")


def is_pre(text: str) -> bool:
    """A pre-release by its words (rc, beta, alpha, dev, nightly…)."""
    return bool(_PRE.search(text or ""))


def tag_shape(tag: str) -> Optional[tuple]:
    """(prefix, numbers, suffix) of a tag that looks like a version — `v1.2.3`, `2025.3.1`,
    `1.27-alpine`, `2` — else None (`latest`, `stable`, a date, a hash)."""
    m = _TAG_VER.fullmatch(tag or "")
    return (m.group(1), tuple(int(x) for x in m.group(2).split(".")), m.group(3) or "") if m else None


def clean_version(v) -> str:
    """A version a label or a tag gives, or "" when it is not one (`latest`, junk): digits first,
    letters, digits and `._+~-` only, a leading `v` dropped — it goes into a query and a message."""
    s = _text(v, 80).lstrip("vV") if isinstance(v, str) else ""
    return s if _VER.fullmatch(s) else ""


def vnums(v: str) -> tuple:
    m = re.match(r"\d+(?:\.\d+)*", v or "")
    return tuple(int(x) for x in m.group(0).split(".")) if m else ()


def app_changed(running: str, new: str, loose: bool = False) -> bool:
    """Did the APP's version change? Both known, `new` newer (or, when they are not numbers, other).
    `loose`: one of them comes from a tag, which may be coarser (`3` for 3.4.1): a version that
    is the start of the other is no change."""
    if not running or not new or running == new:
        return False
    if is_pre(new) and not is_pre(running):
        return False
    a, b = vnums(running), vnums(new)
    if a and b:
        if loose and (a[:len(b)] == b or b[:len(a)] == a):
            return False
        return b > a
    return True


def newer_tags(tag: str, tags: list) -> list:
    """The tags newer than a pinned version tag, oldest first: the same shape (a `v` or not, the
    same number of parts, the same suffix such as `-alpine`), pre-releases left out."""
    shape = tag_shape(tag)
    if not shape:
        return []
    pre, nums, suf = shape
    found = []
    for t in tags:
        s = tag_shape(t)
        if s and s[0] == pre and len(s[1]) == len(nums) and s[2] == suf and s[1] > nums and not is_pre(t):
            found.append((s[1], t))
    return [t for _, t in sorted(found)]


def pick_platform(manifests: list, os_: str, arch: str, variant: str = "") -> Optional[dict]:
    """The entry of an image index that is this machine's platform (attestations skipped)."""
    cands = [m for m in manifests if isinstance(m, dict) and isinstance(m.get("platform"), dict)
             and m["platform"].get("os") == os_ and m["platform"].get("architecture") == arch
             and DIGEST.fullmatch(str(m.get("digest")))]
    if not cands:
        return None
    if variant:
        exact = [m for m in cands if (m["platform"].get("variant") or "") == variant]
        if exact:
            return exact[0]
    return next((m for m in cands if not (m["platform"].get("variant") or "")), cands[0])


# --- advisories (OSV.dev) ------------------------------------------------------------------------------
OSV_URL = "https://api.osv.dev/v1/query"
# image name -> (OSV ecosystem, package, how its tag is written for that package). Small on
# purpose: only what answers in OSV for a version the image says. The GIT ecosystem is OSV's
# way to match a project by its release tags (the upstream versions the images announce).
OSV_MAP = {
    "eclipse-mosquitto": ("GIT", "https://github.com/eclipse-mosquitto/mosquitto", "{v}"),
    "nginx": ("GIT", "https://github.com/nginx/nginx", "release-{v}"),
    "jellyfin/jellyfin": ("GIT", "https://github.com/jellyfin/jellyfin", "v{v}"),
    "nodered/node-red": ("npm", "node-red", "{v}"),
    "node-red": ("npm", "node-red", "{v}"),
    "cloudflare/cloudflared": ("GIT", "https://github.com/cloudflare/cloudflared", "{v}"),
}
ADV_LEVELS = ("critical", "high")           # what is a finding; the rest is counted
_LEVEL_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "": 4}
_WORDS = {"CRITICAL": "critical", "HIGH": "high", "MODERATE": "medium", "MEDIUM": "medium", "LOW": "low"}
_AV = {"N": .85, "A": .62, "L": .55, "P": .2}
_AC = {"L": .77, "H": .44}
_UI = {"N": .85, "R": .62}
_CIA = {"H": .56, "L": .22, "N": 0.0}


def _roundup(x: float) -> float:
    i = round(x * 100000)
    return i / 100000.0 if i % 10000 == 0 else (math.floor(i / 10000) + 1) / 10.0


def cvss3(vector) -> Optional[float]:
    """The base score of a CVSS 3.0/3.1 vector (`CVSS:3.1/AV:N/AC:L/...`), else None (v4 and the
    old v2 are not scored here — the entry's own severity word still counts)."""
    m = re.fullmatch(r"CVSS:3\.[01]/(.+)", str(vector or "").strip())
    if not m:
        return None
    d = dict(p.split(":", 1) for p in m.group(1).split("/") if ":" in p)
    try:
        changed = d["S"] == "C"
        pr = {"N": .85, "L": .68 if changed else .62, "H": .5 if changed else .27}[d["PR"]]
        iss = 1 - (1 - _CIA[d["C"]]) * (1 - _CIA[d["I"]]) * (1 - _CIA[d["A"]])
        imp = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if changed else 6.42 * iss
        expl = 8.22 * _AV[d["AV"]] * _AC[d["AC"]] * pr * _UI[d["UI"]]
    except KeyError:
        return None
    if imp <= 0:
        return 0.0
    return _roundup(min(1.08 * (imp + expl), 10)) if changed else _roundup(min(imp + expl, 10))


def parse_advisories(vulns: list) -> list:
    """OSV's `vulns` -> [{id, level, score, summary}], worst first, one per issue (the same
    flaw under a CVE, a GHSA and a distribution's id is one). `level`: critical when the score
    is 9 or more or any severity word of the entry says CRITICAL; high at 7 or HIGH; then medium,
    low; "" when it carries no rating."""
    items = []
    for v in vulns or []:
        if not isinstance(v, dict) or not isinstance(v.get("id"), str):
            continue
        ids = {v["id"]} | {a for a in (v.get("aliases") or []) if isinstance(a, str)}
        score = None
        for s in v.get("severity") or []:
            if isinstance(s, dict):
                x = cvss3(s.get("score"))
                if x is None and re.fullmatch(r"\d+(?:\.\d+)?", str(s.get("score") or "")):
                    x = float(s["score"])
                if x is not None and (score is None or x > score):
                    score = x
        words = set()
        spec = [v.get("database_specific")] + [a.get(k) for a in (v.get("affected") or [])
                                                 if isinstance(a, dict)
                                                 for k in ("database_specific", "ecosystem_specific")]
        for d in spec:
            if isinstance(d, dict) and isinstance(d.get("severity"), str):
                words.add(_WORDS.get(d["severity"].upper(), ""))
        level = ("critical" if (score or 0) >= 9 or "critical" in words else
                 "high" if (score or 0) >= 7 or "high" in words else
                 "medium" if (score or 0) >= 4 or "medium" in words else
                 "low" if score is not None or "low" in words else "")
        cve = next((i for i in sorted(ids) if re.fullmatch(r"CVE-\d{4}-\d{4,}", i)), "")
        shown = re.sub(r"[^A-Za-z0-9._:-]", "", cve or v["id"])[:40]
        summary = _text(v.get("summary") or str(v.get("details") or "").split("\n", 1)[0], 140)
        items.append({"ids": ids, "id": shown, "level": level, "score": score, "summary": summary})
    merged: list = []
    for it in items:                       # the same flaw under several ids
        for m in merged:
            if m["ids"] & it["ids"]:
                m["ids"] |= it["ids"]
                if _LEVEL_RANK[it["level"]] < _LEVEL_RANK[m["level"]]:
                    m["level"] = it["level"]
                if (it["score"] or 0) > (m["score"] or 0):
                    m["score"] = it["score"]
                if it["id"].startswith("CVE-") and not m["id"].startswith("CVE-"):
                    m["id"] = it["id"]
                m["summary"] = m["summary"] or it["summary"]
                break
        else:
            merged.append(dict(it))
    merged.sort(key=lambda m: (_LEVEL_RANK[m["level"]], -(m["score"] or 0), m["id"]))
    return [{k: m[k] for k in ("id", "level", "score", "summary")} for m in merged]


# --- asking the registries and OSV -------------------------------------------------------------------------
ACCEPT = ", ".join(("application/vnd.oci.image.index.v1+json",
                    "application/vnd.docker.distribution.manifest.list.v2+json",
                    "application/vnd.oci.image.manifest.v1+json",
                    "application/vnd.docker.distribution.manifest.v2+json"))
CAP = 2 * 1024 * 1024               # the most read from any answer
OSV_PAGES = 10
TAG_PAGE = 1000
TAG_PAGES = 12                      # 12000 tags of one repository: more is not asked
TOKEN_RE = re.compile(r"[A-Za-z0-9._~+/=-]{1,16384}")
_CHALLENGE = re.compile(r'(\w+)="([^"]*)"')


def _why(status) -> str:
    return ("the registry did not answer" if status is None else
            "the registry wants a login for it" if status in (401, 403) else
            "the registry does not have it" if status == 404 else
            "the registry is limiting requests (it tries again tomorrow)" if status == 429 else
            "the registry is down right now" if status >= 500 else f"the registry answered {status}")


class Lookups:
    """Everything asked of the outside for one run, each question once: two containers on one
    image are one lookup. `http(method, url, headers, body, cap)` is the caller's — it returns
    (status, headers with lowercase names, body bytes), (None, {}, b"") when nothing came back,
    and follows no redirect to anywhere but a public https name."""

    def __init__(self, http, budget: int = 400, parallel: int = 4):
        self.http, self.left = http, budget
        self._sem = asyncio.Semaphore(parallel)
        self._tasks: dict = {}

    async def _once(self, key, factory):
        t = self._tasks.get(key)
        if t is None:
            t = self._tasks[key] = asyncio.ensure_future(factory())
        return await asyncio.shield(t)

    async def _call(self, method: str, url: str, headers: dict, cap: int = CAP, body=None) -> tuple:
        if self.left <= 0:
            return None, {}, b""
        self.left -= 1
        async with self._sem:
            try:
                st, hd, data = await self.http(method, url, headers, body, cap)
            except Exception as e:
                log.info("containers: %s %s: %s", method, url, e)
                return None, {}, b""
        return st, hd or {}, data or b""

    # --- one registry -----------------------------------------------------------------------------------
    async def _reg(self, host: str, repo: str, method: str, path: str, accept: str = "") -> tuple:
        base = "https://" + ("registry-1.docker.io" if host == "docker.io" else host)
        st, hd, data = None, {}, b""
        for attempt in (0, 1):
            h = {"Accept": accept} if accept else {}
            tok = await self._token(host, repo, None)
            if tok:
                h["Authorization"] = "Bearer " + tok
            st, hd, data = await self._call(method, base + path, h)
            if st == 401 and attempt == 0 and not tok:
                if not await self._token(host, repo, hd.get("www-authenticate", "")):
                    break
                continue
            break
        return st, hd, data

    async def _token(self, host: str, repo: str, challenge: Optional[str]) -> str:
        """The anonymous token for pulling `repo` (cached), from the registry's own token service.
        `challenge` None: what is cached, no more; else the 401's WWW-Authenticate header."""
        key = ("tok", host, repo)
        if challenge is None:
            t = self._tasks.get(key)
            return t.result() if t is not None and t.done() and t.exception() is None else ""
        return await self._once(key, lambda: self._fetch_token(repo, challenge))

    async def _fetch_token(self, repo: str, challenge: str) -> str:
        if not challenge.lower().startswith("bearer"):
            return ""
        d = dict(_CHALLENGE.findall(challenge))
        realm = d.get("realm", "")
        if not safe_url(realm):
            return ""
        q = {"scope": f"repository:{repo}:pull"}
        if d.get("service"):
            q["service"] = d["service"]
        url = realm + ("&" if "?" in realm else "?") + urllib.parse.urlencode(q)
        st, _, data = await self._call("GET", url, {}, 65536)
        if st != 200:
            return ""
        try:
            j = parse_json(data)
        except ValueError:
            return ""
        tok = (j.get("token") or j.get("access_token")) if isinstance(j, dict) else ""
        return tok if isinstance(tok, str) and TOKEN_RE.fullmatch(tok) else ""

    async def head_digest(self, host: str, repo: str, tag: str) -> tuple:
        """(digest, "") of what a tag is now, else ("", why). A HEAD: the cheapest way, and the one
        Docker Hub does not count against its anonymous limit."""
        return await self._once(("head", host, repo, tag), lambda: self._head(host, repo, tag))

    async def _head(self, host, repo, tag) -> tuple:
        st, hd, _ = await self._reg(host, repo, "HEAD", f"/v2/{repo}/manifests/{tag}", ACCEPT)
        if st == 200 and DIGEST.fullmatch(hd.get("docker-content-digest", "")):
            return hd["docker-content-digest"], ""
        if st in (200, 405, 501):               # no digest header, or no HEAD: read the manifest
            dg, j, why = await self.manifest(host, repo, tag)
            return (dg, "") if j is not None else ("", why)
        return "", _why(st)

    async def manifest(self, host: str, repo: str, ref: str) -> tuple:
        """(digest, json, why): a manifest or an index by tag or digest. The digest is the one
        of the bytes read; a manifest asked by digest that does not hash to it is refused."""
        st, _, data = await self._reg(host, repo, "GET", f"/v2/{repo}/manifests/{ref}", ACCEPT)
        if st != 200:
            return "", None, _why(st)
        dg = "sha256:" + hashlib.sha256(data).hexdigest()
        if DIGEST.fullmatch(ref) and ref != dg:
            return "", None, "the registry's answer did not match its digest"
        try:
            j = parse_json(data)
        except ValueError:
            return "", None, "the registry's answer was not readable"
        return (dg, j, "") if isinstance(j, dict) else ("", None, "the registry's answer was not readable")

    async def new_image(self, host: str, repo: str, tag: str, os_: str, arch: str, variant: str) -> dict:
        """What a tag is now, for one platform: {digests (the index's and the platform's), version
        (its app label, or ""), env (its `*VERSION` variables), complete, why}. `complete`: the digests are
        known; a `why` beside it: its version could not be asked."""
        return await self._once(("img", host, repo, tag, os_, arch, variant),
                                lambda: self._image(host, repo, tag, os_, arch, variant))

    async def _image(self, host, repo, tag, os_, arch, variant) -> dict:
        dg, j, why = await self.manifest(host, repo, tag)
        if j is None:
            return {"digests": set(), "version": "", "env": {}, "complete": False, "why": why}
        why = ""                                # complete, and `why` its version could not be read
        digests = {dg}
        if isinstance(j.get("manifests"), list):
            ent = pick_platform(j["manifests"], os_, arch, variant) if arch else None
            if ent is None:
                return {"digests": digests, "version": "", "env": {}, "complete": False,
                        "why": "it has no build for this machine's platform"}
            digests.add(ent["digest"])
            dg2, j2, why = await self.manifest(host, repo, ent["digest"])
            if j2 is None:
                return {"digests": digests, "version": "", "env": {}, "complete": True, "why": why}
        else:
            j2 = j
        version, env = "", {}
        cfg = (j2.get("config") or {}).get("digest") if isinstance(j2.get("config"), dict) else ""
        if isinstance(cfg, str) and DIGEST.fullmatch(cfg):
            st, _, blob = await self._reg(host, repo, "GET", f"/v2/{repo}/blobs/{cfg}")
            why = "" if st == 200 else _why(st)
            if st == 200 and "sha256:" + hashlib.sha256(blob).hexdigest() == cfg:
                try:
                    cj = parse_json(blob)
                    conf = (cj.get("config") if isinstance(cj, dict) else None) or {}
                    labels = conf.get("Labels") if isinstance(conf, dict) else None
                    version = clean_version((labels or {}).get(L_VERSION)) if isinstance(labels, dict) else ""
                    env = env_versions(conf.get("Env") if isinstance(conf, dict) else None)
                except ValueError:
                    pass
        return {"digests": digests, "version": version, "env": env, "complete": True, "why": why}

    async def tags(self, host: str, repo: str) -> tuple:
        """(tags, why) of a repository: paged by `n`/`last` (the Link header, else the last tag),
        TAG_PAGES pages at most, each read to CAP. A `why` beside some tags: a page did not come."""
        return await self._once(("tags", host, repo), lambda: self._tags(host, repo))

    async def _tags(self, host, repo) -> tuple:
        out: list = []
        path = f"/v2/{repo}/tags/list?n={TAG_PAGE}"
        for _ in range(TAG_PAGES):
            st, hd, data = await self._reg(host, repo, "GET", path)
            if st != 200:
                return out, _why(st)
            try:
                j = parse_json(data)
            except ValueError:
                return out, "the registry's answer was not readable"
            page = [t for t in (j.get("tags") or []) if isinstance(t, str)] if isinstance(j, dict) else []
            out += page
            nxt = re.search(r"<([^>]+)>\s*;\s*rel=\"?next\"?", hd.get("link", ""))
            prefix = f"/v2/{repo}/tags/list"
            if nxt:
                u = urllib.parse.urlsplit(nxt.group(1))
                path = u.path + (f"?{u.query}" if u.query else "")
                if not path.startswith(prefix):      # a registry may only page its own list
                    break
            elif len(page) >= TAG_PAGE:
                path = f"{prefix}?n={TAG_PAGE}&last={urllib.parse.quote(page[-1], safe='')}"
            else:
                break
        return out, ""

    # --- OSV --------------------------------------------------------------------------------------------
    async def advisories(self, eco: str, pkg: str, version: str) -> tuple:
        """(advisories, why) for one package version, from OSV.dev only."""
        return await self._once(("osv", eco, pkg, version), lambda: self._osv(eco, pkg, version))

    async def _osv(self, eco, pkg, version) -> tuple:
        async def post(body):
            st, _, data = await self._call("POST", OSV_URL, {"Content-Type": "application/json"}, CAP, body)
            return st, data
        vulns, why = await osv_vulns(post, eco, pkg, version)
        return (None, why) if vulns is None else (parse_advisories(vulns), "")


async def osv_vulns(post, eco: str, pkg: str, version: str) -> tuple:
    """(OSV's entries for one package version, "") — all its pages, or (None, why): a list cut short
    would read as "the rest is fixed". `post(body)` -> (status, answer)."""
    vulns: list = []
    token = ""
    for _ in range(OSV_PAGES):
        body = {"package": {"name": pkg, "ecosystem": eco}, "version": version, **({"page_token": token} if token else {})}
        st, data = await post(json.dumps(body).encode())
        if st != 200:
            return None, "OSV did not answer"
        try:
            j = parse_json(data)
        except ValueError:
            j = None
        if not isinstance(j, dict):
            return None, "OSV's answer was not readable"
        vulns += [v for v in j.get("vulns") or [] if isinstance(v, dict)]
        token = j.get("next_page_token") if isinstance(j.get("next_page_token"), str) else ""
        if not token:
            return vulns, ""
    return None, "OSV's answer is too long"


# --- one container, judged -------------------------------------------------------------------------------------
def _own(c: dict) -> bool:
    """lanowl's own images (and its sandbox): updated by lanowl's own updater, said there."""
    return bool(re.search(r"(?:^|/)lanowl[\w.-]*(?::|@|$)", c.get("image", "")))


def hint_for(c: dict, kind: str, ref: Optional[dict] = None, tag: str = "") -> str:
    """The command you would run, written for a hint, never run: from the container's compose
    labels when they are plain words, else the image. "" when nothing safe can be said."""
    svc = c.get("service", "")
    if _SVC.fullmatch(svc):
        cd = f"cd {c['workdir']} && " if _DIR.fullmatch(c.get("workdir", "")) else ""
        if kind == "rebuild":
            return f"{cd}docker compose build --pull {svc} && docker compose up -d {svc}"
        pull = f"docker compose pull {svc} && docker compose up -d {svc}"
        return f"{cd}{pull}" if kind != "tag" else f"{cd}set the new tag in the compose file, then {pull}"
    if kind == "rebuild":
        return ""
    img = (c.get("image") or "") if kind != "tag" or not ref else f"{ref['repo']}:{tag}"
    if kind == "tag" and ref and ref["host"] != "docker.io":
        img = f"{ref['host']}/{img}"
    return f"docker pull {img}" if _IMAGE_ARG.fullmatch(img) else ""


class Containers:
    """The judging of one run: `check_host` for each machine's `parse_docker` facts."""

    def __init__(self, http, osv_map: Optional[dict] = None):
        self.web = Lookups(http)
        self.osv_map = OSV_MAP if osv_map is None else osv_map

    async def check_host(self, docker: dict, prev: Optional[list] = None) -> dict:
        """parse_docker's facts -> {state, reason, containers: [one result each]}. `prev`: the
        results of the last run, for what could not be asked today (see `_carry`)."""
        cs = [c for c in docker.get("containers") or [] if not _own(c)]
        old = {p.get("name"): p for p in prev or [] if isinstance(p, dict)}
        rows = await asyncio.gather(*(self._guard(c, old.get(c["name"])) for c in cs))
        return {"state": docker.get("state", "error"), "reason": docker.get("reason", ""),
                "containers": list(rows)}

    async def _guard(self, c: dict, prev: Optional[dict] = None) -> dict:
        try:
            row = await asyncio.wait_for(self.check(c), 240)
        except Exception as e:                    # a timeout, or anything: this one only
            log.info("containers: %s: %s: %s", c.get("name"), type(e).__name__, e)
            row = {**self._row(c), "status": "unchecked", "reason": "it took too long to check"
                   if isinstance(e, asyncio.TimeoutError) else "it could not be checked"}
        self._carry(row, prev)
        return row

    @staticmethod
    def _carry(row: dict, prev: Optional[dict]):
        """A registry or OSV that does not answer today must not make yesterday's finding go away
        — it would be forgotten, and told again the day they answer. So what could not be asked
        keeps the last result, for the same image, marked `carried`."""
        failed, tags_why = row.pop("adv_failed", False), row.pop("tags_failed", "")
        if not prev or prev.get("image_id") != row["image_id"]:
            return
        if row["status"] == "unchecked" and prev.get("status") in ("app", "tag", "rebuilt", "current"):
            row.update({k: prev.get(k) for k in ("status", "running", "new", "tag", "tag_new", "moved", "hint")})
            row["carried"] = True
        elif tags_why and prev.get("tag_new") and prev.get("tag") == row["tag"]:
            # the newest of yesterday's and of the part of today's list that came
            best = newer_tags(row["tag"], [prev["tag_new"], row["tag_new"]])[-1:]
            kept = best == [prev["tag_new"]] and prev["tag_new"] != row["tag_new"]
            if kept:
                row["tag_new"] = prev["tag_new"]
            if kept and row["status"] != "app":  # an app's own news was asked, and is today's
                row.update(status="tag", hint=prev.get("hint") or "", reason=tags_why, carried=True)
        if failed and prev.get("running") == row["running"]:
            row.update(advisories=prev.get("advisories") or [], adv_other=prev.get("adv_other") or 0)
            row["carried"] = True

    @staticmethod
    def _row(c: dict) -> dict:
        return {"name": c["name"], "id": c["id"], "image": c["image"], "image_id": c["image_id"],
                "state": c["state"], "health": c["health"], "service": c["service"],
                "net": c.get("net", ""), "ports": c.get("ports") or [], "runtime": c.get("runtime", ""),
                "project": c["project"], "workdir": c["workdir"], "config_files": c["config_files"],
                "status": "unchecked", "running": "", "new": "", "src": "", "new_src": "", "tag": "", "tag_new": "",
                "moved": None, "base": None, "reason": "", "advisories": [], "adv_other": 0, "hint": ""}

    async def check(self, c: dict) -> dict:
        row = self._row(c)
        if not c.get("have_image"):
            row["reason"] = "its image could not be read on the machine"
            return row
        plat = (c["os"] or "linux", c["arch"], c["variant"])
        if not c["digests"] or c.get("compose_built"):
            await self._local(c, row, plat)
            return row
        ref = parse_ref(c["image"]) or next((r for r in map(parse_ref, c["tags"]) if r), None)
        if ref is None:
            row["reason"] = "its image has no name, only an id"
            return row
        row["tag"] = ref["tag"]
        if not ref["tag"]:
            row["reason"] = "its image is pinned by digest"
            return row
        shape = tag_shape(ref["tag"])
        tagver = ".".join(str(n) for n in shape[1]) if shape else ""
        rsrc = version_sources(ref["repo"], c["version"], c.get("env_versions") or {}, tagver)
        src, run = (rsrc or [("", "")])[0]
        row["running"], row["src"] = run, src
        if not public_host(ref["host"]):
            row["reason"] = "its registry is not a public one, lanowl only asks those"
        else:
            moved, info, why = await self._moved(ref, plat, set(c["digests"]))
            if moved is None or (moved and info["why"]):
                # not asked, or a new build whose version could not be read: "the same version" is a guess
                row["reason"] = why or info["why"]
            else:
                row["moved"] = moved
                row["status"] = "current"
                if moved:
                    nsrc_l = version_sources(ref["repo"], info["version"], info["env"], tagver)
                    run, src, new, nsrc = pick_versions(rsrc, nsrc_l)
                    row["running"], row["src"], row["new"], row["new_src"] = run, src, new, nsrc
                    if app_changed(run, new, loose=(src != nsrc or src == "tag")):
                        row["status"] = "app"
                        row["hint"] = hint_for(c, "app", ref)
                    else:
                        row["status"] = "rebuilt"
                if shape:
                    tags, row["tags_failed"] = await self.web.tags(ref["host"], ref["repo"])
                    newer = newer_tags(ref["tag"], tags)
                    if newer:
                        row["tag_new"] = newer[-1]
                        if row["status"] != "app":
                            row["status"] = "tag"
                            row["hint"] = hint_for(c, "tag", ref, newer[-1])
        await self._advisories(row, ref, run)
        return row

    async def _moved(self, ref: dict, plat: tuple, known: set) -> tuple:
        """(moved, info, why): did the tag's build change from one of `known` digests? moved None
        with the reason when the registry could not say."""
        dg, why = await self.web.head_digest(ref["host"], ref["repo"], ref["tag"])
        if not dg:
            return None, None, why
        if dg in known:
            return False, None, ""
        info = await self.web.new_image(ref["host"], ref["repo"], ref["tag"], *plat)
        if not info["complete"]:
            return None, None, info["why"] or "the registry could not say"
        return (not (known & info["digests"])), info, ""

    async def _local(self, c: dict, row: dict, plat: tuple):
        """An image with no registry digest was built on the machine: its base, when it says."""
        row["status"] = "local"
        if not c["base_name"]:
            row["reason"] = "local build, base unknown"
            return
        row["base"] = {"ref": c["base_name"][:120], "moved": None}
        bref = parse_ref(c["base_name"])
        if bref is None or not bref["tag"]:
            row["reason"] = "local build, its base is not named by a tag"
        elif not public_host(bref["host"]):
            row["reason"] = "local build, its base is on a registry that is not a public one"
        elif not c["base_digest"]:
            row["reason"] = ("local build, its base's build is not recorded "
                             f"(no {L_BASE_DIGEST} label), so a newer one cannot be told")
        else:
            moved, _, why = await self._moved(bref, plat, {c["base_digest"]})
            if moved is None:
                row["reason"] = f"local build, its base could not be checked: {why}"
            else:
                row["base"]["moved"] = moved
        if row["base"]["moved"]:
            row["hint"] = hint_for(c, "rebuild")

    async def _advisories(self, row: dict, ref: dict, running: str):
        ent = self.osv_map.get(table_key(ref))
        if not ent or not re.match(r"\d+\.\d+\.\d+", running) or is_pre(running):
            return
        eco, pkg, tmpl = ent
        found, _ = await self.web.advisories(eco, pkg, tmpl.replace("{v}", running))
        if found is None:
            row["adv_failed"] = True
            return
        row["advisories"] = [a for a in found if a["level"] in ADV_LEVELS][:8]
        row["adv_other"] = len(found) - len([a for a in found if a["level"] in ADV_LEVELS])


# --- what the update check says about them ---------------------------------------------------------------------------
def container_findings(ip: str, who: str, c: dict) -> list:
    """One container's findings for updates.findings(): `say` ones are told once in the morning
    message (never red on the dashboard), a critical advisory pages on its own. The key names the
    machine (`ctr:<ip>:<container>:…`), so the machine's removal takes them with it."""
    name, img = c.get("name", ""), c.get("image", "")
    base = f"ctr:{ip}:{kpart(name)}"
    hint = {"hint": c["hint"]} if c.get("hint") else {}
    out = []
    if c.get("status") == "app":
        out.append({"key": f"{base}:app:{kpart(c['new'])}", "ip": ip, "page": False, "say": True,
                    "fp": [c["new"]], "text": f"{who}: container {name} {c['running']} → {c['new']} ({img})",
                    **hint})
    if c.get("tag_new"):
        out.append({"key": f"{base}:tag:{kpart(c['tag_new'])}", "ip": ip, "page": False, "say": True,
                    "fp": [c["tag_new"]],
                    "text": f"{who}: container {name}: newer tag {c.get('tag')} → {c['tag_new']} ({img})",
                    **({"hint": c["hint"]} if c.get("hint") and c.get("status") == "tag" else {})})
    for a in c.get("advisories") or []:
        crit = a["level"] == "critical"
        out.append({"key": f"{base}:adv:{kpart(a['id'])}", "ip": ip, "page": crit, "say": not crit,
                    "critical": crit, "fp": [a["id"]],
                    "text": f"{who}: container {name} {c.get('running')}: {a['level']} advisory {a['id']}"
                            + (f" — {a['summary']}" if a.get("summary") else ""),
                    "container": name, "image": img, "running": c.get("running"), "advisory": a, **hint})
    return out


def words(c: dict) -> str:
    """What the dashboard says of one container, plain."""
    st = c.get("status")
    if st == "app":
        w = f"{c['running']} → {c['new']}"
    elif st == "tag":
        w = f"newer tag {c['tag_new']} (running {c.get('tag')})"
    elif st == "rebuilt":
        w = "rebuilt image, same version (counted in the weekly review)"
    elif st == "current":
        w = "up to date"
    elif st == "local":
        b = c.get("base") or {}
        w = (f"local build; its base {b['ref']} has a newer build (counted in the weekly review)"
             if b.get("moved") else f"local build; its base {b['ref']} is up to date"
             if b.get("moved") is False else c.get("reason") or "local build")
    else:
        w = f"could not check: {c.get('reason') or 'unknown'}"
    adv = c.get("advisories") or []
    if adv:
        w += f"; {len(adv)} high or critical known advisor{'y' if len(adv) == 1 else 'ies'}"
    if c.get("carried"):
        w += f" (could not check today{': ' + c['reason'] if c.get('reason') else ''}; this is the last result)"
    return w


def view_row(c: dict) -> dict:
    """A container for the dashboard: the words, a colour, what it runs; the compose service
    only as its name (the folder, files and ids stay in the record)."""
    crit = any(a["level"] == "critical" for a in c.get("advisories") or [])
    dot = ("red" if crit else "orange" if c.get("status") in ("app", "tag") or c.get("advisories")
           else "gray" if c.get("status") == "unchecked" else "green")
    return {"name": c["name"], "image": c["image"], "service": c.get("service") or "",
            "health": c.get("health") or "", "status": c.get("status"), "words": words(c), "dot": dot,
            "running": c.get("running") or "", "new": c.get("new") or "", "tag_new": c.get("tag_new") or "",
            "hint": c.get("hint") or "",
            "advisories": [{k: a.get(k) for k in ("id", "level", "score", "summary")}
                           for a in c.get("advisories") or []],
            "adv_other": c.get("adv_other") or 0}


def weekly_counts(hosts: dict) -> dict:
    """{rebuilt: images rebuilt with the same app version, bases: [(ip, image, base)] local builds
    whose base moved} over the record's hosts — what only the weekly review says."""
    rebuilt, bases = set(), []
    for ip, h in hosts.items():
        for c in h.get("containers") or []:
            if c.get("status") == "rebuilt":
                rebuilt.add((ip, c.get("image")))
            elif c.get("status") == "local" and (c.get("base") or {}).get("moved"):
                bases.append((ip, c.get("image"), c["base"]["ref"]))
    return {"rebuilt": len(rebuilt), "bases": bases}


# --- updating one container, with the owner's approval (actions.py asks, updates.py runs it) ------------
# The approval button's side. Offered only for a container whose app has a newer version (status
# `app`: a moving tag), run from compose with labels that are plain words, from a public registry.
# A pinned tag means editing the compose file (never done from here: its hint stays) and a local
# build is rebuilt by its owner. What runs is built here from validated values, each one quoted,
# and shown whole on the card:
#   1. keep the running image under a name of its own, so nothing prunes it;
#   2. docker compose pull <service>, then docker compose up -d <service>;
#   3. wait up to 2 minutes for it to run (healthy, when it has a healthcheck) on the new image;
#   4. if it does not: its own last log lines are read, the old image is put back under the tag
#      and compose starts it again — said in the container's own words, never invented ones.
ROLLBACK_TAG = "lanowl-rollback"
HEALTH_S = 120                      # the new container must be up by then
ROLLBACK_HEALTH_S = 90              # ...and the old one again
SETTLE_S = 10                       # a container with no healthcheck must have stayed up this long
POLL_S = 3.0
PULL_S, UP_S = 900, 300             # a pull of a big image; a recreate
LOG_LINES = 20
MAX_FILES = 6
_STATE = ('S={"id":{{json .ID}},"image":{{json .Image}},"status":{{json .State.Status}},'
          '"restarting":{{json .State.Restarting}},"exit":{{json .State.ExitCode}},'
          '"restarts":{{json .RestartCount}},'
          '"health":{{if .State.Health}}{{json .State.Health.Status}}{{else}}""{{end}}}')
_SSH_NOISE = re.compile(r"^(warning: permanently added|connection to .* closed)", re.I)


def update_offer(c: dict) -> tuple:
    """(plan, why not) for one container's result: what an Update would do, or why it is not
    offered. Every value that will reach a command is checked here against plain words."""
    if c.get("status") != "app":
        return None, "its app has no newer version"
    if _own(c):
        return None, "it is lanowl's own"
    svc, proj, wd = c.get("service", ""), c.get("project", ""), c.get("workdir", "")
    files = [f.strip() for f in (c.get("config_files") or "").split(",") if f.strip()]
    if not (_SVC.fullmatch(svc) and _SVC.fullmatch(proj)):
        return None, "it is not run by compose, or its compose names are not plain words"
    if not _DIR.fullmatch(wd) or not files or len(files) > MAX_FILES or not all(_DIR.fullmatch(f) for f in files):
        return None, "its compose folder or files are not plain paths"
    img = c.get("image", "")
    ref = parse_ref(img)
    if ref is None or not ref["tag"] or ref["digest"] or not public_host(ref["host"]) or not _IMAGE_ARG.fullmatch(img):
        return None, "its image is not a tag on a public registry"
    if not DIGEST.fullmatch(c.get("image_id", "")) or not _NAME.sub("", c.get("name", "")) == c.get("name"):
        return None, "its id is not plain"
    last = img.rsplit("/", 1)[-1]
    base = img[:-len(ref["tag"]) - 1] if ":" in last else img
    return {"container": c["name"], "service": svc, "project": proj, "workdir": wd, "files": files,
            "image": img, "base": base, "tag": ref["tag"], "target": f"{base}:{ref['tag']}",
            "image_id": c["image_id"], "old": c.get("running") or "", "new": c.get("new") or ""}, ""


def compose_cmd(plan: dict, *tail: str) -> str:
    """`cd <folder> && docker compose -p <project> -f <file>… <tail>`, every value quoted."""
    q = shlex.quote
    files = " ".join(f"-f {q(f)}" for f in plan["files"])
    return f"cd {q(plan['workdir'])} && docker compose -p {q(plan['project'])} {files} " + " ".join(tail)


def update_commands(plan: dict) -> list:
    """The three commands the card shows, in the order they run (the health check and a
    rollback are read-only reads and the same two steps again, said on the card in words)."""
    q = shlex.quote
    return [f"docker tag {q(plan['image_id'])} {q(plan['base'] + ':' + ROLLBACK_TAG)}",
            compose_cmd(plan, "pull", q(plan["service"])),
            compose_cmd(plan, "up", "-d", "--no-deps", q(plan["service"]))]


def update_risks(plan: dict) -> list:
    return [f"{plan['container']} restarts on the new image: whatever talks to it is cut for a moment "
            "(its volumes are kept)",
            f"if it is not running — and healthy, when it has a healthcheck — within {HEALTH_S // 60} minutes, "
            "lanowl puts the old image back by itself and starts it again, and tells you what the "
            "container's own log said"]


def parse_state(out: str) -> list:
    """The `S=` lines of a service's containers -> [{id, image, status, restarting, exit, restarts,
    health}]; anything that is not one is skipped."""
    rows = []
    for line in (out or "").splitlines():
        if not line.startswith("S="):
            continue
        try:
            j = parse_json(line[2:])
        except ValueError:
            continue
        if isinstance(j, dict) and isinstance(j.get("id"), str) and re.fullmatch(r"[0-9a-f]{12,64}", j["id"]):
            rows.append({"id": j["id"], "image": _text(j.get("image"), 80), "status": _text(j.get("status"), 20),
                         "restarting": j.get("restarting") is True, "exit": j.get("exit") if isinstance(j.get("exit"), int) else 0,
                         "restarts": j.get("restarts") if isinstance(j.get("restarts"), int) else 0,
                         "health": _text(j.get("health"), 20)})
    return rows


def _said(out: str, err: str, n: int = 3, scrub=None) -> str:
    """The last `n` lines a command wrote, as it wrote them (its error stream first), secrets
    scrubbed, each cut at 300: what the card quotes. Never a reason of lanowl's own."""
    lines = [x.strip() for x in ((err or "").strip() or (out or "").strip()).splitlines()
             if x.strip() and not _SSH_NOISE.match(x.strip())]
    return "\n".join((scrub(x) if scrub else x)[:300] for x in lines[-n:])


async def _service_state(sh, plan: dict):
    """The compose service's containers now (including stopped ones), or None if not readable.
    Not the one-off ones (`docker compose run` leaves them, exited, with the service's labels):
    an old one of those is not the service failing."""
    q = shlex.quote
    cmd = ("ids=$(docker ps -a -q --filter " + q(f"label={C_PROJECT}={plan['project']}") + " --filter "
           + q(f"label={C_SERVICE}={plan['service']}") + " --filter " + q("label=com.docker.compose.oneoff=False")
           + " 2>/dev/null | grep -E '^[0-9a-f]{12,64}$'); "
           "[ -n \"$ids\" ] && docker container inspect --format '" + _STATE + "' $ids 2>/dev/null; true")
    rc, out, _ = await sh(cmd, 40)
    return None if rc is None else parse_state(out)


def _verdict(sts: list, want_id: str) -> tuple:
    """(state, why): "up" (running on `want_id`, healthy or no healthcheck), "wait" (not yet) or
    "bad" (it will not get there: exited, restarting, unhealthy), and the words for it."""
    if not sts:
        return "wait", "no container of the service is there"
    for s in sts:
        if s["status"] in ("exited", "dead"):
            return "bad", f"it exited (code {s['exit']})"
        if s["restarting"] or s["status"] == "restarting" or s["restarts"] > 0:
            return "bad", "it keeps restarting"
        if s["health"] == "unhealthy":
            return "bad", "its healthcheck says unhealthy"
    if any(s["image"] != want_id for s in sts):
        return "wait", "it still runs another image"
    if all(s["status"] == "running" and s["health"] in ("", "healthy") for s in sts):
        return "up", ""
    return "wait", "it is starting (" + ", ".join(sorted({s["health"] or s["status"] for s in sts})) + ")"


async def _wait_up(sh, plan: dict, want_id: str, limit_s: float, settle_s: float, poll_s: float,
                   sleep, clock) -> tuple:
    """(ok, why, containers) — poll the service until it is up on `want_id`, it is bad, or `limit_s`
    has passed. With a healthcheck "healthy" is the answer; without one the container must have
    stayed up for `settle_s`."""
    t0, up_since, sts, why = clock(), None, [], ""
    while True:
        sts = await _service_state(sh, plan)
        if sts is None:
            sts = []
        state, why = _verdict(sts, want_id)
        now = clock()
        if state == "up":
            if any(s["health"] == "healthy" for s in sts):
                return True, "", sts
            up_since = now if up_since is None else up_since
            if now - up_since >= settle_s:
                return True, "", sts
        else:
            up_since = None
            if state == "bad":
                return False, why, sts
        if now - t0 >= limit_s:
            return False, (why or "it did not settle") + f" after {int(limit_s)} s", sts
        await sleep(poll_s)


async def run_update(plan: dict, sh, step=None, scrub=None, health_s: Optional[float] = None,
                     poll_s: Optional[float] = None, settle_s: Optional[float] = None, sleep=None,
                     clock=None) -> dict:
    """The update itself. `sh(cmd, timeout_s)` -> (rc, out, err) runs one command on the machine
    (rc None: no answer). -> {ok, ran, healthy?, new_id?, error?, rolled_back?, lines?}. Quotes the
    machine's own words (compose's last lines, the container's last log lines), never its own."""
    q = shlex.quote
    stp = step or (lambda t: None)
    health_s = HEALTH_S if health_s is None else health_s          # read at the call: a test shortens them
    poll_s = POLL_S if poll_s is None else poll_s
    settle_s = SETTLE_S if settle_s is None else settle_s
    sleep, clock = sleep or asyncio.sleep, clock or time.monotonic
    name, old_id = plan["container"], plan["image_id"]
    keep, pull, up = update_commands(plan)

    stp("reading the running container")
    before = await _service_state(sh, plan)
    if before is None:
        return {"ok": False, "ran": False, "error": "nothing was changed — the machine did not answer"}
    if not before or any(b["image"] != old_id for b in before):
        return {"ok": False, "ran": False, "error": "nothing was changed — the container is not the one that was "
                                                     "proposed any more (it changed, or was updated by hand)"}
    stp("keeping the old image for a rollback")
    rc, out, err = await sh(keep, 60)
    if rc != 0:
        return {"ok": False, "ran": False, "error": "nothing was changed — the old image could not be kept under "
                                                     "its rollback name:\n" + (_said(out, err, 3, scrub) or "no answer")}
    stp("pulling the new image")
    rc, out, err = await sh(pull, PULL_S)
    if rc != 0:
        return {"ok": False, "ran": rc is not None, "error": "nothing was changed — docker compose pull failed:\n"
                + (_said(out, err, 3, scrub) or "no answer")}
    rc, out, err = await sh(f"docker image inspect --format '{{{{.Id}}}}' {q(plan['target'])}", 30)
    new_id = next((x.strip() for x in (out or "").splitlines() if DIGEST.fullmatch(x.strip())), "")
    if rc != 0 or not new_id:
        return {"ok": False, "ran": True, "error": "nothing was changed — the pulled image could not be read:\n"
                + (_said(out, err, 2, scrub) or "no answer")}
    if new_id == old_id:
        return {"ok": False, "ran": True, "error": "nothing was changed — the pull brought the same image "
                                                    "(the registry's tag is back on the one that runs)"}
    stp("recreating the container")
    rc, out, err = await sh(up, UP_S)
    up_said = "" if rc == 0 else (_said(out, err, 3, scrub) or "no answer")
    if rc == 0:
        sts = await _service_state(sh, plan) or []
        if sts and all(s["image"] == old_id and s["status"] == "running" for s in sts):
            return {"ok": False, "ran": True, "rolled_back": False, "error":
                    f"docker compose up did not recreate {name}: it still runs the old image "
                    "(does its compose file use this image tag?). Nothing else was changed."}
        stp("waiting for it to answer")
        ok, why, sts = await _wait_up(sh, plan, new_id, health_s, settle_s, poll_s, sleep, clock)
        if ok:
            return {"ok": True, "ran": True, "new_id": new_id, "healthy": any(s["health"] == "healthy" for s in sts)}
    else:
        why, sts = "docker compose up failed", await _service_state(sh, plan) or []
    return await _roll_back(plan, sh, up, new_id, why, up_said, sts, stp, scrub, (settle_s, poll_s, sleep, clock))


async def _roll_back(plan: dict, sh, up: str, new_id: str, why: str, up_said: str, sts: list, stp, scrub,
                     timing: tuple) -> dict:
    """It did not come up on the new image: its own words first, then the old image back under the tag and
    compose starts it again. -> run_update's answer. `timing`: _wait_up's settle, poll, sleep and clock."""
    q, name, old_id = shlex.quote, plan["container"], plan["image_id"]
    stp("reading its log")
    lines = ""
    cid = next((s["id"] for s in sts if s["image"] == new_id), "") or next((s["id"] for s in sts), "")
    if cid:
        rc, out, err = await sh(f"docker logs --tail {LOG_LINES} {q(cid)} 2>&1", 40)
        lines = _said(out, "", LOG_LINES, scrub) if rc is not None else ""
    said = (f"\ndocker compose said:\n{up_said}" if up_said else "") \
        + (f"\nIts own last log lines:\n{lines}" if lines else "\nIt wrote no log line.")
    stp("rolling back")
    back = await sh(f"docker tag {q(plan['base'] + ':' + ROLLBACK_TAG)} {q(plan['target'])}", 60)
    if back[0] != 0:
        return {"ok": False, "ran": True, "rolled_back": False, "error":
                f"{name} did not come up ({why}), and the old image could not be put back:\n"
                + (_said(back[1], back[2], 2, scrub) or "no answer") + said}
    rc, out, err = await sh(up, UP_S)
    if rc != 0:
        return {"ok": False, "ran": True, "rolled_back": False, "error":
                f"{name} did not come up ({why}); putting the old one back failed:\n"
                + (_said(out, err, 3, scrub) or "no answer") + said}
    ok2, why2, _ = await _wait_up(sh, plan, old_id, ROLLBACK_HEALTH_S, *timing)
    if ok2:
        return {"ok": False, "ran": True, "rolled_back": True, "error":
                f"{name} did not come up on the new image ({why}) — rolled back: the old one runs again" + said}
    return {"ok": False, "ran": True, "rolled_back": False, "error":
            f"{name} did not come up ({why}), and the old image did not come back either ({why2}) — "
            "look at it by hand" + said}
