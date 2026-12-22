"""A Reolink camera's or NVR's firmware, against Reolink's own download list for its exact hardware.

Read only: the device's model, hardware and version come from its `GetDevInfo` (updates.py), the list
from reolink.com. lanowl never installs firmware: `reolink_steps` says how the owner does. `http` is
updates.py's capped request and `rec` its record, where both lists are kept a while.
"""
from __future__ import annotations

import html
import json
import re
import time
from typing import Optional

from .esxi import esxi_date

# Reolink's download centre: its list of models and hardware versions, then one hardware's firmware
REOLINK_HW = "https://reolink.com/wp-json/reo-v2/download/hardware-version/selection-list"
REOLINK_FW = "https://reolink.com/wp-json/reo-v2/download/firmware/?dlProductId={p}&hardwareVersion={h}&lang=en"
REOLINK_CAP = 2 << 20
REOLINK_HW_S = 7 * 86400           # the hardware list, read at most once a week
REOLINK_FW_S = 6 * 3600            # one hardware's firmware list
REOLINK_ROWS_MAX = 5000
# a fix named in Reolink's notes — not "security" alone: "password recovery via security email"
# is a feature
REOLINK_SEC = re.compile(r"CVE-\d{4}-\d{3,}|vulnerab|security (?:fix|patch|issue|flaw|hole|risk|bug|update|"
                         r"vulnerab|enhancement|improvement)|(?:fix|patch|resolv|address|improv|enhanc|strength)"
                         r"\w* [^.\n]{0,40}\bsecurity\b(?! (?:email|question|code|mode|camera|system|light))", re.I)
REOLINK_URL = re.compile(r"https://(?:home-cdn\.reolink\.us|(?:[a-z0-9-]+\.)?reolink\.com)/[A-Za-z0-9/._~%+-]{1,400}")
REOLINK_VERSION = re.compile(r"v?\d{1,4}(?:\.\d{1,6}){1,5}(?:_\d{1,10})?")


def reolink_norm(s: str) -> str:
    """A Reolink model or hardware name as their list and a device's own GetDevInfo both match
    it: without what is in brackets, without spaces, lower case ("RLN16-410 (NVR)" = "RLN16-410")."""
    s = re.sub(r"[(（][^)）]{0,60}[)）]", "", str(s or ""))
    return s.replace(" ", "").lower()


def parse_reolink_hw(js) -> list:
    """Reolink's hardware list as [{"hid", "pid", "model", "hw"}]; [] when it is not one."""
    rows = (js or {}).get("data") if isinstance(js, dict) else None
    out = []
    for d in rows if isinstance(rows, list) else []:
        if not isinstance(d, dict) or not isinstance(d.get("dlProduct"), dict):
            continue
        hid, pid = d.get("id"), d["dlProduct"].get("id")
        if not isinstance(hid, int) or not isinstance(pid, int):
            continue
        out.append({"hid": hid, "pid": pid, "model": str(d["dlProduct"].get("title") or "")[:80],
                    "hw": str(d.get("title") or "")[:80]})
        if len(out) >= REOLINK_ROWS_MAX:
            break
    return out


def reolink_match(rows: list, model: str, hw: str) -> Optional[tuple]:
    """(product id, hardware id) of a device's model and hardware in Reolink's list."""
    m, h = reolink_norm(model), reolink_norm(hw)
    if not m or not h:
        return None
    hit = next((r for r in rows if reolink_norm(r["model"]) == m and reolink_norm(r["hw"]) == h), None)
    return (hit["pid"], hit["hid"]) if hit else None


def rlk_key(v: str) -> tuple:
    """A Reolink version, compared number by number, its build date last
    ("v3.2.0.300_24060601" → (3, 2, 0, 300, 24060601))."""
    return tuple(int(x) for x in re.findall(r"\d+", v or "")[:7])


def _notes_text(s: str) -> str:
    s = re.sub(r"<[^<>]{0,300}>", "\n", html.unescape(str(s or "")[:60000]))
    s = "\n".join(" ".join(ln.split()) for ln in s.splitlines())
    return re.sub(r"\n{2,}", "\n", s).strip()[:2000]


def parse_reolink_fw(js, hw: str) -> list:
    """One hardware's firmware in Reolink's list, newest first: [{"version", "date", "url",
    "notes"}]. Only what is for that hardware, with a version lanowl can read."""
    data = (js or {}).get("data") if isinstance(js, dict) else None
    out = []
    for blk in data if isinstance(data, list) else []:
        for f in (blk.get("firmwares") if isinstance(blk, dict) else None) or []:
            if not isinstance(f, dict):
                continue
            v = str(f.get("version") or "").strip()
            if not REOLINK_VERSION.fullmatch(v):
                continue
            hv = f.get("hardwareVersion")
            hv = hv[0] if isinstance(hv, list) and hv else hv
            if isinstance(hv, dict) and reolink_norm(hv.get("title")) != reolink_norm(hw):
                continue
            ts = f.get("updated_at")
            date = (time.strftime("%Y-%m-%d", time.gmtime(ts / 1000))
                    if isinstance(ts, (int, float)) and 0 < ts < 4e12 else "")
            url = str(f.get("url") or "")
            out.append({"version": v, "date": date,
                        "url": url if REOLINK_URL.fullmatch(url) else "",
                        "notes": _notes_text(f.get("new") or f.get("note") or "")})
    return sorted(out, key=lambda x: rlk_key(x["version"]), reverse=True)


def reolink_words(h: dict) -> str:
    """"firmware v3.1.0.200_24010101 → v3.2.0.300_24060601 (6 Jun 2024)", and whether its notes
    name a security fix."""
    lat = h.get("rlk_latest") or {}
    return (f"firmware {h.get('firmware')} → {lat.get('version')}"
            + (f" ({esxi_date(lat['date'])})" if lat.get("date") else "")
            + (" — its notes name a security fix" if lat.get("security") else ""))


def reolink_steps(h: dict, ip: str) -> list:
    """How to update a Reolink by hand, for its sheet. lanowl never installs firmware."""
    lat = h.get("rlk_latest") or {}
    nvr = str(h.get("channels") or "") not in ("", "0", "1", "None")
    out = []
    if lat.get("url"):
        out.append({"text": f"Download {lat.get('version')} for the {h.get('model')} (hardware "
                            f"{h.get('hardware')}) from Reolink and unzip it: inside is the .pak file.",
                    "link": lat["url"]})
    else:
        out.append({"text": f"Download {lat.get('version')} for the {h.get('model')} (hardware "
                            f"{h.get('hardware')}) from Reolink's download centre and unzip it: inside is the .pak file."})
    out.append({"text": f"Open its web page (http://{ip}) or the Reolink app, find the firmware upgrade "
                        "in its system settings, choose the .pak file and start it."})
    out.append({"text": "Leave it powered while it upgrades: it restarts by itself when done."
                        + (" Its cameras stop recording for those minutes." if nvr else "")})
    out.append({"text": "Then lanowl reads its new version at the next morning check, or at Check now.",
                "note": True})
    return out


def merge_models(fs: list) -> list:
    """Reolink findings for the same model, hardware and firmware as ONE item: several cameras
    on the same version are one thing to do, said once."""
    out, by = [], {}
    for f in fs:
        g = f.get("group")
        if not g:
            out.append(f)
            continue
        if g in by:
            by[g]["names"].append(f["_name"])
            continue
        by[g] = {**f, "names": [f["_name"]]}
        out.append(by[g])
    for f in out:
        if f.get("group") and len(f["names"]) > 1:
            n = f["names"]
            f["text"] = (f"Reolink {f['model']}, {len(n)} devices ({', '.join(n[:6])}"
                         + (f" and {len(n) - 6} more" if len(n) > 6 else "") + f"): {f['words']}")
            f["ip"] = ""
    return [{k: v for k, v in f.items() if k not in ("names",)} for f in out]


# --- asking Reolink -------------------------------------------------------------------------
async def _json(http, url: str):
    st, _, body = await http("GET", url, cap=REOLINK_CAP)
    if st != 200:
        return st, None
    try:
        return st, json.loads(body.decode("utf-8", "replace"))
    except (ValueError, RecursionError):
        return st, None


async def firmware_level(http, rec: dict, model: str, hw: str, fw: str) -> dict:
    """A Reolink's firmware against Reolink's download list for its exact hardware:
    {"rlk_table": why it could not be judged, "rlk_latest": the newer one or None,
    "rlk_newest"}. Both lists are kept a while; the last good one when Reolink does not answer."""
    c = rec.setdefault("reolink_hw", {})
    if not c.get("rows") or time.time() - float(c.get("ts") or 0) > REOLINK_HW_S:
        st, js = await _json(http, REOLINK_HW)
        rows = parse_reolink_hw(js)
        if rows:
            c.update(rows=rows, ts=time.time())
        elif not c.get("rows"):
            return {"rlk_table": f"Reolink's download list did not answer{f' (HTTP {st})' if st else ''}"}
    m = reolink_match(c["rows"], model, hw)
    if m is None:
        return {"rlk_table": f"Reolink's download list has no {model} with hardware {hw}"}
    fc = rec.setdefault("reolink_fw", {})
    k = f"{m[0]}:{m[1]}"
    hit = fc.get(k)
    if not hit or time.time() - float(hit.get("ts") or 0) > REOLINK_FW_S:
        st, js = await _json(http, REOLINK_FW.format(p=m[0], h=m[1]))
        fws = parse_reolink_fw(js, hw)
        if fws:
            hit = fc[k] = {"list": fws[:5], "ts": time.time()}
        elif not hit:
            return {"rlk_table": f"Reolink lists no firmware lanowl can read for the {model} ({hw})"}
    newest = hit["list"][0]
    lat = None
    if rlk_key(newest["version"]) > rlk_key(fw):
        lat = {**newest, "security": bool(REOLINK_SEC.search(newest.get("notes") or ""))}
    return {"rlk_table": "", "rlk_newest": newest["version"], "rlk_latest": lat}
