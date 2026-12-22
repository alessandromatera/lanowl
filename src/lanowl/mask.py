"""Secrets out of what a device, a router or a container prints, before the model, a record or
Telegram has it.

A value is recognised by its setting's name (`key`, `wpa2-pre-shared-key`, `DB_PASSWORD`), a
password hash by its shape, a login's own password wherever it appears. So what is masked must
still have its name beside it: a command that could print a value alone is not on the owl's
read-only list (devcmd.py).
"""
from __future__ import annotations

import re

# A setting whose name says it is secret, in the forms devices print them: `key=v`, `key: v`,
# `"key": "v"`, `option key 'v'` (OpenWrt's files), `PrivateKey = v` (WireGuard), `--password v`
# and `password v` at a line's start; a URL's password, a Bearer or Basic credential; a table's
# column of them (RouterOS's `/ppp secret print`: PASSWORD).
# Each name is tried from its start only (?<!…): from every letter of a long run, it took minutes.
_WORDS = (r"[\w.-]*?(?:pass(?:word|wd|phrase)?|pwd|secret|psk|private[-_]?key|pre[-_]?shared[-_]?key"
          r"|(?:api|auth|access|session|license)[-_]?key|(?<![a-z])key(?:-?\d+)?"
          r"|(?<![a-z])pin|token|community|r[01]kh)")         # r0kh, r1kh: 802.11r, a key inside
_SECRET = r"(?<![\w.-])" + _WORDS
_SQ = r"'(?:[^'\n]|'\\'')*'"                     # uci writes a ' inside a value as '\''
_DQ = r"\"(?:[^\"\\\n]|\\.)*\""


def _value(nxt: str) -> str:
    """A value: quoted, or bare. A bare one goes on past a , ; } or ] unless what follows is the
    next setting (`nxt`) or the text's own punctuation (`}, `): a password with a comma must not
    leave its tail behind."""
    return ("(" + _DQ + "|" + _SQ + r"(?:[ \t]+" + _SQ + r")*|(?:[^\s,;}\]]|[,;}\]](?!" + nxt
            + r"|[,;}\]]{0,3}(?:\s|$)))+)")


_EQ = _value(r"[\"']?[\w.-]*\s*=")                    # a=1,b=2
_COLON = _value(r"([\"'])[\w. -]*\3\s*:")            # {"a":1,"b":2}
_SET_RE = re.compile(r"(?i)(\"?" + _SECRET + r"\"?\s*=\s*)" + _EQ)
_YAML_RE = re.compile(r"(?i)(\"?" + _SECRET + r"\"?\s*:\s*)" + _COLON)
_OPT_RE = re.compile(r"(?i)(\b(?:option|list)\s+" + _SECRET + r"\s+)" + _EQ)
_PAIR_RE = re.compile(r"(?im)(^[ \t]*(?:pass(?:word|wd)?|pwd|secret|token|psk|key|"
                      r"(?:api|auth)[-_]?key)[ \t]+)(" + _DQ + "|" + _SQ + r"|\S+)")
# a program's flag and the word after it, also as two items of a JSON list: --requirepass v,
# "--requirepass", "v"
_FLAG_RE = re.compile(r"(?i)((?<![\w.-])--?" + _WORDS + r"[ \t]+)(" + _DQ + "|" + _SQ + r"|\S+)")
_FLAGS_RE = re.compile(r"(?i)(\"--?" + _WORDS + r"\"\s*,\s*\")((?:[^\"\\\n]|\\.)+)(?=\")")
_WRAP_RE = re.compile(r"\\\r?\n[ \t]*")           # RouterOS's export breaks a long line, a value too
# a whole setting inside quotes, as an environment is listed: "DB_PASSWORD=a b,c"
_ENV_RE = re.compile(r"(?i)(\"" + _SECRET + r"=)((?:[^\"\\\n]|\\.)+)(?=\")")
_ENV1_RE = re.compile(r"(?i)('" + _SECRET + r"=)([^'\n]+)(?=')")
_URL_RE = re.compile(r"(?i)((?<![\w+.-])[a-z][\w+.-]*://[^\s:/@]*:)([^\s@/]+)(?=@)")
_HEAD_RE = re.compile(r"^ *(?:# +)?[A-Z][A-Z0-9-]*(?: +[A-Z][A-Z0-9-]*)* *$")   # one column too
_AUTH_RE = re.compile(r"(?i)(\b(?:bearer|basic)\s+)([\w.~+/=-]{8,})")
_HASH_RE = re.compile(r"\$(?:1|2[aby]?|5|6|y|apr1)\$[^\s:\"']+")
_SUDO_PWD = re.compile(r"\bTTY=\S+ ; PWD=(/[^;]*) ; USER=")
_SECRET_NAME = re.compile(r"(?i)" + _SECRET)


def secret_name(name: str) -> bool:
    """A setting's name that says its value is secret: key, private_key, sae_password, wps_pin."""
    return bool(_SECRET_NAME.fullmatch(name or ""))


def secret_field(name: str) -> bool:
    """secret_name for a table's column or a row's field, where a PUBLIC-KEY is just that."""
    return secret_name(name) and not name.lower().startswith("public")


def _hide(m) -> str:
    v = m.group(2)
    if v.rstrip("\"'") == "***":                     # masked already
        return m.group(0)
    q = v[0] if v[:1] in ("'", '"') else ""
    return m.group(1) + q + "***" + q


def _mask_columns(text: str) -> str:
    """Under a table's header, the cells of a secret column (PASSWORD, PRIVATE-KEY) become ***.
    A blank line ends the table."""
    lines, cols = text.split("\n"), None
    for n, raw in enumerate(lines):
        ln, cr = (raw[:-1], "\r") if raw.endswith("\r") else (raw, "")     # RouterOS ends in \r\n
        if _HEAD_RE.match(ln):
            heads = [(m.start(), m.group()) for m in re.finditer(r"[A-Z#][A-Z0-9-]*", ln)]
            cols = [(s, heads[k + 1][0] if k + 1 < len(heads) else None)
                    for k, (s, h) in enumerate(heads)
                    if secret_field(h.lower())] or None
        elif not ln.strip():
            cols = None
        elif cols:
            for s, e in cols:
                cell = ln[s:e] if e else ln[s:]
                if cell.strip():
                    ln = ln[:s] + "***".ljust(len(cell)) + (ln[e:] if e else "")
            lines[n] = ln + cr
    return "\n".join(lines)


def mask_secrets(text: str, also=()) -> str:
    """The text with every secret's value replaced by ***: by its setting's name, a password
    hash by its shape, and the strings in `also` (the login's own password, a token) wherever
    they appear."""
    text = _WRAP_RE.sub("", text)
    for s in also:
        if s and len(s) >= 4:
            text = text.replace(s, "***")
    text = _URL_RE.sub(lambda m: m.group(1) + "***", text)
    text = _AUTH_RE.sub(lambda m: m.group(1) + "***", text)
    text = _ENV_RE.sub(r"\1***", text)
    text = _ENV1_RE.sub(r"\1***", text)
    text = _FLAGS_RE.sub(r"\1***", text)
    text = _OPT_RE.sub(_hide, text)
    text = _SET_RE.sub(_hide, text)
    text = _YAML_RE.sub(_hide, text)
    text = _PAIR_RE.sub(_hide, text)
    text = _FLAG_RE.sub(_hide, text)
    text = _mask_columns(text)
    return _HASH_RE.sub("$***", text)


# "name":"v", as JSON in a command line: quoted, so no `NOPASSWD: ALL` is one
_JSON_RE = re.compile(r"(?i)(([\"'])" + _WORDS + r"\2[ \t]*:[ \t]*\2)((?:\\.|(?!\2).)+)")
_JSON2_RE = re.compile(r"(?i)((\\[\"'])" + _WORDS + r"\2[ \t]*:[ \t]*\2)((?:\\\\\\[\"']|\\\\\\\\|(?!\2).)+)")   # inside "..."
# RouterOS names here WHOSE key is trusted, not a key
_KEY_NAMES = re.compile(r"^/(?:ip[ /]ipsec|user[ /]ssh-keys)\b")


def mask_settings(text: str) -> str:
    """mask_secrets for a machine's configuration, which is compared from one day to the next: only
    a value SET by a secret's name (`DB_PASSWORD=v`, `--password v`, `"password":"v"`) or sent as a
    login. Not `name: v`, which in sudo's rules is `NOPASSWD: ALL`, nor a public key: those are the
    change somebody has to see."""
    return "\n".join(map(_mask_setting, text.split("\n")))


def _mask_setting(text: str) -> str:
    names = bool(_KEY_NAMES.match(text))

    def hide(m) -> str:
        name = m.group(1).lower()
        return m.group(0) if "public" in name or names and name.rstrip("= ").endswith("key") else _hide(m)
    text = _URL_RE.sub(lambda m: m.group(1) + "***", text)
    text = _AUTH_RE.sub(lambda m: m.group(1) + "***", text)
    for rx in (_ENV_RE, _ENV1_RE, _FLAGS_RE):
        text = rx.sub(r"\1***", text)
    for rx in (_JSON_RE, _JSON2_RE):
        text = rx.sub(lambda m: m.group(0) if "public" in m.group(1).lower() else m.group(1) + "***", text)
    return _FLAG_RE.sub(hide, _SET_RE.sub(hide, text))


def mask_log(line: str) -> str:
    """mask_secrets for a line of a log. A sudo line's PWD= is the folder the command ran in, and
    that is worth reading: it stays."""
    m = _SUDO_PWD.search(line)
    if m is None:
        return mask_secrets(line)
    return mask_secrets(line[:m.start(1)]) + m.group(1) + mask_secrets(line[m.end(1):])


def mask_data(v, also=()):
    """mask_secrets for an answer that is data (a router's JSON rows): the value of a field named
    like a secret, or in `also`, is ***, and a string is masked as text."""
    if isinstance(v, dict):
        return {k: "***" if x and isinstance(x, (str, int)) and not isinstance(x, bool)
                and (k in also or secret_field(str(k))) else mask_data(x, also)
                for k, x in v.items()}
    if isinstance(v, (list, tuple)):
        return [mask_data(x, also) for x in v]
    return mask_secrets(v) if isinstance(v, str) else v
