"""Talking to lanowl: questions and a few commands over its own Telegram bot.

The model has read-only tools, the history, the router's log and the logbook; this is where
the owner asks it things, on lanowl's own bot:

    /status   what is true right now, instantly, no model involved
    /audit    a full audit with a digest (the dashboard's 'Audit now'); /check still works
    /security what matters, from every check, by severity (the Security tab's list)
    /sites    every site (the main one, the VPN hub, remote ones): up, down, unknown devices
    /week     the weekly review, now
    /reboot   reboot a device (reboot.py) — answered with the Approve button
    /updates  what is waiting to be updated, pending reboots, known vulnerabilities
    /upgrade  update a machine: a Linux host (apt) or a MikroTik
    /backups  the machines' backups on the store (backups.py)
    /pause    stop watching a device switched off on purpose (pause.py)
    /resume   watch it again;  /paused  what is paused
    /memory   the model's notes (memory.py); /remember and /forget change them directly
    /model    the owner's switch for the local model: /model off, /model on (Lanowl.set_model)
    /password the dashboard's password (login.py), the same way
    /new      start a new conversation
    anything else is a question, answered by the model with the same read-only tools

A Telegram chat is a conversation, like the dashboard's: a question carries
the last few exchanges (TG_TURNS), until /new or TG_IDLE_S of silence. And the owner's
questions — here and on the dashboard — may write the model's memory.

The same questions can arrive on MQTT (`lanowl/ask`, answered on `lanowl/answer`), and from
the dashboard's Ask tab, where they are a conversation (conversations.py).

The model is one at a time: a question asked while the hourly audit is thinking waits for it
and says so, rather than fighting it for the GPU. Answers are the model's and say so; the
deterministic report, the alerts and the gate are exactly as they were.

While it works, the chat shows what the dashboard's Ask shows — what it is doing, each check
in words, the end of its thinking — in one message it keeps editing, with a Stop button; the
answer comes as a message of its own and that one is deleted (LiveReply).
"""
from __future__ import annotations

import asyncio
import contextlib
import logging
import secrets
import time
from typing import Optional

from .conversations import apply_event
from .login import MAX_LEN, MIN_LEN, WAIT_S as PW_WAIT_S, hash_password
from .memory import strip_footer
from .model import NO_MODEL, num, parse_json
from .pause import find_devices
from .prompts import (CALL_ANSWER, QA_SYSTEM, QA_SYSTEM_CHAT, QA_SYSTEM_TELEGRAM, build_qa_context,
                      investigation_brief, owl_question, with_actions, with_device_commands,
                      with_device_reads, with_memory_tools, with_shell)
from .report import OWL_MARK, _clock, _html, blabel, format_digest, label, plural
from .sinks import telegram_call, telegram_direct
from .updates import tg_item

log = logging.getLogger("lanowl.chat")

TG_RECORD = "telegram_conv"
TG_TURNS = 6              # earlier exchanges a Telegram question carries
TG_IDLE_S = 6 * 3600      # ...unless the last one is older than this: then it starts over
TG_CHARS = 2500           # each earlier answer cut to this
REPLY_CHARS = 3000        # the message a question replies to, as the owl is shown it

HELP = ("🦉 <b>lanowl</b> — ask me anything about the network, in any words.\n"
        "e.g. <i>why did the internet drop last night?</i> · <i>how has the boiler been this "
        "week?</i> · <i>who joined the guest Wi-Fi today?</i>\n\n"
        "/status — the network right now (instant)\n"
        "/audit — a full audit and digest (the dashboard's Audit now)\n"
        "/security — what matters, from every check, by severity\n"
        "/sites — every site: the main one, the VPN hub, the remote ones\n"
        "/week — the weekly review, now\n"
        "/reboot <i>device</i> — restart it (you approve with the button)\n"
        "/updates — updates, pending reboots, known vulnerabilities\n"
        "/backups — the machines' backups on the store\n"
        "/upgrade <i>machine</i> — update it (you approve)\n"
        "/pause <i>device</i> — no alerts for something you switched off, still pinged "
        "(e.g. <i>/pause tv, boiler</i>)\n"
        "/resume <i>device</i> | all — its alerts back on · /paused — what is paused\n"
        "/memory — what I remember · /remember <i>text</i> · /forget <i>number</i>\n"
        "/model on | off — the local model (off: no diagnoses, answers or reviews; alerts "
        "and digests go on)\n"
        "/password — set the dashboard's password (when config.yaml has none)\n"
        "/new — a new conversation (I keep the last few questions for 6 hours)\n\n"
        "<i>Ask and I dig in myself: mtr, DNS, TLS, scans, ARP, a packet capture, the tunnels, "
        "another LAN host, the VPN hub, the remote sites' routers (a ping, their DHCP, a speed "
        "test) — whatever the question needs, listed under my answer. I can read everything "
        "lanowl keeps: updates, the security review, what I sent you and why a digest was held "
        "back. Changing something — restarting a service, rebooting a device — I can only "
        "propose; it runs when you press the button. Pausing changes what I watch. Tell me to remember, change or forget "
        "something and I will — every note I save is printed under my answer.</i>")


# what on_telegram and _command answer (`/pin`: gone, and still answered)
COMMANDS = ("/start", "/help", "/status", "/audit", "/check", "/security", "/sites", "/week", "/reboot",
            "/updates", "/upgrade", "/backups", "/pause", "/resume", "/paused", "/memory", "/remember",
            "/forget", "/model", "/password", "/pin", "/new")
MQTT_WAITING = 3      # questions on lanowl/ask waiting for the model at once, as the dashboard's
NO_TIME = "the model did not answer in time"      # why there is no answer, when nothing else says

WAIT_TEXT = "⏳ I'm in the middle of the hourly audit — your answer follows as soon as it's done."
LIVE_EDIT_S = 3.0     # the working message is edited at most this often (Telegram: ~1/s a chat)
LIVE_TICK_S = 10.0    # ...and at least this often, for its clock, when nothing else moved
LIVE_DRAFT = 1200     # the end of the text being written that it shows
LIVE_MAX = 3900       # under Telegram's 4096: the oldest checks give way first
LIVE_POLL_S = 1.0     # how often it looks whether there is something new to show


def _mmss(s: float) -> str:
    s = max(0, round(s))
    return f"{s // 60}:{s % 60:02d}"


def _cut(text: str, n: int) -> str:
    text = str(text or "").strip()
    return text if len(text) <= n else text[:n].rstrip() + " […]"


def _took(s: float) -> str:
    """How long an answer took, written as the dashboard writes it (index.html dur)."""
    s = max(0, round(s))
    if s < 90:
        return f"{s}s"
    if s < 5400:
        return f"{round(s / 60)}m"
    return f"{s // 3600}h{round(s % 3600 / 60):02d}"


async def _within(aw, limit_s: float, paused):
    """`aw` under a time limit that stands still while `paused()` grows — the seconds the
    answer spent waiting for the owner to approve a command (devcmd.py): an approval taken
    at minute four must not leave the owl no time to read what came back. TimeoutError past
    it; cancelling the caller cancels `aw`."""
    task = asyncio.ensure_future(aw)
    t0 = time.monotonic()
    try:
        while True:
            left = t0 + limit_s + paused() - time.monotonic()
            if left <= 0:
                task.cancel()
                with contextlib.suppress(asyncio.CancelledError, Exception):
                    await task
                raise asyncio.TimeoutError
            done, _ = await asyncio.wait({task}, timeout=min(left, 5))
            if done:
                return task.result()
    except asyncio.CancelledError:
        task.cancel()
        raise


class LiveReply:
    """An answer being written, shown in the chat the way the dashboard's Ask shows it: one
    message kept edited — what the owl is doing and for how long, each check in words, the end
    of its thinking, the text so far — with a Stop button. The answer goes out as a message of
    its own (an edit never buzzes the phone, and an answer minutes later should), then this one
    is deleted; its checks stay under the answer, folded (`checks`).

    Every Telegram call here is one try: a working message that could not be sent or edited
    costs a glimpse of the work, never the answer."""

    def __init__(self, chat: "Chat", chat_id: str, head: str = ""):
        self.chat = chat
        self.chat_id = str(chat_id or (chat.cfg.get("telegram") or {}).get("chat_id") or "")
        self.head = head                    # above it, what this answer is: "🔎 Investigation #4"
        self.t: dict = {"phase": "queued", "steps": [], "ts": time.time()}
        self.key = secrets.token_urlsafe(6)          # its Stop button's
        self.mid: Optional[int] = None               # the working message, once sent
        self.task: Optional[asyncio.Future] = None   # the answer, which Stop cancels
        self.stopped = False
        self._shown = ""
        self._edit_ts = 0.0
        self._hold = 0.0                    # Telegram said to wait until then (429)
        self._ticker: Optional[asyncio.Future] = None

    def on_event(self, kind: str, *args):
        apply_event(self.t, self.chat.a.inv, kind, *args)

    def _phase(self) -> str:
        """Where the answer is, in the dashboard's words (index.html phaseText)."""
        t, a = self.t, self.chat.a
        if t["phase"] == "queued" and a._llm_lock.locked():
            audit = getattr(a, "_audit_task", None)
            return ("Waiting for the hourly audit to finish" if audit is not None and not audit.done()
                    else "Waiting — the owl is busy with another question")
        if t["phase"] == "checking":
            return "Checking"
        if t["phase"] == "writing":
            return "Writing"
        return "Thinking about what it found" if t["steps"] else "Thinking"

    def _text(self, clock: bool = True) -> str:
        t = self.t
        top = f"🦉 <b>{self._phase()}…</b>"
        if clock:
            top += " " + _mmss(time.time() - (t.get("started") or t["ts"]))
        steps = t["steps"]
        now = t["phase"] == "checking"
        lines = [f"{'🔄' if now and i == len(steps) - 1 else OWL_MARK} {_html(s['text'])}"
                 for i, s in enumerate(steps)]
        tail = []
        if t["phase"] == "thinking" and t.get("think"):
            tail.append("<i>…" + _html(" ".join(t["think"][-150:].split())) + "</i>")
        d = t.get("draft") or ""
        if d:
            tail.append(("…" if len(d) > LIVE_DRAFT else "") + _html(d[-LIVE_DRAFT:].lstrip()) + "▍")
        head = [self.head] if self.head else []
        cut = 0
        while True:
            more = [f"{OWL_MARK} …{plural(cut, 'earlier check')}"] if cut else []
            out = "\n".join(head + [top] + more + lines[cut:] + tail)
            if len(out) <= LIVE_MAX or cut >= len(lines):
                return out
            cut += 1

    def _markup(self) -> dict:
        return {"inline_keyboard": [[{"text": "⏹ Stop", "callback_data": f"ask:s:{self.key}"}]]}

    async def open(self) -> bool:
        """Send the working message — silently: the owner has just asked, the answer buzzes."""
        if self.chat.a.no_telegram or not self.chat_id:
            return False
        r = await telegram_call(self.chat.cfg, "sendMessage", {
            "chat_id": self.chat_id, "text": self._text(), "parse_mode": "HTML",
            "disable_web_page_preview": True, "disable_notification": True,
            "reply_markup": self._markup()}, timeout_s=10)
        try:
            self.mid = int(r["result"]["message_id"]) if r and r.get("ok") else None
        except (KeyError, TypeError, ValueError):
            self.mid = None
        if self.mid is None:
            log.info("telegram chat: no working message (%s)",
                     str((r or {}).get("description") or "no answer")[:160])
            return False
        self.chat._live[self.key] = self
        self._shown, self._edit_ts = self._text(clock=False), time.time()
        self._ticker = asyncio.ensure_future(self._tick())
        return True

    async def _tick(self):
        try:
            while self.mid is not None:
                await asyncio.sleep(LIVE_POLL_S)
                now = time.time()
                if now < self._hold:
                    continue
                body, gap = self._text(clock=False), now - self._edit_ts
                if (body != self._shown and gap >= LIVE_EDIT_S) or gap >= LIVE_TICK_S:
                    await self._edit(body)
        except asyncio.CancelledError:
            pass

    async def _edit(self, body: str):
        self._edit_ts = time.time()
        r = await telegram_call(self.chat.cfg, "editMessageText", {
            "chat_id": self.chat_id, "message_id": self.mid, "text": self._text(),
            "parse_mode": "HTML", "disable_web_page_preview": True,
            "reply_markup": self._markup()}, timeout_s=10)
        if r is None:
            return                           # the path: the next tick tries again
        desc = str(r.get("description") or "")
        if r.get("ok") or "not modified" in desc:
            self._shown = body
            return
        wait = (r.get("parameters") or {}).get("retry_after")
        if wait:
            self._hold = time.time() + float(wait)
            return
        self._shown = body                   # refused as it is: tried again once there is more to show
        log.info("telegram chat: working message not edited: %s", desc[:160])
        if "not found" in desc or "can't be edited" in desc:
            self.mid = None                  # deleted in the chat: nothing left to edit

    def stop(self) -> str:
        """Its Stop button: cancel the answer, which closes the stream to Ollama and hands the
        model back (as the dashboard's Stop)."""
        if self.task is None or self.task.done():
            return "That answer is already finished."
        self.stopped = True
        self.task.cancel()
        return "Stopping."

    def ended(self, text: Optional[str]) -> str:
        """The answer's own message: the model's words under the owl's mark, "Stopped" when it was
        (with what it had already written in the memory), and its checks folded below."""
        note = f"\n\n{_html(self.t['noted'])}" if self.stopped and self.t.get("noted") else ""
        if not text:
            return "⏹ Stopped before it answered." + note + self.checks()
        return ("🦉 " + _html(text) + ("\n\n<i>Stopped.</i>" if self.stopped else "") + note + self.checks())

    def checks(self) -> str:
        """The checks it made, folded under the answer: the dashboard's "5 checks · 2m"."""
        t, steps = self.t, self.t["steps"]
        if not steps:
            return ""
        n = len(steps)
        took = _took(time.time() - (t.get("started") or t["ts"]))
        return (f"\n\n<blockquote expandable>{plural(n, 'check')} · {took}\n"
                + "\n".join(f"{OWL_MARK} {_html(s['text'])}" for s in steps) + "</blockquote>")

    async def close(self):
        """No more edits, and the working message deleted: called once the answer is in the
        chat."""
        self.chat._live.pop(self.key, None)
        if self._ticker is not None:
            self._ticker.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._ticker           # no edit still on its way after the delete
        mid, self.mid = self.mid, None
        if mid is None:
            return
        for _ in range(2):
            r = await telegram_call(self.chat.cfg, "deleteMessage",
                                    {"chat_id": self.chat_id, "message_id": mid}, timeout_s=10)
            if r is not None:
                if not r.get("ok"):
                    log.info("telegram chat: working message not deleted: %s",
                             str(r.get("description") or "")[:160])
                return


def _more(n: int, where: str = "") -> list:
    """The last line of a list that was cut: how many it leaves out. [] when none."""
    return [f"…and {n} more{where}"] if n > 0 else []


def _stack(items: list) -> str:
    """Items as one Telegram section: one-line items on consecutive lines, an item of several
    lines on its own with a blank line around it."""
    out: list = []
    for it in items:
        if out and "\n" not in it and "\n" not in out[-1]:
            out[-1] += "\n" + it
        else:
            out.append(it)
    return "\n\n".join(out)


class Chat:
    def __init__(self, lanowl):
        self.a = lanowl
        self.cfg = lanowl.cfg
        self.answering = 0          # answers being written now (a restart stops them: Settings says so)
        q = (self.cfg.get("telegram", {}) or {}).get("chat") or {}
        self.max_wall_s = num(q.get("answer_max_wall_s"), 420)
        # a question's agent loop; None = model.max_tool_iters, the audit's
        self.max_iters = num(q.get("max_iters"), 0, int) or None
        sess = ((self.cfg.get("actions") or {}).get("session") or {})
        self.session_wall_s = num(sess.get("turn_max_s"), 900)
        self.session_iters = num(sess.get("max_iters"), 24, int)
        self._tasks: set = set()
        self._tg: dict = {}       # chat_id -> {"turns": [{"q", "a", "ts"}]}
        self._live: dict = {}     # Stop button key -> the LiveReply it stops
        self._mqtt: set = set()   # questions of lanowl/ask not answered yet
        try:
            rec = lanowl.state.load_record(TG_RECORD) or {}
            self._tg = {str(k): v for k, v in (rec.get("chats") or {}).items()
                        if isinstance(v, dict)}
        except Exception:
            log.warning("telegram conversations unreadable, starting fresh", exc_info=True)

    # --- inbound ------------------------------------------------------------
    async def on_telegram(self, text: str, chat_id: str, message_id=None,
                          reply: Optional[dict] = None):
        """A message from somebody TelegramPoller listens to. `reply`: the message this one
        replies to (sinks.reply_of) — a question's context."""
        words = text.split(None, 1)
        cmd = words[0].split("@")[0].lower() if text.startswith("/") else ""
        arg = words[1] if cmd and len(words) > 1 else ""
        lg = getattr(self.a, "login", None)
        asked = lg.waiting.pop(str(chat_id), None) if lg is not None else None
        # one that starts with / is still the password asked for, unless it is a command
        if asked and cmd not in COMMANDS and time.time() - asked < PW_WAIT_S:
            log.info("telegram chat: the password /password asked for (not logged)")
            await self._password_set(text, chat_id, message_id)
            return
        log.info("telegram chat: %s", (cmd if cmd in COMMANDS else "an unknown command") if cmd else
                 f"question ({len(text)} chars"
                 + (f", a reply to {'lanowl' if reply.get('bot') else 'you'}" if reply else "") + ")")
        if not cmd:
            # Its own task: the poller must keep reading (a /status right after a question
            # should not wait minutes behind it).
            t = asyncio.ensure_future(self._answer_telegram(text, chat_id, reply))
            self._tasks.add(t)
            t.add_done_callback(self._tasks.discard)
        elif cmd == "/password" and arg:             # in one go: deleted all the same
            await self._password_set(arg, chat_id, message_id)
        elif cmd == "/password":
            await self._password_ask(chat_id)
        else:
            if cmd == "/pin" and arg and message_id is not None:
                # digits sent out of habit leave the chat all the same, and never reach the model
                await telegram_call(self.cfg, "deleteMessage",
                                    {"chat_id": chat_id, "message_id": int(message_id)})
            out = await self._command(cmd, arg, chat_id)
            if out:                     # /reboot, /upgrade: else the proposal, with its buttons, answers
                await self._reply(chat_id, out)
            if cmd in ("/audit", "/check"):      # once it is announced: the dashboard's "Audit now"
                self.a.request_check()
            elif cmd == "/week":
                self.a.request_weekly("requested")

    async def _command(self, cmd: str, arg: str, chat_id: str) -> str:
        """What a command answers. No model involved."""
        a = self.a
        if cmd in ("/start", "/help"):
            return HELP
        if cmd == "/status":
            return (format_digest(a._last_report, title="Right now") if a._last_report
                    else "No sweep has finished yet — ask again in a minute.")
        if cmd in ("/audit", "/check"):
            return ("🔌 The local model is off — here comes the digest of what the monitor sees, without it."
                    if a.no_llm else "🔄 Running a full audit — the digest follows in a minute or two.")
        if cmd == "/week":
            return "📅 Putting the week together…"
        if cmd == "/reboot":
            return await self.reboot_command(arg)
        if cmd == "/upgrade":
            return await self.upgrade_command(arg)
        if cmd in ("/pause", "/resume", "/paused"):
            return self.pause_command(cmd, arg)
        if cmd in ("/memory", "/remember", "/forget"):
            return self.memory_command(cmd, arg)
        if cmd == "/new":
            had = bool(self._tg.pop(str(chat_id), None))
            self._tg_save()
            return "🆕 New conversation" + (" — the earlier questions are gone (not the memory: /memory)."
                                            if had else ".")
        if cmd == "/pin":
            return ("🔒 There is no dashboard PIN any more: approving on the dashboard is a confirm, "
                    "behind its login (/password).")
        texts = {"/security": self.security_text, "/sites": self.sites_text, "/updates": self.updates_text,
                 "/backups": a.backups.text, "/model": lambda: self.model_command(arg)}
        return texts[cmd]() if cmd in texts else "I don't know that command.\n\n" + HELP

    # --- pausing ------------------------------------------------------------
    def pause_command(self, cmd: str, arg: str) -> str:
        """/pause tv, boiler · /resume tv · /resume all · /paused. Several devices at once,
        comma-separated: going on holiday is switching off a handful of things."""
        a = self.a
        if cmd == "/paused" or not arg.strip():
            head = "" if cmd == "/paused" else (
                f"Say which: <i>{cmd} tv</i>, <i>{cmd} boiler, garage door</i>, or an address."
                + (" <i>/resume all</i> ends every pause." if cmd == "/resume" else "") + "\n\n")
            return head + self.paused_list()
        if cmd == "/resume" and arg.strip().casefold() == "all":
            ips = [e["ip"] for e in a.pauses.entries()]
            if not ips:
                return "Nothing is paused."
            return "\n\n".join(a.set_paused(ip, False, "telegram")["text"] for ip in ips)
        out = []
        # /resume looks among the paused devices first: "shelly" is then the one paused
        # Shelly, not eleven of them
        paused_devs = [d for d in a.inv.devices if a.pauses.is_paused(d.ip)]
        for q in [p.strip() for p in arg.split(",") if p.strip()]:
            found = (find_devices(paused_devs, q) if cmd == "/resume" else []) \
                or find_devices(a.inv.devices, q)
            if len(found) == 1:
                out.append(a.set_paused(found[0].ip, cmd == "/pause", "telegram")["text"])
            elif not found:
                out.append(f"❓ No device matches <i>{_html(q)}</i>.")
            else:
                names = "\n".join(f"• {blabel(d.name, d.ip)}" for d in found[:8])
                more = f"\n…and {len(found) - 8} more" if len(found) > 8 else ""
                out.append(f"❓ <i>{_html(q)}</i> matches {len(found)} devices — say which "
                           f"(more of the name, or the address):\n\n{names}{more}")
        return "\n\n".join(out)

    # --- the dashboard's password (login.py) -------------------------------------------------
    async def _password_ask(self, chat_id: str):
        """/password: config.yaml's password wins, so only ask when there is none there."""
        lg = self.a.login
        refused = lg.ask_text()
        if refused:
            await self._reply(chat_id, refused)
            return
        lg.waiting[str(chat_id)] = time.time()
        await self._reply(chat_id, "🔑 Send the dashboard's " + ("new " if lg.tg_hash else "")
                          + f"password: {MIN_LEN} characters or more. I delete your message as "
                            "soon as I have read it, and keep only its hash.")

    async def _password_set(self, pw: str, chat_id: str, message_id):
        # the password leaves the chat first, whatever the answer
        gone = False
        if message_id is not None:
            r = await telegram_call(self.cfg, "deleteMessage",
                                    {"chat_id": chat_id, "message_id": int(message_id)})
            gone = bool(r and r.get("ok"))
        lg = self.a.login
        try:
            # scrypt is slow on purpose: in a thread, not on the loop that reads Telegram
            h = (await asyncio.get_running_loop().run_in_executor(None, hash_password, pw)
                 if lg.ask_text() is None and MIN_LEN <= len(pw) <= MAX_LEN else None)
            text = lg.set_password(pw, hashed=h)["text"]
        except Exception as e:           # never let the poller log the message it came in
            log.error("dashboard password not set: %s", type(e).__name__)
            text = "🔑 The password could not be set: see lanowl's log. Nothing changed."
        if not gone:
            text += "\n⚠️ I could not delete your message with the password: delete it yourself."
        await self._reply(chat_id, text)

    # --- the local model's switch (Lanowl.set_model) ---------------------------------
    def model_command(self, arg: str) -> str:
        """/model · /model on · /model off. The owner's own switch: no model involved."""
        a = self.a
        arg = arg.strip().casefold()
        if arg in ("on", "off"):
            return a.set_model(arg == "on", "telegram")["text"]
        v = a.model_view()
        if v["cli"]:
            return "🔌 The local model is off for this run (lanowl was started with --no-llm)."
        if v.get("unset"):
            return f"🦉 The owl is off: {NO_MODEL}."
        if v["on"]:
            return (f"🦉 The owl is awake: the local model is <b>on</b>{' (' + _html(v['name']) + ')' if v['name'] else ''}."
                    "\n\n<i>/model off</i> switches it off: no diagnoses, answers or reviews; alerts "
                    "and digests go on.")
        return (f"🦉 The owl is asleep: the local model is <b>off</b> since {_clock(v['since'] or time.time(), time.time())}"
                + (" (from the dashboard)" if v["by"] == "dashboard" else "")
                + ".\n\n<i>/model on</i> switches it back on.")

    # --- rebooting ------------------------------------------------------------
    async def reboot_command(self, arg: str) -> str:
        """/reboot ap porch · /reboot 192.168.10.35. One device: a reboot is not something
        to do to a handful at once. Answered by the proposal itself, with its buttons — or
        by why not."""
        a = self.a
        ips = set(a.actions.rebootable())
        devs = [d for d in a.inv.devices if d.ip in ips]
        if not devs:
            return "Rebooting is switched off (actions.enabled)."
        if not arg.strip():
            return ("Say which: <i>/reboot ap porch</i>, or an address. I can reboot:\n\n"
                    + "\n".join(f"• {blabel(d.name, d.ip)}" for d in devs))
        found = find_devices(devs, arg) or find_devices(a.inv.devices, arg)
        if not found:
            return f"❓ No device matches <i>{_html(arg)}</i>."
        if len(found) > 1:
            names = "\n".join(f"• {blabel(d.name, d.ip)}" for d in found[:8])
            return (f"❓ <i>{_html(arg)}</i> matches {len(found)} devices — say which (more of "
                    f"the name, or the address):\n\n{names}")
        d = found[0]
        if d.ip not in ips:
            return f"✋ {blabel(d.name, d.ip)} is not a device I can reboot."
        r = await a.actions.ask("reboot", d.ip, "telegram")
        if r.get("refused"):
            return f"✋ Not rebooting {blabel(d.name, d.ip)}: {_html(r['refused'])}"
        if r.get("already"):
            return (f"⏳ A reboot of {blabel(d.name, d.ip)} is already waiting for you "
                    f"(#{r['proposal']}) — use its buttons.")
        return ""

    async def upgrade_command(self, arg: str) -> str:
        """/upgrade vps · /upgrade homehub · /upgrade ap porch: like /reboot, the proposal
        is the answer. apt on the Linux hosts, RouterOS on the MikroTiks."""
        a = self.a
        ros = a.updates.ros_upgradable()
        devs = [d for d in a.inv.devices if d.ip in a.updates.upgradable() or d.ip in ros]
        if not devs:
            return "Updating from here is switched off (actions.catalog.apt_upgrade)."
        found = find_devices(devs, arg) if arg.strip() else []
        if len(found) != 1:
            return ("Say which (part of the name, or the address):\n\n"
                    + "\n".join(f"• {blabel(d.name, d.ip)}" for d in devs))
        d = found[0]
        r = await a.actions.ask("routeros_upgrade" if d.ip in ros else "apt_upgrade", d.ip,
                                "telegram")
        if r.get("refused"):
            return f"✋ Not updating {blabel(d.name, d.ip)}: {_html(r['refused'])}"
        if r.get("already"):
            return f"⏳ Already waiting for you (#{r['proposal']}) — use its buttons."
        return ""

    def security_text(self) -> str:
        """/security: the Security tab's To decide — every source, by severity (Records)."""
        items = self.a.records.security_items()
        top = [i for i in items if i["top"] and not i["dismissed"]]
        later = [i for i in items if not i["top"] and not i["dismissed"]]
        dis = sum(1 for i in items if i["dismissed"])
        handled = len(self.a.seclog.view()["handled"])
        dot = {"critical": "🔴", "high": "🟠", "warning": "🟡"}
        n = len(top)
        # blocks with a blank line between: the head, the items (a device's name in bold), the notes
        blocks = [f"🛡 <b>Security</b> — {plural(n, 'thing')} that {'matters' if n == 1 else 'matter'}"]
        if top:
            blocks.append("\n".join([f"{dot.get(i['sev'], '⚪')} {tg_item(i)} <i>— {_html(i['from'])}</i>"
                                     for i in top[:10]] + _more(n - 10, " — the Security tab has them all")))
        else:
            blocks.append("Nothing that matters right now.")
        notes = []
        rest = [f"Worth fixing, not urgent: {len(later)}"] if later else []
        rest += [f"{'accepted' if later else 'Accepted'} by you: {dis}"] if dis else []
        if rest:
            notes.append(f"<i>{' · '.join(rest)} — the Security tab has them.</i>")
        if any(i.get("id") for i in top):
            notes.append("<i>A log event stays here until you mark it handled on the Security tab.</i>")
        if handled:
            notes.append(f"<i>Handled by you this week: {handled}.</i>")
        x = self.a.exposure.view()
        if x.get("reviewed"):
            notes.append(f"<i>The owl's review {_clock(x['reviewed'], time.time())}: {_html(x.get('summary') or '')}</i>")
        if notes:
            blocks.append("\n".join(notes))
        return "\n\n".join(blocks)

    def sites_text(self) -> str:
        """/sites: each site's devices up, the down ones named, what its DHCP holds unknown."""
        rows = []
        for s in self.a.sites.view(self.a._last_report)["sites"]:
            dot = "🔴" if s["down"] else "🟢"
            bit = f"{dot} <b>{_html(s['name'])}</b> {s['up']}/{s['total']} up"
            if s["down"]:
                bit += "\nDown: " + _html(", ".join(s["down"][:4] + _more(len(s["down"]) - 4)))
            n = (s.get("dhcp") or {}).get("unknown")
            if n:
                bit += f"\n{n} unknown on its network"
            rows.append(bit)
        return "🗺 <b>Sites</b>\n\n" + _stack(rows)

    def updates_text(self) -> str:
        """/updates: the last daily check, what matters first. Instant — the check itself runs
        in the early morning (or from the dashboard)."""
        u = self.a.updates
        if not u.enabled:
            return "The update check is off (updates.enabled)."
        v = u.view()
        if not v["last"]:
            return "🛡 No update check has run yet — it runs every morning at " + _html(v["at"]) + "."
        fs = v["findings"]
        head = f"🛡 <b>Updates &amp; security</b> · checked {_clock(v['last'], time.time())}"
        if not fs:
            return head + "\n\nNothing waiting."

        def line(f):
            f = {k: x for k, x in f.items() if k != "why"}       # one line each, its reason inline
            d = f.get("dismissed")
            if d:
                return (f"☑️ {tg_item(f)} — <i>dismissed{': ' + _html(d['note']) if d['note'] else ''}"
                        "</i>")
            return ("❗ " if f["page"] else "• ") + tg_item(f)
        return head + "\n\n" + "\n".join([line(f) for f in fs[:25]]
                                        + _more(len(fs) - 25, " — the Maintenance tab has them all"))

    def paused_list(self) -> str:
        es = self.a.pauses.entries()
        if not es:
            return "Nothing is paused: every device alerts as usual."
        rep = self.a._last_report or {}
        up = {d.get("ip"): d.get("up") for d in rep.get("devices") or []}
        lines = [f"⏸ <b>Paused</b> ({len(es)})"]
        for e in es:
            st = {True: "answering", False: "off"}.get(up.get(e["ip"]), "")
            lines.append(f"• {blabel(self.a._name(e['ip'], e['name']), e['ip'])} — since "
                         f"{_clock(e['ts'], time.time())}" + (f", {st}" if st else ""))
        return "\n".join(lines[:1] + [""] + lines[1:])

    # --- memory, by hand ----------------------------------------------------------
    def memory_command(self, cmd: str, arg: str) -> str:
        """/memory · /remember <text> · /forget 3 (or 3, 5). The owner's own changes: saved as
        written, no model involved."""
        m = self.a.memory
        if cmd == "/remember":
            if not arg.strip():
                return "Say what: <i>/remember the office's public IP is …</i>"
            r = m.add(arg, by="owner", via="telegram")
            return (f"💾 Remembered #{r['id']}." if r["ok"] else f"❓ {_html(r['error'])}.")
        if cmd == "/forget":
            ids = [x.strip().lstrip("#") for x in arg.replace(",", " ").split() if x.strip()]
            if not ids:
                return "Say which, by number: <i>/forget 3</i>\n\n" + self.memory_list()
            out = []
            for i in ids:
                r = m.forget(i, by="owner", via="telegram")
                out.append(f"🗑 Forgot #{r['id']}." if r["ok"] else f"❓ {_html(r['error'])}.")
            return "\n".join(out)
        return self.memory_list()

    def memory_list(self) -> str:
        ns = self.a.memory.view()
        if not ns:
            return ("🦉 Nothing remembered yet. Tell me in any words (<i>remember that …</i>), or "
                    "<i>/remember …</i>")
        lines = [f"🦉 <b>What I remember</b> ({len(ns)})"]
        for n in ns:
            who = "you" if n.get("by") == "owner" else "me"
            lines.append(f"<b>#{n['id']}</b> {_html(n['text'])} <i>— {who}, "
                         f"{time.strftime('%d/%m', time.localtime(n.get('upd') or n['ts']))}</i>")
        lines.append("\n<i>/forget 3</i> deletes one · or just tell me what changed")
        return "\n".join(lines)

    async def on_callback(self, data: str) -> str:
        """A button: Stop under an answer being written (LiveReply), or Approve/Reject under a
        proposal (actions.py)."""
        if str(data or "").startswith("ask:"):
            live = self._live.get(str(data).split(":")[-1])
            return live.stop() if live is not None else "That answer is already finished."
        return await self.a.actions.on_callback(data)

    def on_mqtt(self, payload: str):
        """lanowl/ask (paho thread) -> an answer on lanowl/answer."""
        q = (payload or "").strip()
        if q.startswith("{"):
            try:
                                q = str(parse_json(q).get("q") or "").strip()
            except ValueError:
                pass
        if not q:
            return
        if sum(not f.done() for f in list(self._mqtt)) >= MQTT_WAITING:
            log.warning("mqtt: a question dropped, %d are already waiting for the model", MQTT_WAITING)
            return
        fut = asyncio.run_coroutine_threadsafe(self._answer_mqtt(q), self.a._loop)
        self._mqtt.add(fut)
        fut.add_done_callback(self._mqtt.discard)

    # --- answering ----------------------------------------------------------
    async def answer(self, question: str, on_wait=None, history: Optional[list] = None,
                     on_event=None, source: Optional[dict] = None,
                     session: Optional[dict] = None) -> Optional[str]:
        """_answer, counted while it runs (`answering`)."""
        self.answering += 1
        try:
            return await self._answer(question, on_wait, history, on_event, source, session)
        finally:
            self.answering -= 1

    async def _answer(self, question: str, on_wait=None, history: Optional[list] = None,
                      on_event=None, source: Optional[dict] = None,
                      session: Optional[dict] = None) -> Optional[str]:
        """The model's answer, or None. Waits its turn for the model.

        `history` — the dashboard's conversation so far, as user/assistant messages — makes
        it a follow-up; `on_event` streams the work (see LlmAgent._tool_loop), plus
        on_event("start") once the model is ours. Telegram passes neither: one question,
        one answer, as before. Cancelling the caller stops the model mid-answer.

        `source` = {"via": "telegram"|"dashboard", ...} lets the answer PROPOSE an action
        (actions.py); None (MQTT) keeps it read-only. `session`: this is the approved
        investigation's own turn (Chat.investigate) — more room, and the session's rules."""
        a = self.a
        if a.no_llm:
            return None
        if a._llm_lock.locked() and on_wait is not None:
            await on_wait()
        async with a.model_turn():
            if on_event is not None:
                on_event("start")
            acts = a.actions.enabled and source is not None
            ctx = self._context(question, history, source or {}, acts, session is not None)
            via = (source or {}).get("via")
            # The owner's own question: its checks run at once (asking was the approval), and
            # it may write the memory. Not an investigation session's turn (it follows up an
            # audit's request as often as a question), not MQTT.
            owned = session is None and via in ("telegram", "dashboard")
            shell = owned and await a.shell.ready()
            cmds = owned and bool(a.devcmds.targets())
            system = self._system(QA_SYSTEM if history is None else
                                  QA_SYSTEM_TELEGRAM if via == "telegram" else QA_SYSTEM_CHAT,
                                  ("session" if session else "asked" if owned else "qa") if acts else "",
                                  owned, shell, cmds)
            t0 = time.time()
            ran: list = []
            src = {**source, "asked": True, "ran": ran} if (acts and owned) else source
            text, foot = None, ""
            try:
                with (a.actions.source(**src) if acts else contextlib.nullcontext()), \
                        (a.shell.turn(via, (source or {}).get("question") or question, ran)
                         if shell else contextlib.nullcontext()), \
                        (a.devreads.turn(via, ran) if owned else contextlib.nullcontext()), \
                        (a.devcmds.turn(via, ran) if cmds else contextlib.nullcontext()), \
                        (a.memory.turn(via, (source or {}).get("question") or question)
                         if owned else contextlib.nullcontext()) as mt:
                    try:
                        text = await _within(
                            a.agent.ask_text(system, ctx, history=history, on_event=on_event,
                                             max_iters=self.session_iters if session
                                             else self.max_iters, call=CALL_ANSWER),
                            self.session_wall_s if session else self.max_wall_s,
                            a.devcmds.paused)
                    finally:
                        # printed by the code, whatever the model said — or if it said nothing, or
                        # was stopped before it did
                        changes = list((mt or {}).get("changes") or [])
                        foot = a.memory.footer(changes) if changes else ""
            except asyncio.TimeoutError:
                pass
            except asyncio.CancelledError:
                if foot and on_event is not None:
                    on_event("noted", foot)
                raise
            log.info("question answered in %.1fs (tool calls=%d, ok=%s, ctx peak=%s)",
                     time.time() - t0, a.agent.last_tool_calls, text is not None,
                     a.agent.last_ctx_peak)
            if owned and text:
                text = strip_footer(text) or None
            return "\n\n".join(x for x in (text, foot) if x) or None

    def _context(self, question: str, history: Optional[list], source: dict, acts: bool, session: bool) -> str:
        """What the model is told with the question: the network as it is now, and its last day."""
        a, now = self.a, time.time()
        return build_qa_context(
            question, a._last_report, wan_note=a.wanwatch._wan_context(now),
            findings=a.executor._findings(24), logbook=a.state.logbook(now - 86400, limit=40),
            now=now, host_logs=a.hostlog.snapshot_state() if a.hostlog.enabled else None,
            proposals=a.actions.context(now) if acts else None,
            security=a.records.security_line() if getattr(a, "records", None) else "",
            site_of=((lambda ip: (a.sites.get(a.sites.of(ip)) or {}).get("name", "?"))
                     if getattr(a, "sites", None) else None),
            audit=(getattr(a, "_last_llm_report", None) or {}).get("llm"),
            audit_at=getattr(a, "_last_llm_at", 0.0) or 0.0,
            # a reply to one of lanowl's messages answers ITS question, not the latest's
            replying_to="" if session else owl_question(
                [{"role": "assistant", "content": source["replied_owl"]}]
                if source.get("replied_owl") else history, question),
            replied=source.get("replied", ""))

    def _system(self, system: str, acts: str, owned: bool, shell: bool, cmds: bool) -> str:
        """The question's system prompt, with what this turn may use: the actions (`acts`, the kind
        of turn for with_actions, "" = none), and for the owner's own question the memory, the
        shell, the devices' logins and the commands on them."""
        a = self.a
        if acts:
            system = with_actions(system, acts, a.actions.live)
        if owned:
            system = with_memory_tools(system)
        if shell:
            system = with_shell(system)
        devices = a.devreads.prompt_list() if owned else ""
        if devices:
            system = with_device_reads(system, devices)
        if cmds:
            shellys = ", ".join(label(d.name, d.ip) for d in a.devcmds.shellys())
            where = " and ".join(x for x in (
                "every device under DEVICE READS" if devices else "",
                f"the Shellys: {shellys}" if shellys else "") if x)
            system = with_device_commands(system, where, approvals=bool(acts))
        return system

    async def investigate(self, p: dict) -> Optional[str]:
        """An approved investigation session: the model's own turn to run the checks it asked
        for and report — back where the request came from. A dashboard conversation gets a
        turn of its own (streamed); a Telegram question gets a reply in the chat; the audit's
        lands on the session's own message, which Actions keeps edited."""
        via, origin = p.get("via"), p.get("origin") or {}
        brief = investigation_brief(p)
        if via == "dashboard":
            convs = getattr(getattr(self.a, "dashboard", None), "chats", None)
            if convs is not None:
                return await convs.session_turn(origin.get("conv"), p, brief)
        src = {"via": via or "telegram",
               **({"chat_id": origin["chat_id"]} if origin.get("chat_id") else {}),
               **({"question": origin["question"]} if origin.get("question") else {})}
        if via != "telegram":
            text = await self.answer(brief, source=src, session=p)
            if via == "audit":
                await self.a.actions.flush_audit()    # what it proposed along the way
            return text
        chat_id = str(origin.get("chat_id") or "")
        live = LiveReply(self, chat_id, f"🔎 <b>Investigation #{p['id']}</b>")
        try:
            text = await self._answer_live(live, brief, source=src, session=p)
            name, why = f"🔎 <b>Investigation #{p['id']}", self.a.agent.last_why
            if live.stopped and not text:
                await self._reply(chat_id, f"{name}</b> — " + live.ended(text))
            elif live.stopped or text:
                await self._reply(chat_id, f"{name} — findings</b>\n" + live.ended(text))
            else:
                await self._reply(chat_id, f"{name} — findings</b>\nThe model did not finish a report"
                                  + (f" ({_html(why)})" if why else "")
                                  + " — the checks it ran are on the session's message.")
        finally:
            await live.close()
        return text

    async def _answer_live(self, live: LiveReply, question: str, **kw) -> Optional[str]:
        """self.answer, shown as it happens in `live`'s working message (or, when that could not
        be sent, 'typing…' and the old waiting words). Stopped with its button: what it had
        written so far ("" if nothing), and live.stopped. The caller deletes the working message
        once the answer is in the chat (live.close)."""
        async def waiting():
            if live.mid is None:             # no working message to say it
                await self._reply(live.chat_id, WAIT_TEXT)
        typing = None if await live.open() else asyncio.ensure_future(self._typing(live.chat_id))
        live.task = asyncio.ensure_future(self.answer(question, on_wait=waiting,
                                                      on_event=live.on_event, **kw))
        try:
            return await live.task
        except asyncio.CancelledError:
            me = asyncio.current_task()
            if not live.stopped or (me is not None and me.cancelling()):
                raise                        # not its Stop: lanowl stopping, a session ended
            return (live.t.get("draft") or "").strip()
        finally:
            if typing is not None:
                typing.cancel()

    async def _answer_telegram(self, question: str, chat_id: str, reply: Optional[dict] = None):
        if self.a.no_llm:
            await self._reply(chat_id, self._off_text(False))
            return
        live = LiveReply(self, chat_id)
        src = {"via": "telegram", "chat_id": chat_id, "question": question}
        if reply:
            src.update(replied=self.replied(reply),
                       replied_owl=reply.get("text", "") if reply.get("bot") else "")
        try:
            text = await self._answer_live(live, question, history=self._tg_history(chat_id),
                                           source=src)
            if live.stopped:
                await self._reply(chat_id, live.ended(text))
            elif text:
                # a follow-up still knows what this one was about
                self._tg_keep(chat_id, question + (f"\n(a reply to: «{_cut(reply.get('text', ''), 300)}»)"
                                                   if reply else ""), text)
                await self._reply(chat_id, live.ended(text))
            elif self.a.no_llm:              # switched off while it was answering
                await self._reply(chat_id, self._off_text(True))
            else:
                rep = self.a._last_report
                why = self.a.agent.last_why or NO_TIME
                await self._reply(chat_id, f"🤷 I couldn't work that out ({_html(why)}). "
                                           "Here is what I know for certain:\n\n"
                                  + (format_digest(rep, title="Right now") if rep else ""))
        except Exception:                    # silence would read as a question that never arrived
            log.exception("telegram chat: a question failed")
            await self._reply(chat_id, "🤷 Something broke while I was answering: lanowl's log says what. "
                                       "Ask again, or /status for what I know for certain.")
        finally:
            await live.close()

    def replied(self, r: dict) -> str:
        """The message the owner replied to, as the owl is shown it beside their question:
        whose, when, its text and the part they selected — and, for one of lanowl's own, the
        incident it announced (open or not) and the proposals it carries, as they stand now."""
        when = (time.strftime("%d/%m %H:%M", time.localtime(float(r["ts"])))
                if r.get("ts") else "?")
        whose = f"lanowl's message of {when}" if r.get("bot") else f"the owner's own message of {when}"
        lines = [f"REPLYING TO — the QUESTION is a reply to {whose}:",
                 f"«{_cut(r.get('text') or '(a message with no text)', REPLY_CHARS)}»"]
        if r.get("quote"):
            lines.append(f"They selected this part of it: «{_cut(r['quote'], 600)}»")
        if r.get("bot") and r.get("id") is not None:
            lines += self._about_message(int(r["id"]))
        return "\n".join(lines)

    def _about_message(self, mid: int) -> list:
        """What lanowl knows of one of its own messages, by its id: the incidents it announced
        (Lanowl._alert_msgs, kept two days) and the proposals on it (Actions.msgs)."""
        a, out = self.a, []
        try:
            open_keys = a._open_incident_keys()
        except Exception:
            open_keys = set()
        for k, v in list((getattr(a, "_alert_msgs", None) or {}).items()):
            if v.get("id") != mid:
                continue
            p = str(k).split(":", 3)          # kind:ip:group:device
            what = p[0].replace("_", " ")
            who = label(p[3], p[1]) if len(p) == 4 and p[1] else ""
            out.append(f"It announced an incident ({what}{', ' + who if who else ''}): "
                       + ("still OPEN now." if k in open_keys else "closed since."))
        from .actions import CATALOG
        acts = a.actions
        for pid in (acts.msgs.get(str(mid)) or {}).get("pids") or []:
            pr = acts._get(pid)
            if pr is not None:
                out.append(f"It carries proposal #{pr['id']} ({CATALOG.get(pr['action'], pr['action'])}"
                           f", {label(pr.get('name'), pr.get('ip'))}): {acts._status_words(pr)}")
        return out

    def _off_text(self, stopped: bool) -> str:
        rep = self.a._last_report
        if getattr(self.a, "_no_model", False) and not self.a._no_llm_cli:
            head, tail = "🦉 No model is set yet, so the owl can't answer questions.", \
                " Settings → The model says where Ollama runs."
        else:
            head = ("🦉 The owl fell asleep before it could answer (the local model was switched off)."
                    if stopped else "🦉 The owl is asleep (the local model is off), so it can't answer questions.")
            tail = "" if self.a._no_llm_cli else " <i>/model on</i> switches it back on."
        return (head + tail + (" Here is what I know for certain:\n\n"
                               + format_digest(rep, title="Right now") if rep else ""))

    async def _answer_mqtt(self, question: str):
        try:
            text = await self.answer(question)
            why = "the local model is off" if self.a.no_llm else self.a.agent.last_why or NO_TIME
        except Exception:
            log.exception("mqtt: a question failed")
            text, why = None, "it broke while answering: lanowl's log says what"
        self.a.mqtt.publish("answer", {"q": question, "a": text or f"(no answer — {why})",
                                       "ts": time.time()}, retain=True)

    # --- the Telegram conversation ---------------------------------------------
    def _tg_history(self, chat_id: str, now: Optional[float] = None) -> list:
        """The chat's earlier questions and answers, as the messages the model is shown first
        — [] (a new conversation, but with the conversation's prompt) after /new or a long
        silence."""
        now = now or time.time()
        turns = (self._tg.get(str(chat_id)) or {}).get("turns") or []
        if not turns or now - float(turns[-1].get("ts") or 0) > TG_IDLE_S:
            return []
        msgs = []
        for t in turns[-TG_TURNS:]:
            a = strip_footer(t["a"])
            a = a if len(a) <= TG_CHARS else a[:TG_CHARS] + " […]"
            msgs += [{"role": "user", "content": t["q"]}, {"role": "assistant", "content": a}]
        return msgs

    def _tg_keep(self, chat_id: str, q: str, a: str):
        now = time.time()
        c = self._tg.setdefault(str(chat_id), {"turns": []})
        turns = c["turns"]
        if turns and now - float(turns[-1].get("ts") or 0) > TG_IDLE_S:
            turns.clear()
        turns.append({"q": q[:1000], "a": a[:TG_CHARS * 2], "ts": now})
        del turns[:-TG_TURNS]
        self._tg_save()

    def _tg_save(self):
        if not self.a._persist_alerts:
            return
        try:
            self.a.state.save_record(TG_RECORD, {"chats": self._tg})
        except Exception:
            log.warning("telegram conversations not saved", exc_info=True)

    # --- plumbing -----------------------------------------------------------
    async def _typing(self, chat_id: str):
        """'typing…' in the chat for as long as the model thinks (Telegram shows it ~5s), when
        there is no working message to show it (LiveReply)."""
        try:
            while True:
                await telegram_call(self.cfg, "sendChatAction",
                                    {"chat_id": chat_id, "action": "typing"}, timeout_s=10)
                await asyncio.sleep(4.5)
        except asyncio.CancelledError:
            pass

    async def _reply(self, chat_id: str, text: str):
        """Straight to the chat that asked. Not through the outbox: an answer that arrives an
        hour late, after an outage, answers a question nobody is still asking."""
        if self.a.no_telegram:
            log.info("telegram suppressed (--no-telegram) [reply]: %.100s", text)
            return
        try:
            ok = await telegram_direct(self.cfg, text, chat_id=chat_id)
        except Exception as e:
            log.warning("telegram chat: reply rejected (%s)", e)
            return
        if not ok:
            log.warning("telegram chat: reply not delivered")
