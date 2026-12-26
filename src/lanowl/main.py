"""lanowl's orchestrator + scheduler.

    python -m lanowl.main --once --no-llm     # dry run: one sweep, print table, no side effects
    python -m lanowl.main --once              # one sweep + one LLM audit, print result
    python -m lanowl.main                     # run forever (the container's command)

Cadence: a deterministic sweep every `sweep_interval_s` (owns detection + immediate
critical alerts); the LLM audit runs on a schedule (interval or fixed times) AND on a
new incident (with cooldown). The LLM never gates alerts.

Clocks of their own, none of which can stall another:
    sweep loop     `cadence.sweep_interval_s`   devices, services, the report; starts what is due
    WAN watcher    `wan.watch.interval_s`       wanwatch.py, its own task
    host logs      `hostlog.interval_s`         hostlog.py, its own task
    device rounds  `devwatch.every_h`           devwatch.py, its own task (ports + logs)
    LLM audit      `cadence.llm_interval_s`     its own task, bounded by `llm_max_wall_s`
"""
from __future__ import annotations

import argparse
import asyncio
import contextlib
import json
import logging
import os
import re
import signal
import sys
import time
from typing import Optional
from urllib.parse import urlsplit

from . import __version__, logbook, probes, weekly
from .access import Access, report as secrets_report
from .kinds import Kinds, report as kinds_report
from .actions import Actions
from .backups import Backups
from .configwatch import ConfigWatch
from .drift import Drift
from .fixes import Fixes
from .scorecard import Scorecard
from .updates import Updates
from .cves import Cves
from . import wanexplain
from .agent import LlmAgent
from .alerts import NEW, RECOVERED, STILL, AlertEvent, AlertGate
from .chat import Chat
from .devcmd import DeviceCommands
from .devread import DeviceReads
from .devwatch import DevWatch
from .selfupdate import SelfUpdate
from .memory import Memory
from .names import Names, clean as clean_name, mac_key
from .needs import Needs
from .model import (NO_MODEL, device_problems, load_config, load_inventory, model_name, model_report, model_set,
                    num, router_host)
from .oui import vendor
from .pause import Pauses, event_detail, intervals, overlaps
from .prompts import (CALL_AUDIT, CALL_WEEKLY, WEEKLY_SYSTEM, build_user_context, call_block,
                      build_weekly_context, system_prompt, with_actions, with_shell_offline)
from .report import (_SEV_RANK, check_summary, _html, blabel, build_report, digest_fingerprint, format_alerts,
                     format_diagnosis_note, format_digest, format_together, format_together_back, label,
                     match_diagnosis, merge_llm, missed_checks, plural, started_again, wan_words)
from .exposure import Exposure
from .records import Records
from .reviews import times, today_at
from .seclog import SecLog
from .shell import Shell
from .sites import HOUSE, ROS_LIVE, Sites, heard_map, ros_secs
from .sinks import (MqttBridge, TelegramOutbox, TelegramPoller, TelegramRejected,
                    telegram_direct, telegram_edit)
from .state import StateStore, StatusTracker
from .sweep import (OLLAMA_KEY, CheckResult, _sweep_device, apply_offline_grace,
                    asleep_modes_at, offline_by_design, offline_mode_ips, run_sweep)
from .together import Together, own_silence, says_cause, shared_cause
from .tools import ToolExecutor
from .hostlog import HostLogWatcher
from .hostkeys import HostKeys
from .login import Login
from .settings import Settings
from .wanwatch import WanWatcher
from .web import Dashboard
from .webhook import Webhook, gate_event

log = logging.getLogger("lanowl")

WAN_KEY = "__wan__"

# Issue kinds the sweep no longer alerts on, because the WAN watcher already owns them.
# The sweep still *reports* both for the dashboard, digest and LLM context — it just does
# not feed them to its own gate, which would page twice for one outage.
#   `wan`      no reachability at all: raised on the watcher's 15s clock, not this 60s one.
#   `wan-path` on the backup link. The route poll that detects it still runs here (it needs
#              the sweep's MikroTik session) but hands the result to the watcher via
#              `set_path`, so the level it sees and the completed flaps the watcher reads out
#              of the router log share ONE episode. Before that they were two issues in two
#              gates with no view of each other, and a 57s failover seen by both sent four
#              messages — two alerts and two recoveries — for one event.
WATCHER_OWNED_KINDS = ("wan", "wan-path")

# Issue kinds that never trigger the LLM incident triage. Their alert and recovery text is
# already fully deterministic (format_alerts), so the model adds nothing —
# and the audit is awaited inside the sweep loop, so running it here stalls every sweep for
# the length of a cold model load. That stall lands exactly when the next sweep needs to run
# to notice the WAN is back, which turned every WAN blip into a multi-minute 'outage'.
NO_LLM_KINDS = ("wan", "wan-path")

WATCH_AGAIN_S = 60          # a watcher that broke is started again after this long


class Lanowl:
    def __init__(self, cfg, inv, mqtt, state, tracker, executor, agent, no_llm=False,
                 no_telegram=False, kinds=None):
        self.cfg = cfg
        self.inv = inv
        # what lanowl does with each device beyond watching it, and the owner's own kinds
        # (kinds.py) — planned before this, since every feature reads its list at its start
        self.kinds = kinds or Kinds()
        self.mqtt = mqtt
        self.state = state
        # history of a device no longer in the inventory is not read as the network's
        state.keep = inv.owns
        state.probed = inv.is_known      # an outage at an address no longer probed is over
        self.tracker = tracker
        self.executor = executor
        self.agent = agent
        self._read_model_switch(no_llm)
        # A rehearsal (`--once --no-telegram`, the container's smoke run) must be able to
        # do everything a real sweep does EXCEPT reach the phone. With lanowl now
        # sending to Telegram itself, --no-mqtt alone no longer guarantees that.
        self.no_telegram = no_telegram
        self.cad = cfg.get("cadence", {})
        # Turns the per-sweep issue list into per-incident messages: one alert and one
        # recovery per episode, flaps folded in, everything from the same sweep batched
        # into a single Telegram message. See alerts.py.
        self.gate = AlertGate.from_config(cfg)
        self._last_incident_llm = 0.0
        # a new device starts the owl's look within minutes, not at the next hourly audit
        # (an hourly look can tell you about a box hours after it has left)
        self._newdev_look_at: Optional[float] = None
        self._newdev_look_last = 0.0
        self._last_digest = 0.0
        self._last_digest_fp = ""     # content of the last digest actually sent
        self._last_digest_sent = 0.0
        self._digest_news: set[str] = set()   # issue keys not yet carried by a digest
        # Issue keys Telegram has actually DELIVERED to the user as a non-critical problem
        # (i.e. carried by a digest that was really sent). Criticals recover on their own
        # path; these are what earns "...and now it's back" when they heal. Deliberately
        # not "every issue that ever opened": something that opened and healed between two
        # digests was never mentioned, so its recovery is not news either.
        self._told: set[str] = set()
        self._newdev_told: dict = {}      # MAC -> when a new device's one message went out
        # The gate, `_told`, `_digest_news` and the last digest are the record of what the
        # user has been told. resume_alerts() takes it back from SQLite and turns this on;
        # a `--once` rehearsal never does, so it can never overwrite the live record.
        self._persist_alerts = False
        self._alerts_saved: Optional[dict] = None      # that record, as last written
        # Devices the owner switched off on purpose (pause.py). Read in every mode, so
        # a rehearsal shows them paused too; written, like the alert record, only once
        # resume_alerts() has turned persistence on.
        # the owner's names (names.py), before anything reads a name: a pause is
        # restored by the name it was taken under
        self.names = Names(self.state.load_record("names"))
        self.names.apply(inv)
        self.pauses = Pauses()
        n = self.pauses.restore(self.state.load_record("paused"),
                                known={d.ip: d.name for d in inv.devices})
        if n:
            log.info("%d device(s) paused by the owner: %s", n,
                     ", ".join(e["name"] for e in self.pauses.entries()))
        self._self_ip = str((cfg.get("observer") or {}).get("host_ip", ""))
        # ip -> (until, why): a reboot the owner approved (reboot.py). Its silence is
        # expected, like a device asleep on schedule — never an alert. Memory only: a restart
        # mid-reboot just reports what it finds.
        self._holds: dict = {}
        self._last_report = None
        # Raw (un-debounced) WAN reachability of the current sweep. Whether an alert can leave
        # the network depends on the WAN as probed *right now*, not on the debounced status —
        # that only confirms two sweeps later, and a message sent in between would fail.
        self._wan_raw_ok = True
        self._loop = asyncio.get_running_loop()
        self._trigger = asyncio.Event()   # 'Check now' -> immediate audit
        self.mqtt.on_command = self._on_command
        self._last_discovery = 0.0
        self._discovery: dict = {}        # last DHCP-discovery result
        self._last_unknown_count = -1     # -1 so the first result is always logged
        self._mac_index = None            # MAC -> leased IP; None until first lease fetch
        self._wan_path = None             # last known {link, on_backup, detail}
        self._last_wan_path_check = 0.0
        self._iface_index = None          # router interface name -> interface dict
        self._last_iface_check = 0.0
        # only pay for the extra REST GET if some device is actually watched by its port
        self._wants_ifaces = any(c.get("type") == "link"
                                 for d in inv.devices for c in d.checks)
        self.outbox = TelegramOutbox(cfg.get("telegram", {}).get("outbox_file", "tg_outbox.json"))
        # The webhook (webhook.py): the same messages as one POST to an address of the owner's.
        # Its own queue and its own task, and not parked when the internet is down: unlike
        # Telegram, its receiver is often on the LAN.
        self.webhook = Webhook(cfg, episode_of=self._episode_start, mac_of=self._mac_of)
        # Direct sends go out one at a time. A send can spend up to ~50s retrying across a
        # route flip, and two in flight at once could deliver a recovery before the
        # alert it recovers from.
        self._tg_lock = asyncio.Lock()
        # the tasks a message leaves by: held here (asyncio itself keeps only a weak hold on a
        # task), and waited for when lanowl stops (finish)
        self._sends: set = set()
        self._llm_busy = False    # an audit is holding the model right now
        # One model, one job at a time: the audit, the weekly review and the owner's
        # questions take turns through this (see model_turn). The log triages do not queue
        # on it — they see `_llm_busy` and defer, as they always have.
        self._llm_lock = asyncio.Lock()
        self._audit_task = None   # the in-flight audit; the sweep never awaits it
        self._pending_digest_reason = None   # a digest asked for while an audit was running
        self._digest_owed = False            # the audit running has not come to its digest yet
        # when a 'Check now' was asked, until the loop has started its audit: the sweep that
        # runs first takes ~6s, and without this the dashboard saw nothing happen meanwhile
        self._check_asked: Optional[float] = None
        # key -> {"id", "text", "ts"}: the Telegram message that announced each incident, so
        # the incident triage can edit its diagnosis INTO it (edits never notify).
        self._alert_msgs: dict = {}
        self._weekly_task = None
        self._unload_task = None  # the switch going off: the model dropped from Ollama's memory
        self._weekly_last = 0.0
        self._weekly_since = 0.0      # when lanowl began watching: set by resume_alerts()
        self._incident_issues: dict = {}     # key -> issue, raised this sweep (see _diff_criticals)
        self.together = Together()           # devices that went off in the same minute: one event
        # key -> when the owner was told of a problem without its cause (_cause_found)
        self._cause_owed: dict = {}
        self._triage: dict = {}              # ...and those the owl has not looked into yet (_start_due_audit)
        self._job_errors: dict = {}          # the loop's jobs: name -> (its last error, when written)
        self._last_prune = 0.0
        self._drain_failed = 0.0             # when the outbox last could not be emptied
        # --- for lanowl's own dashboard (web.py) ---
        # What Telegram was told, newest last — part of the alert record, so it survives a
        # restart.
        self._sent_log: list = []
        # The last audit's merged report, kept apart from `_last_report`, which the next
        # sweep replaces with a fresh deterministic one within a minute.
        self._last_llm_report: Optional[dict] = None
        self._last_llm_at = 0.0
        # What the last COMPLETED audit was told (_audit_fingerprint) and when it started: a
        # scheduled audit that would be told the same is not run (_audit_unchanged). In memory
        # only, like the report it belongs to: after a restart the first audit always runs.
        self._audit_fp: Optional[tuple] = None
        self._audit_fp_at = 0.0
        self._audit_skipped_at = 0.0     # the last check that found nothing changed (Now says so)
        self._logbook_cache: Optional[dict] = None
        self._started = self._times_seen = time.time()     # (_times_seen: _due_for_scheduled_llm)
        self._sweeps = 0          # published in the heartbeat: proof the loop is turning
        self._logbook_sent = False   # lanowl/logbook goes out once at startup, then per change
        # `agent` also lets it triage odd router-log lines; None when --no-llm, so the
        # ping/flap detection keeps working with the model out of the picture entirely.
        self._build_watchers(no_llm)
        self._build_features(no_llm)

    def _read_model_switch(self, no_llm: bool):
        # `--no-llm`: no model for this run, whatever the switch below says
        self._no_llm_cli = no_llm
        # no `model:` in config.yaml (a new install): no model to ask, nothing to probe —
        # the owl is off until Settings → The model says where Ollama runs
        self._no_model = not model_set(self.cfg)
        if self._no_model and not no_llm:
            log.info("%s", NO_MODEL)
        # The owner's switch for the local model (set_model): {"since", "by"} while
        # it is off, None while on. Read in every mode; written, like a pause, only once
        # resume_alerts() has turned persistence on.
        rec = self.state.load_record("model") or {}
        self._model_off = ({"since": float(rec.get("since") or 0), "by": str(rec.get("by") or "")}
                           if rec.get("off") else None)
        if self._model_off:
            log.info("the local model is switched off (since %s, by %s)",
                     time.strftime("%d/%m %H:%M", time.localtime(self._model_off["since"])),
                     self._model_off["by"] or "?")
        if self.agent is not None:
            self.agent.off = self.no_llm

    def _build_watchers(self, no_llm: bool):
        """The internet's and the hosts' logs, each on a task of its own (loop)."""
        cfg, agent = self.cfg, self.agent
        # What the logs showed about access, kept until the owner marks it handled
        # (seclog.py) — both watchers write to it, the Security tab reads it.
        self.seclog = SecLog(self.state)
        self.wanwatch = WanWatcher(cfg, self._wanwatch_alert, agent=None if no_llm else agent,
                                   llm_busy=lambda: self._llm_busy,
                                   model_on=lambda: not self.no_llm,
                                   on_event=self._on_event, seclog=self.seclog)
        # the last 24 h of blips, from the record: the digest and the Internet card counted
        # only those since the start, and a deploy made "0 short blips" out of one in the night
        try:
            self.wanwatch.blips = [(e["ts"], e["ts"] + e["s"]) for e in
                                   wanexplain.moments(self.state, time.time() - 86400) if e["kind"] == "blip"]
        except Exception:
            log.debug("blips not restored", exc_info=True)
        # The same treatment for the LOGS OF THE HOSTS themselves (a home server, a VPS).
        # Third task, third clock: an ssh round trip to a wedged box must not stall the ping
        # loop or the sweep, and it routes through `_wan_alert` so its findings inherit the
        # outbox.
        self.hostlog = HostLogWatcher(cfg, self._wan_alert,
                                      agent=None if no_llm else agent,
                                      llm_busy=lambda: self._llm_busy,
                                      model_on=lambda: not self.no_llm,
                                      wan_context=lambda: self.wanwatch._wan_context(time.time()),
                                      wan_down=lambda: self.wanwatch.blackout,
                                      on_event=self._on_event, seclog=self.seclog,
                                      # Cloudflare Access in front of the tunnel, checked
                                      # from outside the moment someone logs in through it
                                      access_check=lambda n: self.exposure._name_check(n))
        # first start with seclog.py: what the Security tab listed must not vanish
        self.seclog.seed(self.state.events(time.time() - 24 * 3600, "finding"),
                         lambda src: router_host(self.cfg) if src == "router log" else next(
                             (h.ip for h in self.hostlog.hosts if src == f"host log {h.name}"), "")
                         or next((d.ip for d in self.inv.devices if src == f"device log {d.name}"), ""))
        # the model's tools read what the watchers already hold
        self.executor.wanwatch = self.wanwatch
        self.executor.hostlog = self.hostlog

    def _build_features(self, no_llm: bool):
        """Everything else, in the order each needs the ones before it."""
        cfg, inv, agent = self.cfg, self.inv, self.agent
        # the dashboard's password and the browsers logged in with it (login.py)
        self.login = Login(self)
        # config.yaml and inventory.yaml, changed from the dashboard (settings.py): a save is
        # written at once and runs from the next restart (request_restart)
        self.settings = Settings(self, str(cfg.get("_path") or "config.yaml"),
                                 str(getattr(inv, "path", "") or "inventory.yaml"))
        self._restart_ev = asyncio.Event()
        self.restart_asked = ""          # who asked; the loop ends, then main() starts over
        self.dashboard = Dashboard(self)
        # The owner's questions, over lanowl's own bot and the dashboard's Ask box.
        self.chat = Chat(self)
        self.mqtt.on_ask = self.chat.on_mqtt
        # What the model may propose and the owner approves with a button (shadow mode:
        # nothing is executed). See actions.py.
        # The owner's device logins (secrets.yaml), for reboots, updates and backups.
        self.access = Access(cfg, inv)
        # ...and a device whose ssh host key changed: said once, its new key written only on the
        # owner's Accept on the dashboard (hostkeys.py). Every login lanowl makes tells it.
        self.hostkeys = HostKeys(self)
        self.access.on_hostkey = self.hostkeys.heard
        self.hostlog.on_hostkey = self.hostkeys.heard
        # The WAN watcher logs in to the backup router (and finds the update check's login)
        # with these too: a login may be named only in the inventory (`credentials:`), and an
        # Access built from the config alone would not find it.
        self.wanwatch._access = self.access
        self.actions = Actions(self)
        self.executor.actions = self.actions
        # Updates, pending reboots, known vulnerabilities: daily, and a monthly scan.
        self.updates = Updates(self)
        # ...each of the scan's CVE matches checked against the machine's own build or NVD, and
        # read by the model: does it apply here? (cves.py)
        self.cves = Cves(self)
        self.executor.cves = self.cves
        # the sites (sites.py): the main one, the VPN hub, remote ones — and the remote devices the
        # owner picked from their DHCP, added to the inventory here
        self.sites = Sites(self)
        self.names.apply(self.inv)       # the devices watched from a site's network, named too
        # the model's daily security review, after the update check (exposure.py)
        self.exposure = Exposure(self)
        self.needs = Needs(self)        # what the owner dismissed from Needs you
        # Backups of the machines onto the owner's store: monthly, and before updates.
        self.backups = Backups(self)
        # The model's own scheduled looks, beyond the hourly audit (reviews.py): what is
        # slowly changing, what changed in the machines' configurations. None pages: what is
        # new rides the next digest, once.
        self.drift = Drift(self)
        self.configwatch = ConfigWatch(self)
        self.reviews = (self.drift, self.configwatch)
        # lanowl's own releases (selfupdate.py): a daily look at GitHub, one digest line a
        # version, and the word "update" for the optional updater container
        self.selfupdate = SelfUpdate(self)
        # ...the fix for a finding, written out for the owner to apply themselves (never run), and
        # every diagnosis graded once its problem is over (fixes.py, scorecard.py)
        self.fixes = Fixes(self)
        self.scorecard = Scorecard(self)
        # Notes the model keeps across conversations (memory.py): written only in the
        # owner's own questions, read by every model run.
        self.memory = Memory(self)
        self.executor.memory = self.memory
        if self.agent is not None:
            self.agent.memory = self.memory
        # The model's shell, in the sandbox beside this container (shell.py): offered in
        # the owner's questions only, and only while its isolation is proven.
        self.shell = Shell(self)
        self.executor.shell = self.shell
        # ...and the hourly audit's own: offline, no internet, no DNS
        self.shell_audit = Shell(self, audit=True)
        self.executor.shell_audit = self.shell_audit
        # lanowl's own records (records.py): a question may be about anything lanowl knows,
        # did or decided
        self.records = Records(self)
        self.executor.records = self.records
        # ...and a device read by the owl itself, with lanowl's own login for it (devread.py):
        # in the owner's questions only, a fixed read-only command per read
        self.devreads = DeviceReads(self)
        self.executor.devices = self.devreads
        # ...and a command the owl writes itself, on the same devices and the Shellys
        # (devcmd.py): at once when it is on its kind's read-only list, else after the owner's
        # approval
        self.devcmds = DeviceCommands(self)
        self.executor.commands = self.devcmds
        # ...and on a clock, with the same logins (devwatch.py): every device's ports and new log
        # lines once an hour, the main router's ports every minute over its connection. Its own
        # task; what it tells goes the way the host logs' findings go.
        self.devwatch = DevWatch(self, self._wan_alert, agent=None if no_llm else agent,
                                 llm_busy=lambda: self._llm_busy,
                                 model_on=lambda: not self.no_llm, on_event=self._on_event)
        self.executor.devwatch = self.devwatch
        rec = self.state.load_record("telegram_chat") or {}
        self.poller = TelegramPoller(
            cfg, self.chat.on_telegram, offset=int(rec.get("offset") or 0),
            persist=lambda off: self.state.save_record("telegram_chat", {"offset": off}),
            on_callback=self.chat.on_callback)

    def _on_event(self, kind: str, value=None, detail: str = "", ts=None):
        """History for the weekly review: WAN outages, log-check verdicts, messages sent."""
        self.state.record_event(kind, value, detail or "", ts)

    @property
    def no_llm(self) -> bool:
        """No model: `--no-llm` for this run, none set in config.yaml, or switched off by
        the owner (set_model)."""
        return self._no_llm_cli or self._no_model or self._model_off is not None

    @contextlib.asynccontextmanager
    async def model_turn(self):
        """Hold the model: one audit, review or answer at a time, and the log triages
        stand aside while it is held."""
        async with self._llm_lock:
            self._llm_busy = True
            try:
                yield
            finally:
                self._llm_busy = False

    def request_check(self):
        """'Check now', from the dashboard button or /check."""
        self._check_asked = time.time()
        self._loop.call_soon_threadsafe(self._trigger.set)

    def request_weekly(self, reason: str = "requested"):
        if self._weekly_task is not None and not self._weekly_task.done():
            return
        self._weekly_task = asyncio.ensure_future(self._run_weekly_guarded(reason))

    def _on_command(self, payload):
        """Invoked from the MQTT (paho) thread on lanowl/cmd -> wake the loop."""
        log.info("check-now command received: %r", str(payload)[:40])
        self.request_check()

    # --- one deterministic cycle ------------------------------------------
    async def sweep_cycle(self):
        await self._refresh_interfaces()
        snap, ollama = await asyncio.gather(
            run_sweep(self.cfg, self.inv, self._mac_index, self._iface_index),
            self._probe_ollama())
        snap.ollama = ollama
        from . import routeros
        rt = routeros.shared(self.cfg)
        snap.router_api = rt.status() if rt.enabled else None
        if ollama is not None:
            # one refused connection while Ollama restarts is not an outage: same debounce
            # as a device. build_report reads the confirmed status from down_ips.
            self.tracker.update(OLLAMA_KEY, ollama.ok)

        # debounce WAN + each device via the tracker. The *confirmed* status is what the
        # report sees: one sweep in which all targets happen to miss is a blip, not an
        # outage, and must not page — that needs `debounce_fails` consecutive failed sweeps,
        # the same rule devices get. (Previously the tracker could only force wan_ok False,
        # never hold it True while the debounce counted, so a single missed sweep alerted.)
        # snap.wan keeps the raw per-target results for the alert detail and for the
        # wan-path trouble heuristic, which must still react on the very first miss.
        self._wan_raw_ok = snap.wan_ok   # before the debounce rewrites it: can we send at all?
        self.tracker.update(WAN_KEY, snap.wan_ok)
        snap.wan_ok = self.tracker.status(WAN_KEY) is not False
        # The watcher probes 4x more often and confirms in ~30s, so when it says the WAN is
        # down it knows sooner than this loop does. Let it win, so the dashboard, digest and
        # LLM context agree with what was already paged. It cannot force the WAN *up*: the
        # sweep's own debounce stays authoritative for the healthy direction.
        if self.wanwatch.blackout:
            snap.wan_ok = False
            self._wan_raw_ok = False

        snap.wan_path = await self._check_wan_path(snap)

        self._record(snap)

        # Scheduled-offline gear dozing off / waking late is still 'asleep', not an outage.
        # Needs the tracker (how long it has been dark), so it runs after the debounce update
        # and before anything reads expected_down. History above keeps the raw truth.
        apply_offline_grace(self.cfg, snap, self.tracker)
        self._heartbeat(snap)

        self.executor.snapshot = snap   # forensics needs the current picture
        report = self._make_report(snap)

        # WAN is back: deliver what was queued during the outage. Not awaited: a Telegram that
        # does not answer takes most of a minute to give up on, and no sweep would run meanwhile.
        # What this cycle has to say comes after it all the same (_direct_or_queue). Gate on the
        # raw probe, not the debounced status: the send happens now, so what matters is whether
        # the internet answers now.
        if self.outbox.pending and self._wan_raw_ok and not self.no_telegram:
            self._spawn_send(self._drain(self._open_incident_keys()))

        incident = self._diff_criticals(report, snap)
        self.actions.tick()        # a proposal nobody answered expires, and its buttons go
        self.shell.tick()          # the sandboxes' isolation: at start, then daily at most
        self.shell_audit.tick()    # (the security review proves it every morning too)
        self.sites.tick()          # the remote sites' DHCP, every half hour
        try:
            self.needs.look()      # a card dismissed from Needs you is back with something new
        except Exception:
            log.exception("needs you: the dismissed cards could not be looked at")
        return snap, report, incident

    def _record(self, snap):
        """The sweep in the history: a sample for each device, and the ones that went down or up."""
        new_transitions = []
        for d in snap.devices:
            # a device may carry its own `debounce_fails` (the WireGuard sites do)
            t = self.tracker.update(d.ip, d.up, debounce_fails=d.attrs.get("debounce_fails"))
            self.state.record_sample(d.ip, d.up, d.latency_ms,
                                     {"failed": d.failed_services()}, ts=snap.ts)
            if t:
                t.detail = d.name   # the history outlives inventory edits: name it now
                new_transitions.append(t)
                self.state.record_transition(t)
        self.state.commit()
        if new_transitions or not self._logbook_sent:
            self._publish_logbook(snap.ts)

    def _heartbeat(self, snap):
        """Dead man's switch. A supervisor restarts a process that CRASHES; nothing notices
        one that is merely stuck — a wedged socket, a hung ping subprocess, a host asleep —
        and a monitor that has quietly stopped monitoring looks exactly like a network where
        nothing is wrong. This is the one fact that cannot be self-reported: somebody else
        has to observe its absence, so it is published retained for a watchdog on ANOTHER
        machine (`<base_topic>/heartbeat`)."""
        self._sweeps += 1
        self.mqtt.publish("heartbeat", {
            "ts": snap.ts, "pid": os.getpid(), "sweeps": self._sweeps,
            "uptime_s": round(snap.ts - self._started),
            "interval_s": self.cad.get("sweep_interval_s", 60),
            "devices": len(snap.devices),
        }, retain=True)

    def _hold_flapping(self, report: dict):
        """A degraded service that fails every other sweep (a smart plug's http/80: failed,
        fine, failed…) turned the page Degraded and All good once a
        minute while its incident stayed open. Until the gate closes the incident — the same
        moment Telegram hears it is over — it stays on the report, marked as coming and going,
        and the health follows it."""
        present = {self._key(i) for i in report.get("issues") or []}
        held = []
        for k in self.gate.open_keys():
            ep = self.gate._eps.get(k)
            if (k in present or ep is None or ep.issue.get("kind") != "degraded"
                    or self.pauses.is_paused(ep.issue.get("ip"))):
                continue
            held.append({**ep.issue, "since": ep.started, "comes_and_goes": True})
        if not held:
            return
        report["issues"] = list(report.get("issues") or []) + held
        sevs = {i.get("severity") for i in report["issues"]}
        if "critical" in sevs:
            report["overall_health"] = "critical"
        elif sevs & {"high", "warning"} and report.get("overall_health") == "ok":
            report["overall_health"] = "degraded"

    def _make_report(self, snap) -> dict:
        """The deterministic report for `snap`, kept for the dashboard and published.

        Also run straight after a pause or resume, on the last sweep's snapshot, so the
        page shows the change at once instead of up to a minute later. For the same reason
        the inventory as it is NOW wins over the snapshot: a renamed device shows its new
        name, and one no longer watched leaves the page (one DHCP moved is still owned at
        its old address until the next sweep finds it at the new one)."""
        snap.devices = [d for d in snap.devices if self.inv.owns(d.ip, d.name)]
        for d in snap.devices:
            dev = self.inv.get(d.ip)
            if dev is not None:
                d.name = dev.name
            d.paused = self.pauses.is_paused(d.ip)
            if self.held_until(d.ip):
                d.held = d.expected_down = True
        down_ips = set(self.tracker.down_ips())
        # ...and WHEN each of them stopped answering, so the issue can say so. The first
        # miss, not the confirming sweep — see StatusTracker.down_since.
        report = build_report(snap, self.inv, down_ips, self.cfg,
                              down_since={ip: self.tracker.down_since(ip) for ip in down_ips})
        self._hold_flapping(report)
        report = merge_llm(report, None)  # ensures a deterministic summary is present
        report["wan_watch"] = self.wanwatch.snapshot_state()
        if self.hostlog.enabled:
            report["host_logs"] = self.hostlog.snapshot_state()
        if self.wanwatch.enabled and self.wanwatch.observed:
            # ok | backup | down. The watcher probes 4x more often and owns the definition
            # of these three states, so the dashboard box follows it rather than the sweep's
            # own 60s-old answer. Same reason `snap.wan_ok` above defers to it. `observed`
            # keeps `--once` — which builds the watcher but never runs its loop — from
            # overwriting a real answer with an untouched default.
            report["wan_state"] = report["wan_watch"]["state"]
        answering = {d.ip: d.up for d in snap.devices}
        report["paused"] = [
            {"ip": e["ip"], "name": self._name(e["ip"], e["name"]), "ts": e["ts"],
             "by": e["by"], "up": answering.get(e["ip"])}
            for e in self.pauses.entries()]
        if self._model_off:
            report["model_off"] = dict(self._model_off)
        self._last_report = report
        self.mqtt.publish("status", report, retain=True)
        return report

    def refresh_report(self):
        """The report again from the last sweep, after a change the page must show now (a
        device no longer watched, a rename) rather than at the next sweep."""
        if self.executor.snapshot is not None:
            self._make_report(self.executor.snapshot)

    async def probe_now(self, ip: str):
        """A device just added to the inventory (watched from a site's DHCP): probed at once and
        put into the last sweep's snapshot, so the page shows it now instead of at the next
        sweep. Only the page: its first sample, and any up or down, are the next sweep's."""
        dev, snap = self.inv.get(ip), self.executor.snapshot
        if dev is None or snap is None or any(d.ip == ip for d in snap.devices):
            return
        st = await _sweep_device(dev, self.cfg, asyncio.Semaphore(4), self._mac_index,
                                 asleep_modes_at(self.cfg, time.time()), self._iface_index)
        if self.inv.get(ip) is dev and not any(d.ip == ip for d in snap.devices):
            snap.devices.append(st)
            self._make_report(snap)

    def _name(self, ip: str, fallback: str = "") -> str:
        dev = self.inv.get(ip)
        return dev.name if dev else (fallback or ip)

    # --- paused devices (pause.py) ----------------------------------
    def set_paused(self, ip: str, paused: bool, by: str, now: Optional[float] = None) -> dict:
        """Pause or resume one device. `by`: dashboard | telegram.

        Returns {"ok", "changed", "text"}, `text` being what the owner is told. From the
        dashboard it also goes to Telegram: a pause must never be silent (a login can be
        shared). From Telegram it is the reply, which the caller sends."""
        dev = self.inv.get(ip)
        if dev is None:
            return {"ok": False, "changed": False,
                    "text": f"{ip} is not a device lanowl watches."}
        who = blabel(dev.name, ip)
        now = time.time() if now is None else now
        if paused:
            if ip == self._self_ip:
                return {"ok": False, "changed": False,
                        "text": f"{who} is lanowl itself — it cannot be paused."}
            e = self.pauses.pause(ip, dev.name, by, now)
            if e is None:
                return {"ok": True, "changed": False, "text": f"{who} was already paused."}
            self._forget_incidents(ip)
            text = self._pause_text(dev, by)
        else:
            e = self.pauses.resume(ip)
            if e is None:
                return {"ok": True, "changed": False, "text": f"{who} was not paused."}
            src = " — from the dashboard" if by == "dashboard" else ""
            still = ("\n<i>It is still unreachable, so from now on it is reported as down.</i>"
                     if self.tracker.status(ip) is False else "")
            text = f"▶️ <b>Alerts back on</b>{src}\n\n{who}{still}"
        self._on_event("pause" if paused else "resume", None, event_detail(ip, dev.name, by), now)
        self._save_pauses()
        log.info("%s %s (%s) — by %s", "PAUSED" if paused else "RESUMED", dev.name, ip, by)
        if by != "telegram":
            self._emit_telegram("digest", text)
        if self.executor.snapshot is not None:
            self._make_report(self.executor.snapshot)
        self._publish_logbook(now)     # its outages are drawn as paused from now on
        return {"ok": True, "changed": True, "text": text}

    # --- the owner's names (names.py) ------------------------------------------
    def rename(self, ip: str = "", name: str = "", site: str = "", mac: str = "",
               by: str = "dashboard", now: Optional[float] = None) -> dict:
        """Name a device: a watched one by its address, or one on a site's network by site
        and MAC. "" = back to the inventory's name. No Telegram: it changes a label,
        and the Timeline shows it. An open incident carries on under the
        new name — the gate, what the digests told, the sent and the queued alerts are
        re-keyed — so nothing is announced as new, nor as recovered."""
        now = time.time() if now is None else now
        name = clean_name(name)
        dev = self.inv.get(ip) if ip else None
        if ip and dev is None:
            return {"ok": False, "error": f"{ip} is not a device lanowl watches"}
        if dev is None:
            if not site or not mac:
                return {"ok": False, "error": "which device?"}
            k = mac_key(site, mac)
            old = self.names.macs.get(k, "")
            self.names.set_key("mac", k, name)
            # the same MAC, watched from there: it takes the name too
            dev = next((d for d in self.inv.devices if Names.key(d) == ("mac", k)), None)
            if dev is None:
                self.state.save_record("names", self.names.dump())
                if old != name:
                    self._on_event("rename", None, json.dumps({"site": site, "mac": k.split("|", 1)[1], "from": old,
                                                               "to": name, "by": by}, ensure_ascii=False), now)
                    log.info("RENAMED %s on %s: %r -> %r (%s)", mac, site, old, name, by)
                return {"ok": True, "changed": old != name, "name": name}
        listed = (dev.attrs or {}).get("listed_name") or dev.name
        new, old = name or listed, dev.name
        self.names.set(dev, "" if new == listed else new)
        self.state.save_record("names", self.names.dump())
        if new == old:
            return {"ok": True, "changed": False, "name": new, "listed": listed}
        self.inv.rename(dev, new)
        self._rekey(dev.ip, old, new)
        self.pauses.renamed(dev.ip, new)
        self._save_pauses()
        self._on_event("rename", None, json.dumps({"ip": dev.ip, "from": old, "to": new, "by": by},
                                                  ensure_ascii=False), now)
        log.info("RENAMED %s: %r -> %r (%s)", dev.ip, old, new, by)
        self.refresh_report()
        self._publish_logbook(now)
        return {"ok": True, "changed": True, "name": new, "listed": listed}

    def _rekey(self, ip: str, old: str, new: str):
        """Issue keys carry the device's name (_key: kind:ip:group:device): every record of
        what the owner was told moves to the new one."""
        def nk(k):
            p = str(k).split(":", 3)
            return f"{p[0]}:{ip}:{p[2]}:{new}" if len(p) == 4 and p[1] == ip and p[3] == old else k
        n = self.gate.rekey(nk)
        self._told = {nk(k) for k in self._told}
        self._digest_news = {nk(k) for k in self._digest_news}
        self._cause_owed = {nk(k): t for k, t in self._cause_owed.items()}
        self.together.rekey(nk)
        self._alert_msgs = {nk(k): v for k, v in self._alert_msgs.items()}
        self._incident_issues, self._triage = ({nk(k): ({**v, "device": new} if nk(k) != k else v)
                                                for k, v in d.items()} for d in (self._incident_issues, self._triage))
        self.outbox.rekey(nk)
        if n:
            log.info("carried %d open incident(s) of %s over to its new name", n, ip)
        self._save_alert_record()

    # --- the owner's switch for the local model ------------------------------------------
    def set_model(self, on: bool, by: str, now: Optional[float] = None) -> dict:
        """Switch the local model on or off. `by`: dashboard | telegram.

        Off: Ollama is asked nothing but the model's listing for Settings (/api/show: its
        thinking levels; nothing is loaded) — no audits, no diagnosis on alerts, no cause lines in the
        digest, no weekly note, no security review, no log triage, no answers. Whatever it is
        doing stops at once and ends as a model that failed (LlmAgent.cut), the model is
        unloaded from the model server, and the Ollama check is no longer probed, so stopping
        Ollama does not page. The sweep, the alerts and the digests go on without it (_digest_without_model).
        It comes back on only by hand, and, as with a pause, a switch made on the dashboard
        is said on Telegram. Returns {"ok", "changed", "text"}."""
        now = time.time() if now is None else now
        if self._no_llm_cli or self.agent is None:
            return {"ok": False, "changed": False,
                    "text": "lanowl was started with --no-llm: there is no model to switch on."}
        if self._no_model:
            return {"ok": False, "changed": False, "text": f"🦉 The owl is off: {NO_MODEL}."}
        if on == (self._model_off is None):
            return {"ok": True, "changed": False,
                    "text": f"The local model is already {'on' if on else 'off'}."}
        src = " — from the dashboard" if by == "dashboard" else ""
        if on:
            self._model_off = None
            self.agent.off = False
            # a listing that failed while it was off (Ollama stopped too) waits no 10 minutes:
            # the first call asks the model's thinking levels again
            self.agent._think_tried = 0.0
            text = (f"🦉 <b>The owl is awake</b> — local model on{src}\n\n<i>Audits, diagnoses, answers and reviews are "
                    f"back. The first one loads the model, so it takes longer.</i>")
        else:
            self._model_off = {"since": now, "by": by}
            self.agent.off = True
            n = self.agent.cut() + self.dashboard.chats.stop_all("Stopped — the model was switched off.")
            # its check is no longer probed: an open Ollama incident would otherwise end as
            # "back online" once the issue is gone from the report
            self._forget(lambda i: i.get("device") == "Ollama" and i.get("group") == "services",
                         "Ollama")
            self._unload_task = asyncio.ensure_future(self._unload_model())
            text = (f"🦉 <b>The owl is asleep</b> — local model off{src}\n\n<i>No audits, diagnoses, answers or reviews "
                    f"until you switch it back on (/model on, or on the dashboard). Alerts and "
                    f"digests go on without it.</i>" + ("\nWhat it was doing has been stopped." if n else ""))
        self._on_event("model", 1 if on else 0, by, now)
        self._save_model_switch()
        log.info("LOCAL MODEL %s — by %s", "ON" if on else "OFF", by)
        if by != "telegram":
            self._emit_telegram("digest", text)
        if self.executor.snapshot is not None:
            self._make_report(self.executor.snapshot)
        return {"ok": True, "changed": True, "text": text}

    def model_view(self) -> dict:
        m = self._model_off or {}
        return {"on": not self.no_llm, "cli": self._no_llm_cli, "unset": self._no_model,
                "since": m.get("since"), "by": m.get("by"), "name": model_name(self.cfg)}

    async def _unload_model(self):
        if await self.agent.unload():
            log.info("model %s unloaded from Ollama", self.agent.model)

    def _save_model_switch(self):
        if not self._persist_alerts:
            return
        try:
            self.state.save_record("model", {"off": True, **self._model_off} if self._model_off
                                   else {"off": False})
        except Exception as e:     # never let the bookkeeping cost a sweep
            log.warning("model switch not saved: %s", e)

    def _pause_text(self, dev, by: str) -> str:
        who = blabel(dev.name, dev.ip)
        src = " — from the dashboard" if by == "dashboard" else ""
        how = ("Still pinged and graphed, but nothing about it alerts you until you /resume it "
               "(or switch its alerts back on in the dashboard). The digest reminds you it is paused.")
        crit = ("\n⚠️ A critical device: nothing about it will page you while it is paused."
                if dev.criticality == "critical" else "")
        return f"⏸ <b>Paused: no alerts</b>{src}\n\n{who}\n<i>{how}</i>{crit}"

    def _forget_incidents(self, ip: str):
        """A device just paused, or about to reboot: close its open incidents without a word
        (AlertGate.forget) and forget that a digest ever named them, so no "back online" is
        owed either."""
        self._forget(lambda i: i.get("ip") == ip and i.get("kind") in ("down", "degraded"), ip)

    def _forget(self, match, what: str):
        keys = self.gate.forget(match)
        for k in keys:
            self._told.discard(k)
            self._digest_news.discard(k)
            self._alert_msgs.pop(k, None)
            self._incident_issues.pop(k, None)
            self._triage.pop(k, None)
            self._cause_owed.pop(k, None)
        self.together.forget(keys)
        if keys:
            log.info("closed %d open incident(s) for %s without a recovery", len(keys), what)
            self._save_alert_record()

    # --- reboots in progress (reboot.py) ---------------------------
    def hold(self, ips, until: float, why: str = ""):
        """Hold these devices' alerts until `until` (0 = end the hold now). A device with an
        open incident has it closed without a word first: excused mid-incident, the gate
        would otherwise announce it "back online"."""
        now = time.time()
        for ip in ips:
            if until > now:
                if ip not in self._holds:
                    self._forget_incidents(ip)
                    log.info("alerts held for %s until %s (%s)", ip,
                             time.strftime("%H:%M", time.localtime(until)), why)
                self._holds[ip] = (until, why)
            elif self._holds.pop(ip, None) is not None:
                log.info("alerts no longer held for %s", ip)

    def held_until(self, ip: str) -> float:
        h = self._holds.get(ip)
        if h is None:
            return 0.0
        if h[0] <= time.time():
            self._holds.pop(ip, None)
            return 0.0
        return h[0]

    def _save_pauses(self):
        if not self._persist_alerts:
            return
        try:
            self.state.save_record("paused", self.pauses.dump())
        except Exception as e:     # never let the bookkeeping cost a sweep
            log.warning("pause record not saved: %s", e)

    def _pause_intervals(self, now: float) -> dict:
        """{ip: [(start, end)]} of every pause in the last 90 days (the events table)."""
        try:
            evs = [e for k in ("pause", "resume")
                   for e in self.state.events(now - 90 * 86400, kind=k, limit=2000)]
        except Exception:
            evs = []
        return intervals(evs, self.pauses.dump(), now)

    async def _refresh_interfaces(self):
        """Refresh the router's interface table for `link` checks (throttled).

        One extra read-only router read per interval; skipped entirely when no device uses
        a `link` check. A stale index is kept on a failed fetch rather than turning every
        link-checked device down because the router was briefly unreachable."""
        if not self._wants_ifaces:
            return
        now = time.time()
        if self._iface_index is not None and \
                (now - self._last_iface_check) < self.cfg.get("mikrotik", {}).get("interface_interval_s", 60):
            return
        self._last_iface_check = now
        from .discovery import fetch_interfaces
        idx = await fetch_interfaces(self.cfg)
        if idx is not None:
            self._iface_index = idx

    async def _check_wan_path(self, snap):
        """Poll which link carries the default route (main vs backup link).

        Throttled to `wan.path.interval_s` so the router log isn't flooded with one
        REST login per sweep — but checked every sweep while WAN targets are failing
        (that's exactly when a failover happens) and while on the backup (to catch
        the switch back quickly). Skipped altogether while the WAN watcher is reading it
        over the router API."""
        pcfg = self.cfg.get("wan", {}).get("path")
        if not pcfg:
            return None
        now = time.time()
        if self.wanwatch.path_is_fresh(now):
            # The watcher reads the route itself every ping round while the router API is up
            # (no login per read there); a second poll from here would only race it.
            self._wan_path = self.wanwatch.path
            return self._wan_path
        trouble = (not snap.wan_ok) or any(not ok for ok in snap.wan.values()) or \
            (self._wan_path or {}).get("on_backup")
        if trouble or (now - self._last_wan_path_check) >= pcfg.get("interval_s", 300):
            self._last_wan_path_check = now
            from .discovery import fetch_wan_path
            wp = await fetch_wan_path(self.cfg)
            # one failed read is no answer: the last known link stands (WanWatcher.set_path)
            if wp is not None and (wp.get("link") != "unknown" or self._wan_path is None):
                self._wan_path = wp
                # The watcher logs and alerts on it — see WATCHER_OWNED_KINDS.
                self.wanwatch.set_path(wp)
        return self._wan_path

    async def _probe_ollama(self):
        """The model server, as a named service rather than a device.

        A ping of the model's host and an open port are not a working model. What counts is
        whether lanowl can use the model, so it asks the URL it actually calls (from a
        container, perhaps host.docker.internal). None with the LLM off: nothing needs it."""
        if self.no_llm or self.agent is None:
            return None
        r = await probes.ollama_check(self.agent.url, self.agent.model,
                                      self.cfg.get("probes", {}).get("http_timeout_ms", 4000))
        return CheckResult("ollama", r.ok, urlsplit(self.agent.url).port, r.detail,
                           r.latency_ms, r.data, name="Ollama")

    def _diff_criticals(self, report, snap) -> bool:
        """Hand this sweep's criticals to the alert gate and send whatever it lets
        through. Returns True if something newly announced warrants an incident LLM.

        The gate — not this method — decides what is worth saying: a device that drops,
        comes back and drops again is one incident, and everything raised in the same
        sweep leaves as one message."""
        # Everything worth reporting goes through the gate, but the two tiers leave by
        # different doors — this is the difference between "the internet dropped" and "the
        # TV is off":
        #   critical  -> pages immediately, on the edge, one message per incident;
        #   warning/high -> never pages. It only earns the *next* digest the right to be
        #                sent. A standing problem is therefore reported once, not every
        #                hour for as long as it lasts.
        # A device paused while this sweep was in flight is left out too: its incident was just
        # forgotten, and must not reopen as NEW.
        current = {self._key(i): i for i in report["issues"]
                   if i.get("kind") not in WATCHER_OWNED_KINDS
                   and not self.pauses.is_paused(i.get("ip"))
                   and not i.get("comes_and_goes")}     # held below: never what keeps it open
        events = self.gate.update(current, now=snap.ts)
        formed, over, loose = self._see_together(current, events, snap)

        crit = [e for e in events if e.issue.get("severity") == "critical"]
        rest = [e for e in events if e.issue.get("severity") != "critical"]

        _log_events(events)
        try:
            said = self._tell_together(formed, events, snap)
        except Exception:                           # the criticals below never depend on it
            log.exception("devices that went off together: the message failed; each is told by itself")
            said, self.together = set(), Together()
        self._tell_criticals(crit, snap, said)
        self._note_digest_events(events, rest, snap)
        self._tell_together_back(over, loose, snap)
        self._save_alert_record()

        # incident LLM candidate: a critical was actually announced this cycle — except
        # for the WAN kinds, which are reported deterministically and must never hold up
        # the loop (see NO_LLM_KINDS). A device outage in the same cycle still triages.
        # A suppressed (already-known) issue produces no event, so it no longer re-triggers
        # the model either — the noise reduction is the same for the LLM as for Telegram.
        return any(e.kind in (NEW, STILL) and e.issue.get("kind") not in NO_LLM_KINDS
                   for e in crit)

    # --- devices that went off in the same minute (together.py) ---------------------------
    def _router_of(self, site: str) -> str:
        if site == HOUSE:
            return str((self.cfg.get("observer") or {}).get("gateway_ip") or router_host(self.cfg) or "")
        return str((self.sites.get(site) or {}).get("router") or "")

    def _see_together(self, current: dict, events: list, snap) -> tuple:
        """What together.py makes of this sweep. It only groups what the gate has decided: whatever
        breaks in it, the alerts go out as if it were not there."""
        try:
            return self._together_step(current, events, snap)
        except Exception:
            log.exception("devices that went off together: could not tell; each is told by itself")
            self.together = Together()
            return [], [], []

    def _together_step(self, current: dict, events: list, snap) -> tuple:
        """(the events that began in this sweep, those that are over, the keys let go: see step)."""
        now, sites = snap.ts, {}

        def site_of(ip):
            if ip not in sites:
                sites[ip] = self.sites.of(ip)
            return sites[ip]
        main = self._router_of(HOUSE)
        self.together.saw(snap.devices, now, self._router_of, site_of,
                          lambda ip: self.held_until(ip) or (ip == main and self.held_until("wan")))
        fresh = {e.episode.key for e in events if e.kind in (NEW, STILL)}
        formed = self.together.form(current, fresh, now, site_of, self._router_of, set(self.gate.announced_keys()))
        over, back, loose = self.together.step(current, now, self.gate.recovery_confirm_s)
        for ip in back:
            # did it start again? Its log is read hourly: sooner now, for the message that they are back
            self.devwatch.look_soon(ip, time.time() + 180)
        return formed, over, loose

    def _tell_together(self, formed: list, events: list, snap) -> set:
        """One message for each, at once: whatever its devices' severity, several gone in the same
        minute is worth knowing now. It takes the place of the criticals raised with it, and of the
        next digest. Returns the keys it told."""
        said: set = set()
        for e in formed:
            keys, groups = {m.key for m in e.members}, {m.group for m in e.members}
            raised = [x for x in events if x.kind in (NEW, STILL) and (
                x.episode.key in keys or (x.issue.get("kind") == "group" and x.issue.get("group") in groups))]
            e.also = [x.episode.key for x in raised if x.episode.key not in keys]
            crit = [x.issue for x in raised if x.issue.get("severity") == "critical"]
            log.warning("OFF TOGETHER %d devices at %s: %s", len(keys),
                        time.strftime("%H:%M:%S", time.localtime(e.at)), ", ".join(m.name for m in e.members))
            self._emit_telegram("critical" if crit else "digest", format_together(e, crit, snap),
                                keys=sorted(keys) + e.also,
                                event={**gate_event(raised), "title": f"{len(keys)} devices went off together"})
            said |= keys | set(e.also)
            self._told |= {m.key for m in e.members if m.severity != "critical"}
        return said

    def _recovered(self, keys: list, now: float) -> list:
        return [AlertEvent(RECOVERED, ep.issue, ep, ep.flaps, ep.duration(now))
                for k in keys if (ep := self.gate.episode(k)) is not None]

    def _tell_together_back(self, over: list, loose: list, snap):
        # back for good while most of the others stay off: each its own recovery, as if it had been alone
        # (with its restart, which was kept for the message it no longer waits for).
        boots, crit, rest = dict(loose), [], []
        for x in self._recovered(list(boots), snap.ts):
            k, critical = x.episode.key, x.issue.get("severity") == "critical"
            if critical or boots[k] is not None or (k in self._told and self._recovery_is_news(x)):
                (crit if critical else rest).append(x)
        self._told -= set(boots)
        for channel, evs, more in (("critical", crit, {}), ("digest", rest, {"follows": "down"})):
            apart = [x for x in evs if boots[x.episode.key] is not None]
            for some in [[x for x in evs if x not in apart], *([x] for x in apart)]:
                for msg in format_alerts(some, snap):
                    if some[0] in apart:
                        msg += f"\nIt {started_again(boots[some[0].episode.key], snap.ts)}."
                    self._emit_telegram(channel, msg, event={**gate_event(some), **more})
        for e in over:
            back = self._recovered([m.key for m in e.members if m.clear], snap.ts)
            groups = [x for x in self._recovered(e.also, snap.ts) if x.episode.clear_since]
            log.info("BACK TOGETHER %d of %d devices", len(back), len(e.members))
            for m in e.members:
                if m.clear:
                    self._told.discard(m.key)
            if not self._back_is_news(e):
                continue
            for m in e.members:
                if not m.clear:
                    # named as still off: it is owed a word when it is back, whatever its own incident
                    # had been through while its recovery waited here
                    if (ep := self.gate.episode(m.key)) is not None:
                        ep.announced = True
                    if m.severity != "critical":
                        self._told.add(m.key)
            crit = bool(e.also) or any(m.severity == "critical" for m in e.members)
            self._emit_telegram("critical" if crit else "digest",
                                format_together_back(e, snap, [x.issue.get("device") for x in groups]),
                                event={**gate_event(back + groups), "follows": "down",
                                       "title": f"{len(back)} devices back online"})

    def _back_is_news(self, e) -> bool:
        """...as each recovery by itself would be: a critical one always, the others as the owner set."""
        return bool(e.also) or any(m.severity == "critical" or self._severity_is_news(m.severity) for m in e.members)

    def restart_told(self, ip: str, boot: float) -> bool:
        """devwatch.py read that `ip` started again: True when the message that its event is over
        will say so, and nothing else has to."""
        e = self.together.of(ip)
        return e is not None and self._back_is_news(e) and self.together.restarted(ip, boot, time.time())

    def _one_cause(self, llm: dict):
        """The model's issue about a device that is off with others: a cause of its own there is
        wrong by the code's own count, whatever the prompt said. Words that only explain its silence
        give way to the fact; anything else it found stands, with the fact after it."""
        for d in llm.get("issues") or []:
            m = re.search(r"\((\d{1,3}(?:\.\d{1,3}){3})\)", str(d.get("device") or ""))
            ip = next((x for x in (str(d.get("ip") or ""), m.group(1) if m else "") if x and x != "-"), "")
            e = self.together.of(ip)
            said = d.get("root_cause") if isinstance(d.get("root_cause"), str) else ""
            if e is None or e.member(ip).clear or shared_cause(said):
                continue
            fact = (f"went off with {plural(len(e.members) - 1, 'other device')} at "
                    f"{time.strftime('%H:%M:%S', time.localtime(e.at))}")
            if not own_silence(said):
                d["root_cause"] = f"{said.rstrip()} (it {fact})"
                continue
            log.info("audit: a cause of its own for %s, off with %d others: replaced %r", ip, len(e.members) - 1, said[:160])
            d["root_cause"] = f"{fact}: one shared cause, not this device"
            d["recommendation"] = "Check the power, the access point or the switch they share."

    # --- the cause of something already told -----------------------------------------------
    def _owe_cause(self, key: str, issue: dict, now: float):
        """The owner has just been told of `issue`, without its cause."""
        if issue.get("severity") != "info" and issue.get("kind") not in NO_LLM_KINDS \
                and not self.together.tells(key):
            self._cause_owed.setdefault(key, now)

    def _cause_found(self, report: dict, now: float) -> list:
        """[(key, device)] whose cause this audit names and the owner was never given: told as "unknown",
        or before the owl had looked. News once, also when the device is back by now."""
        self._cause_owed = {k: t for k, t in self._cause_owed.items() if now - t < 86400}
        found = [d for d in (report.get("llm") or {}).get("issues") or []
                 if d.get("severity") in ("critical", "high", "warning") and says_cause(d.get("root_cause"))]
        out = []
        for k in self._cause_owed:
            _, ip, _, name = (k.split(":", 3) + ["", "", ""])[:4]
            if match_diagnosis({"ip": ip, "device": name}, found):
                out.append((k, name))
        return out

    def _tell_criticals(self, crit: list, snap, said: Optional[set] = None):
        # A batched message covers several incidents and so belongs to no single one; only a
        # message about exactly one incident can be tagged with its key (which is what lets
        # the outbox notice later that it has already healed). Every key it announces is
        # remembered with it, though: that is what lets the incident triage edit its
        # diagnosis into the right message. Alerts and recoveries are formatted apart so the
        # recovery is never tagged with the key of an alert that happened to share its sweep.
        # What a message about devices gone together already told (`said`) is not told again, but
        # the owl still looks into it.
        every = [e for e in crit if e.kind in (NEW, STILL)]
        raised = [e for e in every if e.episode.key not in (said or ())]
        raised_keys = [e.episode.key for e in raised]
        for msg in format_alerts(raised, snap):
            self._emit_telegram("critical", msg,
                                key=raised_keys[0] if len(raised_keys) == 1 else "",
                                keys=raised_keys, event=gate_event(raised))
        back = [e for e in crit if e.kind == RECOVERED
                and not self.together.covers(e.episode.key, e.episode.clear_since)]
        for msg in format_alerts(back, snap):
            self._emit_telegram("critical", msg, event=gate_event(back))
        # what the next incident triage is asked to explain (see run_llm_audit)
        self._incident_issues = {e.episode.key: e.issue for e in every
                                 if e.issue.get("kind") not in NO_LLM_KINDS}
        for e in every:
            self._owe_cause(e.episode.key, e.issue, snap.ts)

    def _note_digest_events(self, events: list, rest: list, snap):
        """What does not page: news for the next digest, and a word when it is over."""
        # A problem the user was told about earns a note when it goes away — otherwise the
        # last thing they heard about the boiler is that it was unreachable. Criticals
        # already get this from `crit` above; this is the same courtesy for everything that
        # left by the digest door. The gate has already confirmed the recovery is real
        # (`recovery_confirm_s` of continuous quiet), so this cannot chatter on a flap.
        healed = [e for e in rest
                  if e.kind == RECOVERED and e.episode.key in self._told
                  and not self.together.covers(e.episode.key, e.episode.clear_since)
                  and self._recovery_is_news(e)]

        # News is tracked per issue KEY, not as a flag. An issue that opens and heals again
        # between two hourly audits (six cameras blinking on tcp/554 at 02:00, back by
        # 02:17) is not worth a message: by digest time there is nothing to look at. Only
        # a key that is still open when the digest runs earns one.
        for e in rest:
            if e.kind in (NEW, STILL):
                if not self.together.tells(e.episode.key):
                    self._digest_news.add(e.episode.key)
            elif e.kind == RECOVERED:
                self._digest_news.discard(e.episode.key)
        # Forget the key on ANY recovery, not just a non-critical one. An issue can change
        # severity between the digest that named it and the recovery (a `high` device that
        # a group-majority escalation later made `critical`), and clearing it only from the
        # `rest` branch would leave it in `_told` for the life of the process.
        # One that recovers with others stays owed until their message (_tell_together_back).
        for e in events:
            if e.kind == RECOVERED and not self.together.covers(e.episode.key, e.episode.clear_since):
                self._told.discard(e.episode.key)

        # Sent on the digest channel, never the critical one: a device coming back is good
        # news, and good news must not use the door reserved for things that page.
        for msg in format_alerts(healed, snap):
            # it closes what a digest told: the webhook says it only if it got that digest
            self._emit_telegram("digest", msg, event={**gate_event(healed), "follows": "digest"})

    # --- the alert record, across restarts ---------------------------------
    def resume_alerts(self, now: Optional[float] = None):
        """Take back what the last process had told the user, and keep it from now on.

        Kept only in memory, a restart would re-page every open critical as NEW, send the
        daily digest reminder at once because `_last_digest_sent` was 0, and forget which
        digest-reported devices were owed a "back online". The WAN watcher keeps its own
        record next to this one."""
        now = time.time() if now is None else now
        rec = self.state.load_record("alerts") or {}
        n = self.gate.restore(rec.get("gate"), now)
        self._told = set(rec.get("told") or [])
        self._digest_news = set(rec.get("digest_news") or [])
        self._newdev_told = dict(rec.get("new_devices_told") or {})
        self.together.restore(rec.get("together"), now)
        owed = rec.get("cause_owed")
        self._cause_owed = {str(k): num(t, 0) for k, t in owed.items()} if isinstance(owed, dict) else {}
        self._last_digest_fp = rec.get("last_digest_fp") or ""
        self._last_digest_sent = float(rec.get("last_digest_sent") or 0.0)
        self._sent_log = list(rec.get("sent_log") or [])[-80:]
        wrec = self.state.load_record("weekly") or {}
        self._weekly_last = float(wrec.get("last") or 0.0)
        # when lanowl began watching (its oldest event, else now): the first review waits
        # for a week of it. Kept, so a quiet house with no events does not wait forever.
        self._weekly_since = float(wrec.get("since") or 0.0) \
            or min(self.state.first_event_ts() or now, now)
        if not wrec.get("since"):
            self.state.save_record("weekly", {**wrec, "since": self._weekly_since})
        w = self.wanwatch.restore_record(self.state.load_record("wanwatch"), now)
        self.wanwatch.persist = lambda r: self.state.save_record("wanwatch", r)
        self._persist_alerts = True
        log.info("resumed the alert record: %d incident(s), %d announced, %d told by digest, "
                 "%d WAN episode(s)", n, len(self.gate.announced_keys()), len(self._told), w)
        self._drop_gone()

    def _drop_gone(self):
        """At the start, once everything is built (the sites' watched devices are in the inventory
        now): each feature drops the live rows of a machine it no longer works from — a device the
        owner took out of the inventory leaves Security here (gone.py). Updates first: the CVE
        check reads which machines the scan still matches."""
        for name in ("updates", "cves", "exposure", "configwatch", "backups", "devwatch", "drift"):
            mod = getattr(self, name, None)       # a test's Lanowl may be half built
            if mod is not None:
                with self._job(f"{name}: dropping what is no longer watched"):
                    mod.drop_gone()
        # an incident still open for a device that is gone ends without a "back online": the
        # gate restored it, and its issue will never come back to close it the usual way
        self._forget(lambda i: i.get("kind") in ("down", "degraded") and bool(i.get("ip"))
                     and not self.inv.owns(i["ip"], str(i.get("device") or "")),
                     "devices no longer in the inventory")

    def _save_alert_record(self):
        if not self._persist_alerts:
            return
        rec = {
            "gate": self.gate.dump(),
            "told": sorted(self._told),
            "digest_news": sorted(self._digest_news),
            "together": self.together.dump(),
            "cause_owed": dict(self._cause_owed),
            "new_devices_told": dict(self._newdev_told),
            "last_digest_fp": self._last_digest_fp,
            "last_digest_sent": self._last_digest_sent,
            "sent_log": self._sent_log[-80:],
        }
        if rec == self._alerts_saved:        # every sweep comes here; most have nothing new to write
            return
        try:
            self.state.save_record("alerts", rec)
            self._alerts_saved = rec
        except Exception as e:     # losing the record must never cost a sweep
            log.warning("alert record not saved: %s", e)

    @staticmethod
    def _key(issue) -> str:
        return f"{issue['kind']}:{issue['ip']}:{issue['group']}:{issue['device']}"

    def _recovery_is_news(self, event) -> bool:
        """Is this healed non-critical issue worth its own Telegram message?

        Default: yes, for anything that was reported — that is the point. The floor is a
        knob rather than a hard-coded tier because the gear at the bottom of the inventory
        is the flappiest (a relay on a dusk timer, a flaky sensor), and the person reading the
        phone is the only one who can say where 'good to know' turns into noise."""
        return self._severity_is_news(event.issue.get("severity", "info"))

    def _severity_is_news(self, sev: str) -> bool:
        a = self.cfg.get("alerts", {}) or {}
        if not a.get("notify_recovery", True):
            return False
        floor = str(a.get("recovery_min_severity", "info"))
        return _SEV_RANK.get(sev, 0) >= _SEV_RANK.get(floor, 0)

    def _open_incident_keys(self) -> set:
        """Every incident either gate currently holds open.

        The outbox uses this to word a delayed message honestly: something queued during a
        blackout may well have healed by the time there is a route to Telegram again."""
        return set(self.gate.open_keys()) | set(self.wanwatch.open_keys())

    def _emit_telegram(self, channel: str, text: str, key: str = "",
                       wan_ok: Optional[bool] = None, keys=None, event: Optional[dict] = None,
                       webhook: Optional[bool] = None):
        """channel: 'critical' or 'digest'. Always published to MQTT, so the dashboard's
        event log sees what was said; then delivered to Telegram.

        `event` says what the message is, for the webhook (webhook.py): {"category", "type",
        "severity"} and, for a gate message, its title and incidents (webhook.gate_event). Left
        out, the category is "other" and the rest is read from the text. `webhook`: None, hand it
        over here; True or False, the caller already did (`_wan_alert` does, before it may wait on
        the outbox) and that is what `_webhook_say` told it. The records say where each message
        went ("to": telegram, webhook), for the dashboard's lines.

        This process sends, with retries, and anything that cannot be delivered goes to the
        outbox — including a digest. Nothing else on the network is in the path, which is
        the point: the alert that says a server is down must not depend on that server.

        A message that cannot leave the network (no WAN right now) is held in
        the outbox and flushed, in order and stamped with its original time, on the first
        sweep that sees the WAN answer again. `wan_ok` overrides that judgement for a
        caller with a fresher one — the WAN watcher pings four times as often as this
        loop, and its answer is up to 60s newer."""
        if self.no_telegram:
            log.info("telegram suppressed (--no-telegram) [%s]: %.100s", channel, text)
            return
        keys = list(keys or ([key] if key else []))
        # Before Telegram's own turns, and before the records, which say where the message went:
        # the webhook works with Telegram not set up, and what the outbox holds for a blackout
        # must not be handed over again when it is flushed.
        if webhook is None:
            webhook = self._webhook_say(channel, text, key, event)
        tg_set_up = bool(str((self.cfg.get("telegram") or {}).get("chat_id") or ""))
        # where it went: held in the outbox still counts for Telegram, it will be delivered
        to = (["telegram"] if tg_set_up else []) + (["webhook"] if webhook else [])
        # with its text, for "what did you send me on Sunday?" (records.py); with the issue
        # keys it announced, so outages one message announced are one incident on the
        # dashboard's Timeline (timeline.py)
        # the whole message: the Timeline shows it under "The whole message" (20000 is only a safety cap)
        self._on_event("telegram", None, json.dumps({"channel": channel, "text": text[:20000],
                                                     **({"keys": keys} if keys else {}),
                                                     "to": to},
                                                    ensure_ascii=False))
        self._sent_log = (self._sent_log + [{"ts": time.time(), "channel": channel,
                                             "text": text[:20000], "to": to}])[-80:]
        if not tg_set_up:
            # Telegram not set up (yet: a new install's setup adds it). Nothing waits in the
            # outbox, which is for a path that failed: it would hand the new chat, once there
            # is one, everything said before it existed. (A chat with no token is a mistake
            # --check names; that one still queues.)
            self.mqtt.publish(channel, {"text": text, "ts": time.time()}, retain=False)
            log.info("telegram not set up: not sent [%s]: %.100s", channel, text)
            return
        no_route = (not self._wan_raw_ok or self.tracker.status(WAN_KEY) is False) \
            if wan_ok is None else (not wan_ok)
        if no_route:
            # No path out of the network: hold it, and send it when the WAN answers again.
            self.outbox.add(text, key, keys=keys)
            return
        self.mqtt.publish(channel, {"text": text, "ts": time.time()}, retain=False)
        self._spawn_send(self._direct_or_queue(text, key, keys))

    def _spawn_send(self, coro):
        t = asyncio.ensure_future(coro)
        self._sends.add(t)
        t.add_done_callback(self._sends.discard)

    async def _drain(self, open_keys: Optional[set] = None):
        """What waits in the outbox, before anything newer (the lock: one send at a time). A send
        that fails takes most of a minute to: whoever was waiting for it does not try again."""
        async with self._tg_lock:
            if time.time() - self._drain_failed < 10:
                return
            await self.outbox.flush(self.cfg, self._open_incident_keys() if open_keys is None else open_keys,
                                    on_sent=self._remember_alert)
            if self.outbox.pending:
                self._drain_failed = time.time()

    def _webhook_say(self, channel: str, text: str, key: str = "",
                     event: Optional[dict] = None) -> bool:
        """Hand a message to the webhook's queue. Instant, and whatever goes wrong in it is
        the webhook's trouble: the sweep and Telegram must never wait on, or fail for, it.
        True when it was queued (the webhook is on, has an address and wants this kind)."""
        try:
            return self.webhook.say(channel, text, key=key, event=event) is not None
        except Exception:
            log.warning("webhook: a message could not be queued", exc_info=True)
            return False

    def _episode_start(self, key: str) -> float:
        """When the incident for `key` began, in either gate; 0.0 when none is open."""
        wg = getattr(self.wanwatch, "_gate", None)
        return self.gate.episode_start(key) or (wg.episode_start(key) if wg is not None else 0.0)

    def _mac_of(self, ip: str) -> str:
        d = self.inv.get(ip)
        return str(d.attrs.get("mac") or "").upper() if d is not None else ""

    async def _direct_or_queue(self, text: str, key: str = "", keys=None):
        """Send from this process; if the path fails, or lanowl stops meanwhile, the message goes
        to the outbox. What already waits there leaves first: the queue is full of messages from
        the outage that just ended ("no internet at all") and this one is very often "the internet
        is back" — it must not reach the phone before the outage it recovers from. A message
        Telegram itself rejects is logged and dropped — see TelegramRejected."""
        ids: list = []
        try:
            if self.outbox.pending:
                await self._drain()
            async with self._tg_lock:
                ok = not self.outbox.pending and await telegram_direct(self.cfg, text, ids=ids)
        except TelegramRejected as e:
            log.error("telegram: message rejected and dropped (%s): %.160s", e, text)
            return
        except asyncio.CancelledError:
            if not ids:                    # stopped (finish) before any of it was delivered
                self.outbox.add(text, key, keys=keys)
            raise
        except Exception:
            log.exception("telegram: a send broke; the message waits in the outbox")
            ok = False
        if not ok:
            self.outbox.add(text, key, keys=keys)
        elif keys and ids:
            self._remember_alert(keys, ids[0], text)

    def _remember_alert(self, keys, message_id: int, text: str):
        """Which message announced which incident — for the diagnosis edit. Two days is
        far longer than any triage takes; the record exists only to be edited soon."""
        now = time.time()
        for k in keys or []:
            if k:
                self._alert_msgs[k] = {"id": int(message_id), "text": text, "ts": now}
        self._alert_msgs = {k: v for k, v in self._alert_msgs.items()
                            if now - v["ts"] < 2 * 86400}

    async def _annotate_incident(self, issues: dict, llm: Optional[dict],
                                 ran: Optional[list] = None):
        """Edit the model's diagnosis into the alert that announced the incident.

        One message per incident is the rule (alerts.py), and a diagnosis is
        not a new incident — so it is never a second message. Delivered alerts are edited in
        place (no notification); an alert still waiting in the outbox for the internet to
        come back gets the note appended before it leaves."""
        if not issues or not llm or self.no_telegram:
            return
        owl = bool(call_block(self.agent.persona, CALL_AUDIT))   # the owl's voice: its call
        # The webhook cannot edit a message it sent: the diagnosis follows as an event of its
        # own that names it. Before the Telegram half, which has nothing to edit when Telegram
        # is not set up (webhook.diagnose).
        try:
            self.webhook.diagnose(issues, lambda its: format_diagnosis_note(its, llm, ran=ran, owl=owl))
        except Exception:
            log.warning("webhook: a diagnosis could not be queued", exc_info=True)
        by_msg: dict = {}
        for key, issue in issues.items():
            rec = self._alert_msgs.get(key)
            if rec is None:
                note = format_diagnosis_note([issue], llm, ran=ran, owl=owl)
                if note and self.outbox.annotate(key, note):
                    self._note_cause(key, issue, llm)
                    log.info("diagnosis added to the queued alert for %s", issue.get("device"))
                continue
            by_msg.setdefault(rec["id"], (rec, []))[1].append(issue)
        for mid, (rec, its) in by_msg.items():
            note = format_diagnosis_note(its, llm, ran=ran, owl=owl)
            if not note or "🦉" in rec["text"]:
                continue
            text = rec["text"] + note
            # an alert that already carries proposals keeps them, and their buttons
            body, markup = self.actions.decorate(mid, text)
            extra = {"reply_markup": markup} if markup is not None else {}
            async with self._tg_lock:
                ok = await telegram_edit(self.cfg, mid, body, **extra)
            if ok:
                for k, v in self._alert_msgs.items():
                    if v["id"] == mid:
                        v["text"] = text
                        if k in issues:
                            self._note_cause(k, issues[k], llm)
                log.info("diagnosis edited into alert %s (%s)", mid,
                         ", ".join(str(i.get("device")) for i in its))
            else:
                log.warning("could not edit the diagnosis into alert %s", mid)

    def _note_cause(self, key: str, issue: dict, llm: dict):
        """The diagnosis has reached the alert about `issue`: with its cause, or still without."""
        if says_cause((match_diagnosis(issue, llm.get("issues") or []) or {}).get("root_cause")):
            self._cause_owed.pop(key, None)

    def _wanwatch_alert(self, text: str, key: str = ""):
        """The WAN watcher's messages, unless the main router is restarting on the owner's
        say-so (a reboot or a RouterOS update of it holds "wan", reboot.py): its
        "no internet" and "back" would page a planned restart. Logged, never sent; a WAN
        still down once the hold is over is reported by the watcher's own STILL CRITICAL."""
        if self.held_until("wan"):
            log.info("WAN message held (the router is restarting): %s",
                     text.splitlines()[0][:120] if text else "")
            return
        self._wan_alert(text, key, event={"category": "wan"})

    def _wan_alert(self, text: str, key: str = "", event: Optional[dict] = None):
        """Sink for the WAN watcher task (called from its loop, same thread).

        Identical routing to a sweep critical with one correction: the freshest answer to
        "can anything leave the network right now" is the watcher's own 15s probe, not
        `_wan_raw_ok` from a sweep that may be up to a minute stale — or stuck behind an
        LLM audit. During a real blackout the message is parked and flushed on recovery.

        The host-log and device watchers send through here too, with no `event`: their messages
        are the webhook's "logs". The WAN watcher's own come as {"category": "wan"}."""
        event = event or {"category": "logs"}
        if self.no_telegram:
            self._emit_telegram("critical", text, key=key, wan_ok=True, event=event)   # logs, sends nothing
            return
        # The webhook is not held back by the outbox, which waits for Telegram's route: it
        # takes the message now, and `_emit_telegram` is told what it answered (webhook=hooked),
        # so the record says where the message went.
        hooked = self._webhook_say("critical", text, key, event)
        if self.wanwatch.blackout:
            # Held like a sweep's message with no route out: recorded now, so the dashboard shows
            # it (to a webhook-only owner too, who got it at once), and into the outbox only when
            # Telegram is set up: never queued for a chat that does not exist yet.
            self._emit_telegram("critical", text, key=key, wan_ok=False, event=event, webhook=hooked)
            return
        # wan_ok=True: the watcher got an answer from the internet less than `interval_s`
        # ago. The sweep's own view stays False for a sweep or two after the line is back,
        # and parking "the internet is back" in the outbox for a minute — to be delivered
        # with a "this was delayed" banner — is precisely the lateness being fixed here.
        self._emit_telegram("critical", text, key=key, wan_ok=True, event=event, webhook=hooked)

    def _publish_logbook(self, now: float):
        """lanowl/logbook (retained): every device down and up, for the dashboard's Logbook.

        The event log is only what Telegram was told; this is read from SQLite, holds every
        confirmed edge whether anyone was told or not, and a retained message survives a
        restart of whatever reads it."""
        try:
            self._logbook_cache = logbook.payload(self.state, self.inv, self.cfg, now,
                                                  paused=self._pause_intervals(now),
                                                  paused_now=self.pauses.ips())
            self.mqtt.publish("logbook", self._logbook_cache, retain=True)
            self._logbook_sent = True
        except Exception as e:     # never let the dashboard's history take a sweep down
            log.warning("logbook publish failed: %s", e)

    # --- LLM audit --------------------------------------------------------
    def _llm_history(self, since: float):
        """Recent transitions + flap counts, with the scheduled sleep/wake cycles removed.

        A `sun` device going down at dusk and up at dawn is the sun setting; a `day` device
        doing the opposite is the porch light switching off. Left in the context, those two
        events per day read as instability and the model narrates a 'degraded' network that
        the deterministic report never saw.

        Read through the logbook, so a restart's repeated `down` is gone and every `up`
        carries how long the device had been down, even when its `down` is older than
        `since`."""
        transitions = self.state.logbook(since, limit=60)
        flaps = self.state.flap_counts(since)
        scheduled = offline_mode_ips(self.inv)
        # ...and a device the owner switched off on purpose is no more unstable than one
        # the sun switched off
        paused = self._pause_intervals(time.time())

        def by_design(t) -> bool:
            if overlaps(paused, t["ip"], t["ts"] - (t.get("down_for") or 0), t["ts"]):
                return True
            mode = scheduled.get(t["ip"])
            return bool(mode) and offline_by_design(self.cfg, mode, t["ts"])

        if scheduled or paused:
            transitions = [t for t in transitions if not by_design(t)]
            for ip in (set(scheduled) | set(paused)) & set(flaps):
                expected = sum(1 for t in self.state.recent_transitions(since, ip=ip, limit=500)
                               if by_design(t))
                if flaps[ip] - expected > 0:
                    flaps[ip] -= expected
                else:
                    flaps.pop(ip)
        return transitions[:30], flaps

    def _audit_fingerprint(self, snap, report) -> tuple:
        """What a scheduled audit would be told that matters, without what changes every sweep
        (latencies, timestamps, "x ago"): the open issues, which devices are down / asleep /
        paused, the internet's state, the devices new to a network or unknown, the proposals
        waiting, the device-log notes waiting. All of it is already in memory: nothing is asked
        of the network."""
        rep = self._last_report or report or {}
        sd = snap.to_dict()
        devs = sd.get("devices", [])
        wp = sd.get("wan_path") or {}
        unknown = (self._discovery or {}).get("unknown") or []
        return (
            tuple(sorted((self._key(i), str(i.get("severity"))) for i in rep.get("issues") or [])),
            tuple(sorted(d["ip"] for d in devs if not d.get("paused") and not d.get("up")
                         and not d.get("expected_down"))),
            tuple(sorted(d["ip"] for d in devs if not d.get("paused") and not d.get("up")
                         and d.get("expected_down"))),
            tuple(sorted(d["ip"] for d in devs if d.get("paused"))),
            tuple(sorted((a["ip"], tuple(sorted(map(str, a.get("failed") or []))))
                         for a in snap.anomalies())),
            (self.wanwatch.state, bool(sd.get("wan_ok")), wp.get("link"), bool(wp.get("on_backup"))),
            tuple(sorted(str(x.get("mac") or x.get("ip")) for x in self.sites.new_to_tell())),
            tuple(sorted(str(x.get("mac") or x.get("ip")) for x in unknown)),
            tuple(sorted((p.get("id"), p.get("status")) for p in self.actions.items)
                  if self.actions.enabled else ()),
            tuple(sorted(float(n.get("ts") or 0) for n in self.devwatch.rec.get("digest") or [])),
        )

    def _audit_news_since(self, since: float) -> list:
        """What happened after `since` that the audit would be told: a device's change of state
        (by-design cycles left out, as the audit's own history leaves them), an internet outage,
        a log finding, a device new to a network. Said in words, for the log."""
        news = []
        if any(t["ts"] > since for t in self._llm_history(since)[0]):
            news.append("a device changed state")
        if max(self.wanwatch._last_down_at, self.wanwatch._back_at) > since:
            news.append("the internet had an outage")
        if any(f.get("ts", 0) > since for f in self.executor._findings(24)):
            news.append("a log check found something")
        if any((x.get("first_seen") or 0) > since for x in self.sites.new_to_tell()):
            news.append("a device is new to a network")
        return news

    def _audit_unchanged(self, snap, report, fp: tuple, now: float) -> bool:
        """True when a SCHEDULED audit would be told what the last completed audit was told,
        and that one is under a day old: ~95% of hourly audits on a quiet network end with
        their digest held back, and each holds the model for minutes the owner's questions
        wait behind. Never for any other reason ("Audit now", an incident, a new device), and
        never after a failed audit: only a completed one arms it."""
        if self.cad.get("llm_when_unchanged", False):
            return False
        if self._audit_fp is None or not self._last_llm_at or now - self._last_llm_at >= 86400:
            return False
        if not (self._last_llm_report or {}).get("llm"):
            return False
        return fp == self._audit_fp and not self._audit_news_since(self._audit_fp_at)

    def _skip_audit(self, snap, report, send_digest: bool, reason: str, now: float):
        """No model call, but everything that follows an audit that found nothing new still
        happens — the digest's own gate decides (reminder, device-log notes, the reviews' news),
        exactly as with the model off — and the record says the audit was skipped and why."""
        since = time.strftime("%H:%M", time.localtime(self._last_llm_at))
        log.info("audit skipped: nothing changed since %s", since)
        self._audit_skipped_at = now
        last = (self._last_llm_report or {}).get("llm") or {}
        report = merge_llm(self._last_report or report, last)
        reason, digest = self._digest_after(report, send_digest, reason)
        digest = digest or "no digest: not asked for"
        d = {"reason": reason, "skipped": True, "digest": digest,
             "result": f"skipped: nothing changed since the {since} audit — its words stand"}
        if digest.startswith("sent"):
            # so the Timeline still shows the digest, under the words it carried
            d.update(health=last.get("overall_health"), summary=last.get("summary"),
                     issues=[{"device": i.get("device"), "severity": i.get("severity")}
                             for i in last.get("issues") or []])
        self._on_event("audit", None, json.dumps(d, ensure_ascii=False, default=str))
        return report

    async def run_llm_audit(self, snap, report, send_digest: bool, reason: str,
                            incident_issues: Optional[dict] = None):
        if self.no_llm:
            return self._digest_without_model(report, send_digest, reason)
        # What this audit will be told; kept only once it completes (below). Armed no earlier:
        # an audit cut half-way leaves nothing for the next one to be compared with.
        fp, fp_at = None, time.time()
        try:
            fp = self._audit_fingerprint(snap, report)
            if reason == "scheduled" and not incident_issues \
                    and self._audit_unchanged(snap, report, fp, fp_at):
                return self._skip_audit(snap, report, send_digest, reason, fp_at)
        except Exception:
            log.exception("audit: could not tell whether anything changed; running it")
            fp = None
        self._audit_fp = None
        # Held for the whole audit so the log triages stand aside and a question waits its
        # turn: the 27b is dense and ~18GB, and two callers interleaving means reload churn
        # that shows up directly as latency.
        async with self.model_turn():
            t0 = time.time()
            llm, ran = await self._ask_audit(snap, report, reason)
        self._log_audit(llm, time.time() - t0)
        # Merge onto the FRESHEST deterministic report, not the one this audit started from.
        # The audit no longer blocks the sweep, so several sweeps have run underneath it and
        # `_last_report` knows about devices this snapshot has never heard of. The narrative
        # is the only part of an audit that ages well; the numbers must be current.
        fresh = self._last_report or report
        if llm is not None and isinstance(llm.get("summary"), str):
            # once, here, before it is stored: the Now card, the digest and the Timeline all
            # read it from this one place
            kept, dropped = check_summary(llm["summary"], fresh)
            for sent, why in dropped:
                log.info("audit summary: dropped %r — %s", sent, why)
            if dropped:
                llm = {**llm, "summary": kept}
        report = merge_llm(fresh, llm)
        if report.get("llm"):
            self._one_cause(report["llm"])
        if ran:
            # listed under the digest, like the checks under a Telegram answer
            report["checks_ran"] = [{"label": r.get("label"), "ok": bool(r.get("ok"))} for r in ran]
        self._last_report = report
        if llm is not None:
            self._last_llm_report, self._last_llm_at = report, time.time()
            self._audit_fp, self._audit_fp_at, self._audit_skipped_at = fp, fp_at, 0.0
            # each cause it named, kept to be checked once the problem is over (scorecard.py)
            try:
                self.scorecard.note_audit(llm, self._last_report)
            except Exception:
                log.exception("scorecard: the audit's claims were not noted")
        self.mqtt.publish("report", report, retain=True)
        try:
            self._trends(report)              # Now's "getting worse", the same list the digest carries
        except Exception:
            log.debug("trends not refreshed", exc_info=True)
        if incident_issues and report.get("llm"):
            await self._annotate_incident(incident_issues, report["llm"], ran)
        self._tell_new_devices(llm)
        # what the audit proposed, AFTER the diagnosis: onto the incident's alert when there
        # is one, so the edit that adds the diagnosis cannot drop the buttons
        await self.actions.flush_audit()
        why = reason
        reason, digest = self._digest_after(report, send_digest, reason)
        digest = digest or ("no digest: a look at a device new on a network" if why == "new device"
                            else "no digest: an incident's triage — its diagnosis goes onto the alert")
        self._record_audit(llm, reason, digest, time.time() - t0, ran)
        return report

    async def _ask_audit(self, snap, report, reason: str) -> tuple:
        """(the model's assessment or None, what it looked at by itself: passive checks and its
        offline shell), in the model's turn."""
        now = time.time()
        transitions, flaps = self._llm_history(now - 6 * 3600)
        mqtt_hint = self.mqtt.last("#", max_items=8) if self.mqtt.enabled else []
        ctx = build_user_context(snap.to_dict(), snap.anomalies(), transitions,
                                 flaps, self.inv.groups, mqtt_hint,
                                 discovery=self._discovery,
                                 new_devices=self.sites.new_to_tell(self.executor._findings(24)),
                                 shadowed=(report or {}).get("shadowed"),
                                 wan_note=self.wanwatch._wan_context(now),
                                 findings=self.executor._findings(6),
                                 proposals=(self.actions.context(now)
                                            if self.actions.enabled else None),
                                 told={k[-17:]: t for k, t in self._newdev_told.items()},
                                 together=self.together.recent())
        log.info("Running LLM audit (%s) ...", reason)
        # the persona's voice and the network's description: added by LlmAgent
        system = system_prompt("")
        if self.actions.enabled:
            system = with_actions(system, "audit", self.actions.live)
        ran: list = []
        shell = await self.shell_audit.ready()
        if shell:
            system = with_shell_offline(system)
        with self.actions.source("audit", ran=ran), \
                (self.shell_audit.turn("audit", reason, ran) if shell
                 else contextlib.nullcontext()):
            return await self.agent.run_audit(system, ctx, call=CALL_AUDIT), ran

    def _log_audit(self, llm: Optional[dict], secs: float):
        num_ctx = int(self.agent.options.get("num_ctx") or 0)
        peak = self.agent.last_ctx_peak
        log.info("LLM audit done in %.1fs (tool calls=%s, ok=%s, ctx peak=%s/%s)",
                 secs, self.agent.last_tool_calls, llm is not None, peak, num_ctx)
        if num_ctx and peak >= 0.9 * num_ctx:
            # At the ceiling Ollama has already been truncating from the front, i.e.
            # eating the system prompt. Raise model.num_ctx, not max_tool_iters.
            log.warning("LLM context peak %d is within 10%% of num_ctx %d — the model was "
                        "almost certainly working from a truncated prompt", peak, num_ctx)

    def _digest_after(self, report, send_digest: bool, reason: str) -> tuple:
        """(why, what became of the digest; "" when none was asked for) at the end of an audit. One
        asked for while it was running is answered by this one, and a 'Check now' stays one
        whatever else came due meanwhile — the button must always produce a reply, even if it is
        not the audit it nominally started."""
        asked, self._pending_digest_reason = self._pending_digest_reason, None
        self._digest_owed = False
        reason = "check-now" if "check-now" in (asked, reason) else asked or reason
        return reason, self._maybe_send_digest(report, reason) if send_digest or asked else ""

    def _digest_without_model(self, report, send_digest: bool, reason: str, why: str = ""):
        """No model, or an audit that was cut: what it would have sent still goes, the monitor's
        own report alone — otherwise no model would mean no digests either, since they leave from
        the end of the audit."""
        report = self._last_report or report
        reason, digest = self._digest_after(report, send_digest, reason)
        why = why or ("no model is set" if self._no_model else "lanowl was started without the model"
                      if self._no_llm_cli else "the local model is switched off")
        if digest:
            self._on_event("audit", None, json.dumps(
                {"reason": reason, "digest": digest, "result": f"{why} — the monitor's own report alone"},
                ensure_ascii=False))
        return report

    def _tell_new_devices(self, llm: Optional[dict]):
        """A device never on the main site's DHCP before, that the audit thought worth an issue:
        ONE message, ever, per MAC. A guest's phone
        the model only mentions; the digest cannot carry this — it goes out only for what the
        monitor itself opened."""
        new = {x.get("ip"): x for x in self.sites.recent_new()} if llm else {}
        if not new:
            return
        now = time.time()
        told_any = False
        for i in llm.get("issues") or []:
            x = new.get(str(i.get("ip") or "").strip())
            mac = str((x or {}).get("mac") or "").upper()
            # the main site's by MAC; another site's by site and MAC
            key = mac if (x or {}).get("site") in (None, HOUSE) else f"{x['site']}:{mac}"
            if not mac or key in self._newdev_told:
                continue
            self._newdev_told[key] = now
            told_any = True
            sev = str(i.get("severity") or "info").lower()
            what, text = new_device_text(x, i, mac, now)
            self._emit_telegram("digest", text, event={
                "category": "new_device", "severity": sev if sev in _SEV_RANK else "info",
                "device": {"name": what, "ip": str(x.get("ip") or ""), "mac": mac}})
        if told_any:
            # a device is new for a day: a week of record is plenty to never repeat one
            self._newdev_told = {m: t for m, t in self._newdev_told.items() if now - t < 7 * 86400}
            self._save_alert_record()

    def _record_audit(self, llm: Optional[dict], reason: str, digest: str, secs: float,
                      ran: Optional[list] = None):
        """Each audit's verdict and what became of its digest, in the events table
        (records.py) — otherwise only the log file knows "all healthy — digest suppressed",
        and "why didn't you tell me?" has no answer the model can read."""
        d = {"reason": reason, "secs": round(secs), "tool_calls": self.agent.last_tool_calls,
             "digest": digest,
             **({"ran_by_itself": [f"{'✓' if r.get('ok') else '✗'} {r.get('label')}: "
                                   f"{str(r.get('summary') or '')[:120]}" for r in ran]}
                if ran else {})}
        if llm is None:
            d["result"] = ("the model was switched off mid-audit — the deterministic report stood"
                           if self.no_llm else
                           (self.agent.last_why or "the model gave no assessment (timed out or failed)")
                           + " — the deterministic report stood")
        else:
            d.update(health=llm.get("overall_health"), summary=llm.get("summary"),
                     issues=[{"device": label(i.get("device"), i.get("ip")),
                              "severity": i.get("severity"), "cause": i.get("root_cause"),
                              "recommendation": i.get("recommendation"),
                              # a new device's own words (the Telegram message's 🦉 line): the
                              # dashboard's line about that device, not the whole summary
                              **({"note": str(i["note"]).strip()} if str(i.get("note") or "").strip() else {})}
                             for i in (llm.get("issues") or [])[:10]])
        self._on_event("audit", None, json.dumps(d, ensure_ascii=False, default=str))

    @property
    def _audit_running(self) -> bool:
        return self._audit_task is not None and not self._audit_task.done()

    def _start_llm_audit(self, snap, report, send_digest: bool, reason: str,
                         incident_issues: Optional[dict] = None) -> bool:
        """Run an audit as its OWN task, so the sweep loop keeps its 60s clock.

        Awaited inside the loop, a model audit is time in which no sweep runs and no device
        outage can be noticed — minutes, with a slow model; over a month, hours of blindness
        that buy a handful of digests.

        So detection is completely independent of the model. The audit is still one at a
        time (a second one would only fight the first for the model server) and still
        bounded, but by a wall-clock ceiling of its own rather than by the patience of the
        sweep loop."""
        if self._audit_running:
            if send_digest and self._pending_digest_reason != "check-now":
                # ...but do not lose a request. The running audit will answer it.
                self._pending_digest_reason = reason
            log.info("LLM audit (%s) skipped: one is already running", reason)
            return False
        self._audit_task = asyncio.ensure_future(
            self._run_audit_guarded(snap, report, send_digest, reason, incident_issues))
        return True

    async def _run_audit_guarded(self, snap, report, send_digest: bool, reason: str,
                                 incident_issues: Optional[dict] = None):
        """Wrapper for the background audit: nothing it does may reach the loop.

        A background task that raises would otherwise disappear into asyncio's
        'exception was never retrieved' and take that audit's digest with it silently: the
        digest, or the answer to a 'Check now', goes without the model instead."""
        ceiling = num(self.cad.get("llm_max_wall_s"), 600)
        self._digest_owed, cut = True, ""
        try:
            await asyncio.wait_for(
                self.run_llm_audit(snap, report, send_digest, reason, incident_issues),
                timeout=ceiling)
        except asyncio.TimeoutError:
            log.warning("LLM audit (%s) abandoned after %.0fs — the deterministic report "
                        "stands, as it did throughout", reason, ceiling)
            cut = f"the audit was cut: the owl had not finished after {ceiling / 60:.0f} min"
        except asyncio.CancelledError:
            raise
        except Exception:
            log.exception("LLM audit (%s) failed", reason)
            cut = "the audit was cut: something in it broke (lanowl's log says what)"
        finally:
            # an audit abandoned half-way may already have proposed something: still the
            # owner's to answer (a no-op when the audit finished and delivered them itself)
            try:
                await self.actions.flush_audit()
            except Exception:
                log.exception("delivering the audit's proposals failed")
        if cut and self._digest_owed:          # not when it broke after its digest had gone
            try:
                self._digest_without_model(report, send_digest, reason, cut)
            except Exception:
                log.exception("the digest after a cut audit failed")

    def _maybe_send_digest(self, report: dict, reason: str) -> str:
        """A scheduled digest is sent only when it has something new to say.

        The old rule was "send whenever health != ok", which meant one problem produced
        one Telegram per hour for as long as it lasted — and, because the LLM could
        escalate a healthy report on its own, an hourly message about a switched-off TV.
        The new rule: the gate decides. A digest goes out when a genuinely new issue has
        opened since the last one (`_digest_news`), never merely because a known problem
        is still there. `alerts.digest_repeat_s` is the safety net that re-states a
        standing problem once a day so it cannot be forgotten entirely.

        'Check now' bypasses everything — the button must always answer. Returns what it
        decided, in words, for the audit's record (records.py)."""
        now = time.time()
        why, held = self._digest_why(report, reason, now)
        if not why:
            log.info("scheduled digest held back: %s", held)
            return f"held back: {held}"
        self._send_digest(report, now, why)
        return f"sent: {why}"

    def _digest_why(self, report: dict, reason: str, now: float) -> tuple:
        """(why a digest goes out now, "") or ("", why it does not)."""
        if reason == "check-now":
            return "the owner asked for it (Check now)", ""
        healthy = report.get("overall_health") == "ok" and not report.get("issues")
        # what the model's scheduled looks found that no digest has carried yet (reviews.py):
        # news of its own, once — the network may be healthy and still slowly getting worse
        n_news = sum(len(v) for v in self._review_news().values())
        news = f"{n_news} new from the model's reviews" if n_news else ""
        # what a device's log showed, from a device that does not page (devwatch.py): it rides
        # any digest, and sends one only when it has waited since before this morning
        logs = "device-log notes waiting since before this morning" if self.devwatch.digest_due(now) else ""
        # a problem told before anyone knew why, and now its cause: worth a digest, once
        found = self._cause_found(report, now)
        cause = f"the cause of a problem already told: {', '.join(n for _, n in found)}" if found else ""
        if healthy:
            clear = "all clear (digest_when_ok)" if self.cad.get("digest_when_ok", False) else ""
            return cause or news or logs or clear, "all healthy, nothing to tell"

        repeat_s = num((self.cfg.get("alerts") or {}).get("digest_repeat_s"), 86400)
        # The daily re-state is a safety net for a real problem nobody has fixed. It must
        # not resurrect an `info` issue: "the TV is still off" is not worth a message a
        # day later, which is the whole point of reporting it once.
        # A critical that opened less than a reminder ago was alerted at once: restating it in
        # the next digest only because no digest went out for a day is a second message for
        # one incident (an audit and a new critical on the same sweep).
        def alerted_lately(i: dict) -> bool:
            began = self.gate.episode_start(self._key(i))
            return ((i.get("severity") == "critical" or self.together.tells(self._key(i)))
                    and began > 0 and now - began < repeat_s)
        worth_restating = any(i.get("severity") != "info" and not alerted_lately(i)
                              for i in report.get("issues", []))
        stale = repeat_s > 0 and worth_restating and \
            (now - self._last_digest_sent) >= repeat_s

        # Only issues that are BOTH unreported and still open. Deliberately not "the issue
        # set changed since last time": that also fires when an issue *leaves* the set, so
        # a device coming back online sent a digest of its own — the exact repeat this
        # whole policy exists to prevent.
        pending = self._digest_news & {self._key(i) for i in report.get("issues", [])}
        opened = f"{len(pending)} new issue(s)" if pending else ""
        reminder = "the daily reminder of a problem still open" if stale else ""
        # _last_digest_sent is 0.0 until this process sends one, and formatting the
        # epoch printed a confusing "since the 01:00 digest" after every restart
        since = (time.strftime("the %H:%M digest", time.localtime(self._last_digest_sent))
                 if self._last_digest_sent else "startup")
        return opened or cause or news or logs or reminder, f"nothing new since {since} — the open issues were already told"

    def _trends(self, report: dict) -> list:
        """Devices degrading against their own baseline, named for the digest.

        Computed here rather than in the sweep: it is a week-wide aggregate over ~1M rows
        and nothing on the alerting path needs it, so it runs only when a digest is actually
        being written."""
        now = time.time()
        at, rows = getattr(self, "_trend_rows", (0.0, None))
        if rows is None or now - at > 1800:
            try:
                rows = self.state.degrading(now, paused=self._pause_intervals(now))
            except Exception as e:
                log.warning("trend query failed (%s: %s)", type(e).__name__, e)
                return []
            self._trend_rows = (now, rows)
        names = {d.ip: d.name for d in self.inv.devices}
        rows = [{**r, "device": names.get(r["ip"], r["ip"])} for r in rows]
        # An issue already open says the same thing louder; no need to say it twice. A
        # paused device has no alerts, getting worse included. Nor one the model's
        # week-long look already explains (drift.py). Nor gear dark on schedule: its "missed
        # probes" are the schedule (a dusk-to-dawn light misses about half)
        noisy = ({i.get("ip") for i in report.get("issues", [])} | self.pauses.ips() | self.drift.ips()
                 | {d.ip for d in self.inv.devices if d.attrs.get("expect_offline")})
        out = [r for r in rows if r["ip"] not in noisy]
        self._trends_shown = (now, out)       # the Now card shows the same list as the digest
        return out

    def _date_issues(self, report: dict):
        """Stamp every issue with when its incident began, and how many times it flapped.

        A device going down is dated even when it only ever reaches the digest. A `down` issue already carries the first missed sweep
        as `since` (build_report); the gate's episode is preferred over it because the
        episode spans flaps — a device that dropped at 14:02, came back, and dropped again
        at 14:40 is one incident that began at 14:02, and the freshest issue would say
        14:40. The gate is also the only thing that can date a degraded service or a
        group majority. Nothing here touches identity: digest_fingerprint ignores both."""
        for i in report.get("issues", []):
            key = self._key(i)
            started = self.gate.episode_start(key)
            if started:
                i["since"] = started
                i["flaps"] = self.gate.episode_flaps(key)
            e = self.together.of_key(key)
            if e is not None and not e.member(str(i.get("ip") or "")).clear:
                i["with_others"] = len(e.members) - 1

    def _review_news(self) -> dict:
        """{review: [(key, line)]} — what each scheduled look found that no digest carried."""
        out = {}
        for r in self.reviews:
            try:
                n = r.news() if r.enabled else []
            except Exception:
                log.warning("%s: news unreadable", r.NAME, exc_info=True)
                n = []
            if n:
                out[r] = n
        return out

    def _send_digest(self, report: dict, now: float, why: str):
        report["trends"] = self._trends(report)
        news = self._review_news()
        report["review_news"] = [{"title": r.TITLE, "icon": r.ICON, "lines": [ln for _, ln in items]}
                                 for r, items in news.items()]
        report["log_news"] = self.devwatch.digest_news()
        # a newer lanowl release: one line, once a version (it never sends a digest by itself)
        report["lanowl_news"] = self.selfupdate.digest_news()
        self._date_issues(report)
        text = format_digest(report, now)
        # it is written: only now is what it holds marked as told
        for r, items in news.items():
            r.mark_told([k for k, _ in items])
        self.devwatch.digest_told(now)
        self.selfupdate.digest_told()
        llm_issues = (report.get("llm") or {}).get("issues") or []
        for key, _ in self._cause_found(report, now):
            self._cause_owed.pop(key, None)
        for i in report.get("issues", []):
            key = self._key(i)
            if says_cause((match_diagnosis(i, llm_issues) or {}).get("root_cause")):
                self._cause_owed.pop(key, None)
            elif key in self._digest_news:              # told now for the first time
                self._owe_cause(key, i, now)
        self._last_digest_fp = digest_fingerprint(report)
        self._last_digest_sent = now
        # what opened while the audit was finishing is not on this report: still news
        self._digest_news -= {self._key(i) for i in report.get("issues", [])}
        # Everything this digest names is now something the user has been told about, so it
        # has earned a recovery message later (see _diff_criticals). Recorded here, at the
        # send, rather than when the issue opened: a digest that is suppressed tells nobody
        # anything, and a recovery for a problem never mentioned is a confusing message.
        self._told |= {self._key(i) for i in report.get("issues", [])
                       if i.get("severity") != "critical"}
        log.info("sending digest (%s)", why)
        self._emit_telegram("digest", text, event={"category": "digest"})
        self._save_alert_record()

    # --- the weekly review ------------------------------------------------
    async def _run_weekly_guarded(self, reason: str):
        try:
            await self.run_weekly(reason)
        except asyncio.CancelledError:
            raise
        except Exception:
            log.exception("weekly review (%s) failed", reason)

    async def run_weekly(self, reason: str) -> str:
        """Count the week, let the model say what matters, send it. See weekly.py.

        The numbers go out whether or not the model answers; the note on top is the part
        that needs it. Waits its turn behind a running audit."""
        now = time.time()
        facts = weekly.compute_facts(self.state, self.inv, self.wanwatch, self.hostlog,
                                     self._discovery, now,
                                     paused=self._pause_intervals(now),
                                     paused_now=self._last_report.get("paused")
                                     if self._last_report else None)
        # a list of plain lines per section; the review puts a blank line between sections. A
        # feature that breaks is left out of it: the week is still told
        facts["updates"] = []
        for part in (self.updates, self.exposure, *self.reviews, self.scorecard):
            with self._job(f"the week in {type(part).__name__}"):
                facts["updates"] += [sec for sec in [part.weekly_lines()] if sec]
        for key, count in (("model_diagnoses_checked", self.scorecard.weekly), ("by_hand", self.actions.by_hand),
                           ("security_events", self.seclog.weekly)):
            with self._job(f"the week's {key}"):
                facts[key] = count(now)
        if self._model_off:
            facts["model_off"] = dict(self._model_off)
        narrative = None
        if not self.no_llm:
            async with self.model_turn():
                t0 = time.time()
                narrative = await self.agent.ask_text(WEEKLY_SYSTEM,
                                                      build_weekly_context(facts), tools=False,
                                                      call=CALL_WEEKLY)
                log.info("weekly review (%s): model %s in %.1fs", reason,
                         "answered" if narrative else "did not answer", time.time() - t0)
        text = weekly.format_weekly(facts, narrative)
        self._emit_telegram("digest", text, event={"category": "digest", "type": "weekly"})
        if reason == "scheduled" and self._persist_alerts:
            self.state.save_record("weekly", {"last": now, "since": self._weekly_since})
        return text

    async def run_discovery(self, now: float):
        """Pull DHCP leases from the MikroTik and detect unknown devices (throttled)."""
        interval = num((self.cfg.get("mikrotik") or {}).get("discovery_interval_s"), 300)
        if now - self._last_discovery < interval:
            return
        self._last_discovery = now
        from .discovery import build_mac_index, compute, fetch_arp, fetch_leases, static_from_arp
        leases = await fetch_leases(self.cfg)
        if leases is None:
            return

        # Self-healing: re-bind inventory devices whose MAC now holds a different DHCP IP,
        # so an address change doesn't look like an outage. Done BEFORE computing unknowns.
        self._mac_index = build_mac_index(leases)
        # give the LLM's device_forensics tool the infrastructure view
        self.executor.leases = leases
        arp = await fetch_arp(self.cfg)
        if arp is not None:                  # one failed read: the last table stands
            self.executor.arp = arp
        moves = self._rebind()

        # The devices with a FIXED address, which no DHCP lists: on one of the main site's
        # networks in the router's ARP table, holding no
        # lease — and the ones the monthly scan found (sites.py), until the next scan.
        lan = self.sites._lan(self.sites.get(HOUSE))
        static = [x for x in static_from_arp(self.executor.arp, leases, lan)
                  if x["ip"] != self._self_ip]     # lanowl's own host is not a stranger
        sc = self.sites.rec["scan"].get(HOUSE) or {}
        static += [{"ip": r["ip"], "mac": r["mac"].upper(), "how": "scan", "found": sc.get("ts")}
                   for r in sc.get("rows") or [] if r["mac"].upper() not in self._mac_index and r["ip"] != self._self_ip]
        disc = compute(leases, self.inv, self.cfg, known_macs=self.sites.known_macs(HOUSE), static=static)

        # New-device detection: first run establishes a silent baseline (no alert for the
        # devices already on the LAN); afterwards a brand-new MAC is worth telling you about.
        # The same, separately, the first time the fixed addresses are looked at.
        baseline = self.sites.first_look(HOUSE, "dhcp")
        new_devs = self._remember_seen(leases, arp, static, lan, now)
        disc.update(ts=now, moved=moves, new=new_devs, baseline=baseline)
        self._date_unknown(disc)

        self._discovery = disc
        self.mqtt.publish("discovery", disc, retain=True)
        if baseline:
            log.info("discovery: baseline established with %d known-on-network devices",
                     sum(1 for x in leases if x.get("status") == "bound"))
        elif new_devs:
            self._tell_joined(new_devs, now)
        # Logged on CHANGE only. As a per-run line it was ~9,000 of the log's 11,655 INFO
        # entries — the same sentence every five minutes, drowning the events worth grepping
        # for. The number is on the dashboard continuously; the log wants the transitions.
        if disc["unknown_count"] != self._last_unknown_count:
            log.info("discovery: %d DHCP device(s) not in inventory (was %d)",
                     disc["unknown_count"], self._last_unknown_count)
            self._last_unknown_count = disc["unknown_count"]

    def _rebind(self) -> list:
        """The inventory's devices moved to the addresses their MACs hold now; which moved."""
        from .discovery import reconcile
        moves = reconcile(self.inv, self._mac_index)
        for m in moves:
            # carry debounce state across the move so the device isn't re-reported as new
            self.tracker.rename(m["old_ip"], m["new_ip"])
            self.pauses.rename(m["old_ip"], m["new_ip"])   # ...and a pause, likewise
        if moves:
            self._save_pauses()
            if (self.cfg.get("discovery") or {}).get("notify_address_changes", True):
                lines = "\n".join(f"• <b>{_html(m['name'])}</b>: {m['old_ip']} → {m['new_ip']}" for m in moves)
                self._emit_telegram("digest", f"🔁 <b>DHCP address change</b>\n\n{lines}")
        return moves

    def _remember_seen(self, leases: list, arp: Optional[list], static: list, lan: list, now: float) -> list:
        """What is on the main site's network now, remembered; the ones never seen before that the
        inventory does not have."""
        from .discovery import held
        # when the router last heard from each: a live ARP entry is now, a lease says (last-seen)
        heard = heard_map(now, [{"mac": x.get("mac-address"), "ago": 0.0} for x in arp or []
                                if x.get("status") in ROS_LIVE],
                          [{"mac": held(l)[1], "ago": ros_secs(l.get("last-seen"))} for l in leases])
        hd = lambda mac: {"heard": heard[str(mac).lower()]} if str(mac).lower() in heard else {}   # noqa: E731
        bound = [{"ip": ip, "mac": mac, "host": l.get("host-name", "") or l.get("comment", ""), **hd(mac)}
                 for l in leases if l.get("status") == "bound" for ip, mac in [held(l)]]
        self.sites.listening(HOUSE, now)
        new_devs = self.sites.remember(HOUSE, bound, "dhcp", now)
        if arp and lan:              # not read, or no network to keep: no baseline from nothing
            # the networks looked at are part of it: give the main site its networks later,
            # and what was on them all along is not "new" (a silent first look again)
            new_devs += self.sites.remember(HOUSE, [{**x, **hd(x["mac"])} for x in static if x.get("how") == "arp"],
                                            "arp", now, scope=",".join(sorted(str(n) for n in lan)))
        # a device the owner already watches (inventory.yaml) did not "join": they put it there
        inv_macs = {str(d.attrs.get("mac") or "").upper() for d in self.inv.devices} - {""}
        return [d for d in new_devs if self.inv.get(str(d.get("ip") or "")) is None
                and str(d.get("mac") or "").upper() not in inv_macs]

    def _date_unknown(self, disc: dict):
        """When each unknown device was FIRST on the main site's DHCP, the guest Wi-Fi included —
        remembered for good (a friend back after months is recognised, not announced as new). New =
        never seen before; anything else is "here since" that day, however long it was away. The
        audit is told the new ones apart (prompts.py)."""
        rows = disc["unknown"] + disc["ignored"]
        info = self.sites.info(HOUSE, [x.get("mac") for x in rows])
        of = lambda x: info.get(str(x.get("mac") or "").lower()) or {}      # noqa: E731
        for x in rows:
            i = of(x)
            x["first_seen"], x["before"], x["heard"] = i.get("first_seen"), bool(i.get("before")), i.get("heard")
        disc["recent_new"] = sorted((x for x in disc["unknown"] if of(x).get("new")), key=lambda x: -x["first_seen"])

    def _tell_joined(self, new_devs: list, now: float):
        names = [d.get("host") or d["ip"] for d in new_devs]
        log.warning("discovery: %d NEW device(s) joined: %s", len(new_devs), names)
        if any(not self.sites.is_guest(HOUSE, str(d.get("ip") or "")) for d in new_devs):
            self.new_device_seen(now)
        # Still recorded in history and shown on the dashboard's Discovered panel;
        # only the Telegram ping is opt-in (phones/guests join constantly = noise).
        if not (self.cfg.get("discovery") or {}).get("notify_new_devices", False):
            return
        lines = "\n".join(f"• <b>{_html(d.get('host') or '(no name)')}</b> ({d['ip']}) · {d['mac']}"
                          + (f" — {_html(vendor(d['mac']))}" if vendor(d['mac']) else "")
                          for d in new_devs[:8])
        one = new_devs[0] if len(new_devs) == 1 else None
        self._emit_telegram("digest", f"🆕 <b>New device{'' if one else 's'} on the network</b>\n\n{lines}", event={
            "category": "new_device",
            **({"device": {"name": str(one.get("host") or ""), "ip": str(one["ip"]),
                           "mac": str(one.get("mac") or "")}} if one else {})})

    def new_device_seen(self, now: float):
        """A device new on any site's network: the owl looks in a minute or two (sites.py calls
        this for the other sites, run_discovery for the main one)."""
        if not self.no_llm and self._newdev_look_at is None:
            self._newdev_look_at = now + 90

    def _newdev_look_due(self, now: float) -> bool:
        """A device new on a network: the owl's look, at most every 10 minutes, so its one
        message (if it is worth one) goes out while the device is there. Kept, not dropped,
        while another audit runs: it starts after."""
        at = self._newdev_look_at
        if at is None or now < at or now - self._newdev_look_last < 600:
            return False
        if self._audit_running:
            return False
        self._newdev_look_at, self._newdev_look_last = None, now
        return True

    def _due_for_scheduled_llm(self, now: float) -> bool:
        mode = self.cad.get("llm_mode", "interval")
        if mode == "times":
            # one of them has come since the last look: a sweep does not land on every minute
            last, self._times_seen = self._times_seen, now
            return any(last < today_at(t, day) <= now for t in times(self.cad.get("llm_times")) for day in (now, last))
        # interval
        return (now - self._last_digest) >= self.cad.get("llm_interval_s", 3600)

    # --- Restart to apply (settings.py) -------------------------------------------
    def restart_blockers(self, now: Optional[float] = None) -> list:
        """What a restart would cut and must wait for: an action running, a backup, a device
        held while it reboots (that hold lives in memory only)."""
        now = now or time.time()
        out = []
        cur = getattr(self.actions, "_cur", None)
        if cur:
            out.append(f"an action is running: {self.actions.public(cur).get('title') or 'an action'}")
        if getattr(self.backups, "running", False):
            out.append("a backup is running")
        for ip, (until, _why) in list(self._holds.items()):
            if until > now:
                d = self.inv.get(ip)
                out.append(f"{d.name if d else ip} is rebooting (held until {time.strftime('%H:%M', time.localtime(until))})")
        return out

    def stop_on_signals(self):
        """SIGTERM (docker stop, systemd) ends the loop the way a restart does: everything closed
        and saved. As a container's first process lanowl would not even hear it otherwise, and be
        killed ten seconds later."""
        with contextlib.suppress(NotImplementedError, RuntimeError):      # not on Windows
            self._loop.add_signal_handler(signal.SIGTERM, self._restart_ev.set)

    def request_restart(self, by: str) -> dict:
        """Restart to apply: the loop ends, everything is closed and saved, and lanowl starts
        again in the same process (main). {"ok"} or {"ok": False, "waiting": [...]}."""
        waiting = self.restart_blockers()
        if waiting:
            return {"ok": False, "waiting": waiting}
        self.restart_asked = by or "?"
        # a moment for the page to get its answer before the dashboard closes
        asyncio.get_running_loop().call_later(0.5, self._restart_ev.set)
        return {"ok": True}

    # --- main loop --------------------------------------------------------
    async def loop(self):
        interval = num(self.cad.get("sweep_interval_s"), 60)
        log.info("lanowl %s started: %d devices, sweep=%ds, llm_mode=%s",
                 __version__, len(self.inv.devices), interval, self.cad.get("llm_mode"))
        for key, why in self.cfg.get("_odd") or []:
            log.warning("config.yaml: %s %s", key, why)
        from . import routeros
        routeros.shared(self.cfg).start()      # the kept router connection (routeros.py)
        # Tasks of their own on purpose: a sweep can take a while, and that is exactly when a
        # 57s failover would go unseen. The webhook's deliveries and the owner's questions: none
        # on a rehearsal (nothing is sent).
        watchers = [self.wanwatch, self.hostlog, self.devwatch,
                    *([] if self.no_telegram else [self.poller, self.webhook])]
        tasks = [asyncio.ensure_future(self._keep_running(w)) for w in watchers]
        self._say_setup_needed()
        try:
            await self.dashboard.start()
        except Exception:        # a port clash must not take the monitor down with it
            log.exception("web dashboard failed to start; monitoring continues without it")
        self.selfupdate.at_start()             # "lanowl updated: 0.2.0 → 0.2.1", once
        body = asyncio.ensure_future(self._loop_body(interval))
        asked = asyncio.ensure_future(self._restart_ev.wait())
        try:
            # until the loop dies, Restart to apply ends it (request_restart), or lanowl is
            # told to stop (_stop_on_signals)
            done, _ = await asyncio.wait({body, asked}, return_when=asyncio.FIRST_COMPLETED)
            if body in done:
                body.result()
            elif self.restart_asked:
                log.warning("restarting, asked from %s: config.yaml and inventory.yaml are read again",
                            self.restart_asked)
            else:
                log.info("stopping")
        finally:
            await self.dashboard.stop()
            for w in watchers:
                w.stop()
            for t in (asked, body, *tasks):
                t.cancel()

    async def _keep_running(self, watcher):
        """A watcher's own loop for as long as lanowl runs. One that broke is started again: a
        watcher that has quietly ended looks exactly like a network where nothing is wrong."""
        while True:
            try:
                return await watcher.run()     # it ends by itself only when it is off, or stopped
            except Exception:
                log.exception("%s broke; starting it again in %gs", type(watcher).__name__, WATCH_AGAIN_S)
            await asyncio.sleep(WATCH_AGAIN_S)

    def _say_setup_needed(self):
        if self.dashboard.enabled and self.login.needed:
            # on by default: the page asks for the setup code and a password until there is one
            self.login.ensure_code()
            log.warning("dashboard: closed until a password is set: open it and type the setup "
                        "code (`lanowl --setup-code` prints it), or /password on Telegram, or "
                        "web.password_hash in config.yaml")
            self._emit_telegram("digest", self.login.needed_text(self.poller.enabled))

    async def finish(self, wait_s: float = 5.0):
        """Before the database closes: the messages on their way are given a moment, then every
        task still running is stopped. A message cut there goes to the outbox (_direct_or_queue),
        for the next start to send."""
        if self._sends:
            await asyncio.wait(set(self._sends), timeout=wait_s)
        rest = asyncio.all_tasks() - {asyncio.current_task()}
        for t in rest:
            t.cancel()
        if rest:
            await asyncio.wait(rest, timeout=2)

    @contextlib.contextmanager
    def _job(self, name: str):
        """One job of the loop: what goes wrong in it is its own, and the next ones still run.
        The same error every minute is written once an hour."""
        try:
            yield
        except Exception as e:
            what, now = f"{type(e).__name__}: {e}", time.time()
            said, at = self._job_errors.get(name, ("", 0.0))
            if what != said or now - at >= 3600:
                self._job_errors[name] = (what, now)
                log.exception("%s failed: %s", name, e)

    def _start_due_audit(self, snap, report, now: float, forced: bool):
        """The audit this sweep calls for, if any: the owner's Check now, the scheduled one, a new
        critical, a new device. Started, not awaited (_start_llm_audit): the sweep continues on
        its own clock while the model thinks, which is the whole point."""
        # A critical whose alert went out while the owl was busy, or inside the cooldown, waits
        # here for its diagnosis, as long as it is open
        on_incident = self.cad.get("llm_on_incident", True)
        held = {**self._triage, **self._incident_issues} if on_incident else dict(self._incident_issues)
        open_now = set(self.gate.open_keys())
        self._triage = held = {k: i for k, i in held.items() if k in open_now}
        if forced:
            ok = self._start_llm_audit(snap, report, True, "check-now", held)
        elif self._due_for_scheduled_llm(now):
            self._last_digest = now
            # a new critical on this same sweep is not triaged by a second audit: this one
            # explains it, into its alert
            ok = self._start_llm_audit(snap, report, True, "scheduled", held)
        elif held and on_incident and not self._audit_running \
                and now - self._last_incident_llm >= num(self.cad.get("llm_incident_cooldown_s"), 600):
            # cooldown-limited, and its digest suppressed, to avoid noise
            self._last_incident_llm = now
            ok = self._start_llm_audit(snap, report, False, "incident", held)
        else:
            if self._newdev_look_due(now):
                self._start_llm_audit(snap, report, False, "new device")
            return
        if ok:
            self._triage = {}

    def _start_due_looks(self, now: float):
        """Everything on a clock of its own. Each runs as a task, like the audit."""
        with self._job("the weekly review"):
            if weekly.is_due(self.cfg, now, self._weekly_last, self._weekly_since):
                self._weekly_last = now      # claimed now: a slow review must not start twice
                self.request_weekly("scheduled")
        with self._job("the update check"):
            if self.updates.due(now):
                self.updates.start("scheduled")
            # ten minutes after this start, an ESXi host that had just booted (an update's
            # reboot): checked at once, so its new build and the VMs back are told
            if self.updates.boot_due(now, self._started):
                self.updates.start_boot_look(self._started)
        with self._job("the monthly scan"):
            if self.updates.scan_due(now):
                self.updates.start_scan("scheduled")
            # a scan whose matches were never checked (the check is newer than the scan, or
            # was cut by a restart): once, ten minutes after a start, not in the scan's way
            elif self.cves.stale() and not self.cves.running and not self.updates.running["scan"] \
                    and now - self._started > 600 and now - float(self.cves.rec["run"].get("ts") or 0) > 6 * 3600:
                self.cves.start("its matches had not been checked")
        with self._job("the security review"):
            if self.exposure.due(now):
                self.exposure.start("scheduled")
        for r in self.reviews:
            with self._job(r.NAME):
                if r.due(now):
                    r.start("scheduled")
        for name in ("scorecard", "backups", "selfupdate"):
            with self._job(name):
                getattr(self, name).tick(now)
        if now - self._last_prune > 3600:
            with self._job("the history's pruning"):
                self._last_prune = now
                self.state.prune()

    async def _loop_body(self, interval: float):
        again = False                         # a 'Check now' whose sweep broke: the next one takes it
        while True:
            t0 = time.time()
            forced = self._trigger.is_set() or again   # a 'Check now' arrived
            self._trigger.clear()
            again = forced
            # discovery first: re-bind drifted addresses and refresh the lease index
            # so the sweep probes correct IPs and lease-checks have fresh data
            with self._job("discovery"):
                await self.run_discovery(t0)
            with self._job("the sweep"):
                snap, report, _ = await self.sweep_cycle()
                self._start_due_audit(snap, report, t0, forced)
                again = False
            self._start_due_looks(t0)
            # answered; a 'Check now' that came in during this cycle is still asked, and the
            # next cycle takes it
            if forced and not again and (self._check_asked or 0) <= t0:
                self._check_asked = None

            # sleep until the next sweep, but wake immediately on a 'Check now'
            elapsed = time.time() - t0
            with contextlib.suppress(asyncio.TimeoutError):
                await asyncio.wait_for(self._trigger.wait(), timeout=max(1.0, interval - elapsed))

    # --- one-shot for --once ----------------------------------------------
    async def once(self, run_llm: bool):
        await self.run_discovery(time.time())   # fresh leases before probing
        snap, report, _ = await self.sweep_cycle()
        if run_llm:
            report = await self.run_llm_audit(snap, report, send_digest=False, reason="--once")
        _print_table(snap, report, self.tracker.debounce_fails)
        return report


def new_device_text(x: dict, issue: dict, mac: str, now: float) -> tuple:
    """(what it is called, the one message) for a device new on a network. Blocks with a blank line
    between: the header; the device (its name in bold, the severity beside it) and what is known of
    it, a fact a line; the owl's words."""
    maker = x.get("vendor") or ""
    what = x.get("host") or ("a device with a private address" if maker.startswith("private")
                             else maker or "a device with no name")
    first, day = time.localtime(x["first_seen"]), "%Y%m%d"
    today = time.strftime(day, first) == time.strftime(day, time.localtime(now))
    sev = str(issue.get("severity") or "info").lower()
    item = [f"<b>{_html(what)}</b> ({_html(x.get('ip') or '')})"
            + (f" · <b>{_html(sev)}</b>" if sev not in ("info", "") else ""),
            f"MAC {_html(mac)}"]
    if x.get("site") not in (None, HOUSE):
        item.append(f"At <b>{_html(x.get('site_name'))}</b>")
    if x.get("guest"):
        item.append("Guest Wi-Fi")
    if x.get("stale"):
        item.append("Stale ARP entry, no DHCP lease")
    elif x.get("how") in ("arp", "scan"):
        item.append("Fixed address, no DHCP")
    if x.get("host") and maker:
        item.append(f"<i>{_html(maker)}</i>")
    item.append(f"First on the network at {time.strftime('%H:%M' if today else '%d/%m %H:%M', first)}"
                " — never seen here before.")
    # the owl's one text about it (its `note`); a model that wrote none still has its cause,
    # quoted, and its advice, as two plain lines
    note, cause, advice = (str(issue.get(k) or "").strip() for k in ("note", "root_cause", "recommendation"))
    said = f"🦉 {_html(note)}" if note else "\n".join(
        ([f"<blockquote>{_html(cause)}</blockquote>"] if cause else []) + ([f"→ {_html(advice)}"] if advice else []))
    return what, (f"🆕 <b>NEW DEVICE</b> {time.strftime('%H:%M:%S', time.localtime(now))}\n\n" + "\n".join(item)
                  + ("\n\n" + said if said else ""))


def _log_events(events: list):
    for e in events:
        if e.kind == RECOVERED:
            log.info("RECOVERED %s (down %.0fs, %d flap(s))", e.issue["device"], e.duration_s, e.flaps)
            continue
        # log level follows the issue's own severity: a switched-off TV is an
        # INFO event and must not show up when grepping the log for WARNING
        sev = e.issue.get("severity", "info")
        emit = log.warning if sev in ("critical", "high") else log.info
        emit("%s%s %s: %s", sev.upper(), " (still)" if e.kind == STILL else "",
             e.issue["device"], e.issue["detail"])


def _print_table(snap, report, debounce_fails=2):
    c = report["counts"]
    print("\n=== lanowl sweep @ %s ===" % time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(snap.ts)))
    wp = report.get("wan_path") or {}
    # the state word above already says BACKUP; this just names the link carrying traffic
    path = f" via {wp['link']}" if wp.get("link") else ""
    wan = wan_words(report)
    # one sweep confirms nothing: what it saw miss is said, not graded "ok"
    unconfirmed = report["overall_health"] == "ok" and (missed_checks(report) or wan == "missed a check")
    print("Overall: %s | %d/%d up | WAN %s%s" % (
        "NOT CONFIRMED" if unconfirmed else report["overall_health"].upper(),
        c["up"], c["total"], wan, path))
    if unconfirmed:
        print(f"  (lanowl calls something down after {debounce_fails} misses in a row; "
              "a single run is one sweep)")
    print("-" * 68)
    for d in sorted(snap.devices, key=lambda x: (x.group, x.ip)):
        status = "PAUS" if d.paused else "UP " if d.up else ("ZZZ " if d.expected_down else "DOWN")
        failed = ",".join(d.failed_services())
        lat = f"{d.latency_ms:.0f}ms" if d.latency_ms else "-"
        print(f"  {status}  {d.ip:<15} {d.group:<9} {lat:<7} {d.name[:26]:<26} {failed}")
    print("-" * 68)
    if report["issues"]:
        print("Issues:")
        for i in report["issues"]:
            print(f"  [{i['severity']}] {i['device']} — {i['detail']}")
    if report.get("summary"):
        print("Summary:", report["summary"])
    if report.get("llm"):
        print("LLM:", report["llm"].get("summary", ""))
    print()


def _setup_logging(cfg, level_override=None):
    """Rotating file log, plus a console copy only when a human is watching.

    Under a supervisor that redirects stderr to a file, an unconditional StreamHandler
    writes every line twice — two files growing forever with identical
    content, neither of them rotated. The console handler is therefore attached only when
    stderr is a terminal (i.e. someone is running it by hand), and the file handler
    rotates."""
    import sys
    from logging.handlers import RotatingFileHandler

    lcfg = cfg.get("logging", {}) or {}
    level = level_override or lcfg.get("level", "INFO")
    handlers = []
    logfile, why = lcfg.get("file"), ""
    if logfile:
        try:
            handlers.append(RotatingFileHandler(
                logfile, maxBytes=int(lcfg.get("max_bytes", 5_000_000)),
                backupCount=int(lcfg.get("backups", 3))))
        except Exception as e:
            why = f"{type(e).__name__}: {e}"
    if sys.stderr.isatty() or not handlers:
        handlers.append(logging.StreamHandler())
    logging.basicConfig(level=getattr(logging, str(level).upper(), logging.INFO),
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
                        handlers=handlers)
    if why:
        log.warning("the log file %s cannot be written (%s): this is the only log", logfile, why)


def _paths(args) -> tuple:
    """--config, else LANOWL_CONFIG, else config.yaml where it runs; the same for the inventory."""
    return (args.config or os.environ.get("LANOWL_CONFIG") or "config.yaml",
            args.inventory or os.environ.get("LANOWL_INVENTORY") or "inventory.yaml")


def _read(load, path: str):
    """One of the two files, or the end, with a line that says what is wrong with it: a slip in a
    file is not a crash."""
    try:
        return load(path)
    except (OSError, ValueError) as e:
        sys.exit(str(e))


async def _amain(args):
    cfg_path, inv_path = _paths(args)
    cfg, inv = _read(load_config, cfg_path), _read(load_inventory, inv_path)
    _setup_logging(cfg, args.log_level)
    from . import firstrun
    if firstrun.created:
        log.warning("first start: wrote %s in %s", ", ".join(firstrun.created),
                    os.path.dirname(os.path.abspath(cfg["_path"])))
    # config.yaml's time zone, unless TZ in the environment says otherwise
    if firstrun.apply_timezone(cfg) == "bad":
        log.warning("timezone %r in config.yaml is not a time zone (e.g. Europe/Berlin): ignored",
                    cfg.get("timezone"))
    # lanowl's own address, when nothing set it: the one this machine reaches the internet from
    found = firstrun.fill_host_ip(cfg)
    if found:
        log.info("observer.host_ip not set: this machine is %s", found)
    # each device's kind, login and `manage`, into the lists every feature reads (kinds.py)
    kinds = Kinds.load(cfg, inv, Access(cfg, inv))

    mqtt = MqttBridge(cfg)
    if not args.no_mqtt:
        mqtt.start()
    state = StateStore(cfg.get("state", {}).get("db_path", "lanowl_state.sqlite"),
                       cfg.get("state", {}).get("history_days", 14))
    tracker = StatusTracker(cfg.get("cadence", {}).get("debounce_fails", 2),
                            cfg.get("cadence", {}).get("recovery_oks", 1))
    # Pick every device up where the last run left it, so an outage already under way keeps
    # its start instead of being re-dated to this restart (see StateStore.resume).
    resumed = state.resume([d.ip for d in inv.devices])
    for ip, st in resumed.items():
        tracker.restore(ip, **st)
    log.info("resumed %d device(s) from history, %d of them down", len(resumed),
             sum(1 for st in resumed.values() if st["confirmed"] is False))
    executor = ToolExecutor(cfg, inv, mqtt, state)
    agent = LlmAgent(cfg, executor)
    lanowl = Lanowl(cfg, inv, mqtt, state, tracker, executor, agent, no_llm=args.no_llm,
                      no_telegram=args.no_telegram, kinds=kinds)
    if not args.once:
        lanowl.resume_alerts()

    try:
        if args.once:
            await lanowl.once(run_llm=not args.no_llm)
        else:
            lanowl.stop_on_signals()
            await lanowl.loop()
    finally:
        await lanowl.finish()
        from . import routeros
        await routeros.shared(cfg).stop()      # a clean logout, not a dropped socket
        mqtt.stop()
        state.close()
    return "restart" if lanowl.restart_asked else ""


def checks_report(inv) -> tuple:
    """(text, problems): what is written of a device that can only ever fail, or is not read
    (model.device_problems). Nothing at all when every check is whole."""
    lines = [f"  ✗ {label(d.name, d.ip)}: {why}" for d in inv.devices for why in device_problems(d)]
    return ("Checks:\n" + "\n".join(lines) if lines else ""), len(lines)


def config_report(cfg: dict) -> tuple:
    """(text, problems): the keys of config.yaml lanowl could not read (schema.fit). Nothing at
    all when it read them all."""
    lines = [f"  ✗ {key} {why}" for key, why in cfg.get("_odd") or []]
    return ("config.yaml:\n" + "\n".join(lines) if lines else ""), len(lines)


def check_report(cfg: dict, inv) -> tuple:
    """(text, problems) of `lanowl --check` for a config and an inventory: what a start
    would do with each device, the secrets, the model, the shell, actions and the login.
    Settings runs it on a file before saving it (settings.py)."""
    k = Kinds.load(cfg, inv, Access(cfg, inv))
    parts = [kinds_report(k, inv)]
    bad = int(bool(k.problems or any(p.problems for p in k.plans)))
    from .actions import report as actions_report
    from .login import report as login_report
    from .shell import report as shell_report
    from .backups import report as backups_report
    from .webhook import report as webhook_report
    for rep in (lambda: config_report(cfg), lambda: checks_report(inv), lambda: secrets_report(cfg, inv), lambda: model_report(cfg),
                lambda: webhook_report(cfg),
                lambda: backups_report(cfg, inv, Access(cfg, inv)),
                lambda: shell_report(cfg), lambda: actions_report(cfg), lambda: login_report(cfg)):
        text, n = rep()
        if text:
            parts.append(text)
        bad += n
    return "\n\n".join(parts), bad


def _no_config(path: str) -> str:
    """Why there is no config to read, and what to do; "" when there is one."""
    if os.path.exists(path):
        return ""
    folder = os.path.dirname(os.path.abspath(path))
    if os.path.isdir(folder) and not os.access(folder, os.W_OK):
        return (f"{path} is not there, and lanowl cannot write {folder} to make one: mount the "
                f"config folder read-write (docker/compose.yaml: ../config:/config), or copy "
                f"config.example.yaml there")
    return (f"{path} is not there: start lanowl once and it writes it (an empty config folder, "
            f"mounted read-write), or copy config.example.yaml there")


def _check(args) -> int:
    """`lanowl --check`: the plan for every device, read from the same files a start reads.
    1 when something is wrong, so it can gate a deploy."""
    cfg_path, inv_path = _paths(args)
    why = _no_config(cfg_path)
    if why:
        print(why)
        return 1
    cfg, inv = _read(load_config, cfg_path), _read(load_inventory, inv_path)
    logging.basicConfig(level=logging.ERROR)
    text, bad = check_report(cfg, inv)
    print(text)
    return 1 if bad else 0


def _ask_twice(what: str, check) -> str:
    """A secret typed twice without echo; from a pipe, one line. Exits on a mismatch or a
    value `check` refuses (it returns the reason)."""
    import getpass
    if sys.stdin.isatty():
        first = getpass.getpass(f"{what}: ")
        if getpass.getpass(f"{what} again: ") != first:
            sys.exit("The two did not match. Nothing was made.")
    else:
        first = sys.stdin.readline().rstrip("\r\n")
    why = check(first)
    if why:
        sys.exit(why + " Nothing was made.")
    return first


def _hash_password() -> int:
    """`lanowl --hash-password`: the line to put under `web:` in config.yaml."""
    from .login import MAX_LEN, MIN_LEN, hash_password
    pw = _ask_twice("Dashboard password", lambda v: (
        f"A password has {MIN_LEN} characters or more." if len(v) < MIN_LEN else
        f"A password has at most {MAX_LEN} characters." if len(v) > MAX_LEN else ""))
    print("Put this line under web: in config.yaml, then restart lanowl:\n")
    print(f'  password_hash: "{hash_password(pw)}"')
    return 0


def _setup_code(args) -> int:
    """`lanowl --setup-code`: what the dashboard's first page asks for, while it has no password."""
    from .login import setup_code
    cfg = _read(load_config, _paths(args)[0])
    code = setup_code(cfg)
    if code:
        print(f"The dashboard's setup code: {code[:4]}-{code[4:]}")
        print("Type it on the dashboard's first page, then choose the password. It works once.")
        return 0
    w = cfg.get("web") or {}
    if not w.get("enabled") or not w.get("login", True):
        print("No setup code: the dashboard or its login is switched off (web.enabled, web.login).")
    elif str(w.get("password_hash") or "").strip():
        print("No setup code: the dashboard already has a password (web.password_hash in config.yaml).")
    else:
        print("No setup code yet: start lanowl first (it makes one at start while there is no "
              "password), or the dashboard already has a password.")
    return 1


def main():
    ap = argparse.ArgumentParser(prog="lanowl", description="lanowl: a watchful, read-only caretaker for your network")
    ap.add_argument("--version", action="version", version=f"lanowl {__version__}")
    ap.add_argument("--config", default=None)
    ap.add_argument("--inventory", default=None)
    ap.add_argument("--once", action="store_true", help="run a single cycle then exit")
    ap.add_argument("--no-llm", action="store_true", help="skip the LLM audit")
    ap.add_argument("--no-mqtt", action="store_true", help="don't connect/publish MQTT")
    ap.add_argument("--no-telegram", action="store_true",
                    help="never send to Telegram (rehearsals: the smoke run)")
    ap.add_argument("--log-level", default=None)
    ap.add_argument("--check", action="store_true",
                    help="say what lanowl will do with each device, and why not; then exit")
    ap.add_argument("--hash-password", action="store_true",
                    help="make web.password_hash for config.yaml from a password you type; then exit")
    ap.add_argument("--setup-code", action="store_true",
                    help="print the code the dashboard asks for while it has no password; then exit")
    args = ap.parse_args()
    if args.hash_password:
        sys.exit(_hash_password())
    if args.setup_code:
        sys.exit(_setup_code(args))
    if args.check:
        sys.exit(_check(args))
    # a new install: lanowl writes its own files into its empty config folder (firstrun.py)
    from . import firstrun
    cfg_path, inv_path = _paths(args)
    firstrun.prepare(cfg_path, inv_path)
    why = _no_config(cfg_path)
    if why:
        sys.exit(why)
    try:
        again = asyncio.run(_amain(args))
    except KeyboardInterrupt:
        again = ""
    if again == "restart":
        # Restart to apply: the same process starts over, so it works the same under Docker,
        # systemd or a shell — nothing outside has to bring it back
        logging.shutdown()
        os.execv(sys.executable, [sys.executable, "-m", "lanowl.main", *sys.argv[1:]])


if __name__ == "__main__":
    main()
