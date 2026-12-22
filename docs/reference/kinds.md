# Device kinds and features

A device's `kind` says what it is; its `manage` list says what lanowl may do with it besides
watching. A feature works only where the kind can do it, with the login it needs, and with
its switch on in `config.yaml`. `lanowl --check` shows the result per device.

## What each kind can do

| kind | logs | updates | upgrade | reboot | restart | config | security | backup |
|---|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|
| `mikrotik` | ✓ | ✓ | ✓ | ✓ | | ✓ | ✓ | ✓ |
| `openwrt` | ✓ | ✓ | | ✓ | | | ✓ | |
| `linux` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| `esxi` | ✓ | ✓ | | | | | ✓ | ✓ |
| `unifi` | ✓ | ✓ | | ✓ | | | | |
| `homeassistant` | | ✓ | | ✓ | | | | ✓ |
| `reolink` | | ✓ | | ✓ | | | ✓ | |
| `shelly` | | | | ✓ | | | ✓ | ✓ |
| `generic` | | | | | | | | |
| a profile | | ✓ | | ✓ | | ✓ | ✓ | ✓ |

Any kind, `generic` included, can be rebooted through a Home Assistant button:
`manage: [reboot]` with `reboot: {ha_button: button.<entity>}`.

## How each kind is reached

| kind | Login | How |
|---|---|---|
| `mikrotik` | A password | ssh with RouterOS commands. Updates are compared with MikroTik's own release list, and a release whose changelog mentions a security fix is flagged. An upgrade downloads the package, then reboots to install it. Backups are an `/export` plus a binary backup, copied off and deleted from the router. |
| `openwrt` | A password | ssh. Reads its release, board, uptime and Wi-Fi clients. There is no feed of the latest release per board, so the owl's review judges its age. |
| `linux` | lanowl's key, or a password | ssh. Updates from `apt`, a pending reboot and what asked for it; its Docker containers (a new app version, a newer pinned tag, an advisory; one is updated only with your approval, and rolled back by itself if it does not come back); upgrades with `apt`; restarts only the units listed in `restart.units`. A user other than root needs sudo. |
| `esxi` | A password | ssh. Its build against Broadcom's table of builds (and whether a release it misses fixed a vulnerability), told and never installed: the steps are in its sheet, and lanowl confirms the new build and the VMs back afterwards. Its exposure, and backups of the host's configuration bundle and every VM's settings. |
| `unifi` | A password | ssh. Read only: a UniFi device is updated from your UniFi app. |
| `homeassistant` | `access.ha_url` and `tokens.homeassistant` | Home Assistant's API for updates and restarts. Its backups also need an ssh login with a password: lanowl makes a full backup, copies it across, and deletes it on Home Assistant. Home Assistant's own automatic backups are never touched. |
| `reolink` | A password | The camera's or NVR's own web API. Its firmware against Reolink's download list for its hardware, told and never installed (the steps are in its sheet). Its exposure: P2P, UPnP, its ports, accounts, push, e-mail and FTP. |
| `shelly` | None | The Shelly's own HTTP API. A reboot restarts its controller; relays never switch. lanowl refuses one whose relay would come back off. Its exposure: a local login or none, its cloud, MQTT, an outbound websocket, its access point. |
| a profile | lanowl's key, or a password | ssh, with your commands ([Profiles](profiles.md)). |

## What the owl can read

In your own questions (Telegram, or the dashboard's Ask tab), the owl can read a device
itself, logged in with the login lanowl has for it: a device with a `kind` below and its
`credentials:` (Home Assistant: its token). No `manage` is needed. Each read is one fixed,
read-only command: the owl picks the read. Every read is listed under the answer.

| kind | Reads |
|---|---|
| `mikrotik` | `system` (model, version, uptime, CPU, memory) · `ports` (each port's link state and link-downs; each ethernet port's negotiated rate and duplex, and what the other end offers) · `log` · `clients` (the Wi-Fi clients in every Wi-Fi menu, `wifi`, `wireless` or `wifiwave2`, and the MAC addresses on each bridge port) |
| `openwrt` | `system` · `ports` (link, speed, duplex; the switch ports on a device with a switch chip) · `log` (logread) · `clients` (Wi-Fi clients, ARP table) |
| `linux` | `system` (OS, uptime, memory, disks, failed services) · `ports` · `log` (the journal: through sudo when the login is not root, else what the login itself may read) |
| `esxi` | `system` · `ports` (each NIC's link, speed, duplex, error and drop counters) · `log` (vobd.log) · `vmkernel` · `vms` (every VM and whether it is on) · `disks` (each disk's model, size, state and SMART health) |
| `unifi` | `system` · `ports` · `log` · `clients` |
| `homeassistant` | `system` · `log` · `unavailable` (every entity that is unavailable, and since when) |
| `reolink` | `system` (model, firmware; an NVR's disks) · `sessions` (who is connected) · `channels` (an NVR's cameras online) |
| a profile | Its operations, except `reboot` and `backup` |

## What the owl can run

For what the reads do not show (the routes, a setting, a counter),
the owl writes a command itself, on the same devices and on every `shelly`, in the device's own
language. A command on its kind's read-only list runs at once and is listed under the answer.
Anything else waits for your approval: the exact command, with **Approve** and **Reject**, on
Telegram and on the dashboard ([Actions and approvals](../using/actions.md#a-command-of-the-owls-own)).
The answer waits with it, up to 5 minutes, and gets the output when you approve.

| kind | Takes | Read-only, at once |
|---|---|---|
| `openwrt`, `linux`, `unifi`, `esxi`, a profile | a shell command, as the device's login | one program in a known reading form, plain words: `iwinfo`, `iw dev`, `ubus call … status/dump/info`, `uci show`, `ip route` / `ip addr` / `ip link` (show), `logread -e …`, `journalctl` (no follow), `systemctl status`, `cat` of the state under `/proc/net`, `/sys`, `/var/log`, `/etc/config`, `ping -c` (10 at most), `esxcli … list/get`, `docker ps/logs/inspect`, and the like |
| `mikrotik` | a RouterOS command | any `print`, `export`, `monitor … once`, a `ping` or `traceroute` with `count=`; never a file, `follow`, `show-sensitive`, the SNMP communities or a filter on a secret field |
| `reolink` | an API command and its JSON param | its `Get…` commands |
| `homeassistant` | `METHOD /api/…` and a JSON body | `GET` |
| `shelly` | an RPC method (`Wifi.GetStatus`) or a Gen1 path | `…Get…` and `…List…` methods; `/status`, `/settings`, `/shelly` |

A pipe, `;`, a redirect or `$( )` is never on the list: the owl filters what came back instead.
What comes back is masked before the owl sees it: passwords, keys, tokens and password hashes.
With actions switched off (`actions.enabled: false`) only the read-only list runs.

## What each feature does

| Feature | What lanowl does | Switch in config.yaml |
|---|---|---|
| `logs` | Reads its own log every hour, with one login: the routine is dropped (Wi-Fi clients, DHCP, lanowl's own logins), and the owl says something only when it is not normal — a power cut, a link that flaps, a disk error, a login that does not fit. A Linux machine by lanowl's key: its auth log every two minutes too (failed-login bursts, connection floods and, on a machine with `public`, logins from unknown places; `hostlog.enabled`). | `devwatch.enabled` |
| `updates` | Checks its updates every morning. A security update waiting two days, or a reboot pending three, gets one message. | `updates.enabled` |
| `upgrade` | May propose installing them. With backups on for that machine, it is backed up first, and a failed backup stops the update. | `actions.enabled` |
| `reboot` | May propose a reboot. Its alerts, and those of the devices on its Wi-Fi or listed in `also_hold`, are held while it restarts. | `actions.enabled` |
| `restart` | May propose restarting one of `restart.units`, and nothing else. | `actions.enabled` |
| `config` | Every morning, compares its configuration with the day before; the owl says what each change does and how risky it is. | `configwatch.enabled` |
| `security` | The owl reviews what it exposes, every morning. | `exposure.enabled` |
| `backup` | Backs it up monthly, and before every update. | `backups.enabled` |

Everything that changes a device is a proposal you approve: [Actions and approvals](../using/actions.md).

## Every hour: its ports, and its log

With `devwatch` (on unless you switch it off), every `mikrotik`, `openwrt`, `linux`, `esxi` and
`unifi` device with a login is read once an hour, with one login (never more often: a device
writes each login in its own log). The main router's log is always read; its ports are read
every minute over its API connection (`mikrotik.api`), with no login, and hourly without it,
since every REST read is a login in its log.

- **Its ports**, with no `manage` needed: each physical Ethernet port's negotiated speed and
  duplex. A port that comes up slower than it usually runs (1 Gbps → 100 Mbps, or half duplex)
  is read again a minute later and, still slower, you get one message: the numbers, and on a
  MikroTik what the other end offers. Back to its usual speed: one more. A port that does it
  twice in a week has a device behind it that changes the link by itself (a computer going to
  sleep drops it to 10/100): you are told so once, then it is left quiet until a month passes
  with no change. A port slower for a week runs at its new speed: that is its usual from then
  on. Its sheet still shows it, and **Mute** there stops its messages.
- **Its log**, with `manage: [logs]`: the lines written since the last read.

| kind | Its ports | Its log |
|---|---|---|
| `mikrotik` | `/interface ethernet monitor` | `/log` (in memory: it starts again empty after a restart) |
| `openwrt` | `/sys/class/net` | `logread` |
| `linux` | `/sys/class/net` | The journal: every service's errors and the kernel's lines (links, disks); the auth lines too when lanowl's key does not read them every two minutes. Through sudo when the login needs it. |
| `esxi` | `esxcli network nic list` | `vobd.log` (links, storage, hardware, logins) and `vmkwarning.log` |
| `unifi` | `/sys/class/net` | `/var/log/messages` |

One read takes every new line up to 5,000, so a restart's own lines are read at once, not
over hours. When more are new than the owl reads at a time, the marked lines and those with an
error word go first, then the newest, and the owl is told how many it did not see. A line stamped
in another time zone than lanowl's (ESXi writes UTC) gets your local time in front of it, the
line kept as written after it: `14:05:09 · 2026-03-14T13:05:09Z …`.

The routine never reaches the owl: Wi-Fi clients joining and leaving, DHCP, ESXi's second copy of
each event, a logout, and lanowl's own logins (by the address the device saw them come from). What
is left is marked when lanowl recognises it — `[link]`, `[reboot]`, `[storage]`, `[hardware]`,
`[memory]`, `[login]`, `[failed-login]`, `[config]` — and the owl reads it with what lanowl knows
about the device: its ports, what lanowl itself did to it in that hour, and the internet at the
time. Normal gets no message. What is not normal comes at once from a `criticality: critical`
device; from any other it waits for the next digest, unless the owl reads someone getting in or
the device about to fail ([How alerts work](../using/alerts.md#a-port-slower-a-devices-own-log)).
For the first `quiet_days` (7) nothing is sent: what the owl would have said is on the Timeline
and under **Log checks**, so you can read it first.

lanowl also learns what each device writes all the time (a cron job every minute, the same
session every hour). A line is compared by its shape: the line with only what changes every time
replaced (the time, a process id, a client's source port, a counter, the number of a duration
or a size, a long digest); names, addresses, service ports and words stay, so the same line
from another address or on another port is another shape. When
the owl has said "nothing worth telling" about a shape three times in a row, that device's lines
of that shape are no longer shown to it: it is given only the rest and a count, and with nothing
else new, no model call is made at all. Anything the owl does tell resets the shapes it read, and
a line lanowl tags (`[link]`, `[reboot]`, `[login]`…) is never learned. A routine shape that shows
up more than three times as often as it ever did while it was learned is read again for that
round, and one not seen for 30 days is forgotten. The sheet's **Routine lines the owl no longer
reads** lists them, each with **Forget** (and **Forget all**). `devwatch.routine` sets it:
`after: 3`, `forget_days: 30`; `after: 0` learns and skips nothing.

A line that comes back is counted. A line lanowl tags `[link]`, `[reboot]`, `[storage]`,
`[hardware]` or `[memory]` that shows on 3 different days within 30 is a pattern. Nothing is left
untold because it recurs: the owl judges the new lines first, without the history, exactly as it
judges a first time. Only for what it found worth telling is it then given the history of the same
lines on that device (how many days, the first and the last, the hours they cluster in: a 3-hour
window, when most of the days fit one) to write its words again: "again", the count and the usual
hours, and what a line on a clock points to, as a guess. The first time it tells a pattern it
tells the pattern; after that, one short sentence, unless the event is outside its usual hours or
there is more of it than ever on a day. The history starts from the log checks lanowl already
kept.
