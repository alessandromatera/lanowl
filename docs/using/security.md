# Updates, backups and the security review

Every morning, lanowl checks what is waiting to be updated, the owl reviews what each machine
exposes, and the configurations are compared with yesterday's. Once a month the machines are
backed up and scanned for known vulnerabilities. Only what is new and matters reaches
Telegram, once; everything is on the dashboard (what could let someone in on the Security tab,
updates, backups and the scan on the Maintenance tab) and in `/security`.

Each part works on the devices whose `manage` list names it ([Devices](../setup/inventory.md)),
with its switch on in `config.yaml`, on every site. The vulnerability scan needs no login: it
takes every device whose `scan` is on.

## Updates

```yaml
updates:
  enabled: true
  at: "06:30"
  scan: {enabled: true, day: 1, at: "04:00", top_ports: 1000, deny_groups: ["security", "iot"]}
```

At `at` every day, lanowl reads each machine's waiting updates, read only: `apt` on Linux,
RouterOS against MikroTik's own latest release (and whether the versions in between were
security releases), Home Assistant's update list (which covers its add-ons and the firmware it
knows), an ESXi host's build against Broadcom's table of builds ([below](#an-esxi-host)), a
Reolink camera's or NVR's firmware against Reolink's download list ([below](#a-reolink-camera-or-nvr)),
OpenWrt's and UniFi's release, your profiles' `updates`, and the
Docker containers of a Linux machine ([below](#docker-containers)). It also notices an insecure
service newly open (telnet, ftp).

**What pages, once:** a reboot pending for more than 3 days, a security update still not
installed after 2 days, a security release or a serious vulnerability for something
installed (a Reolink firmware whose notes name a security fix), a newly opened telnet or ftp.
Everything else waits on the Maintenance tab.

Installing is an action you approve: **Update** on the machine's row, `/upgrade` on Telegram,
or the owl's proposal. When an update leaves the machine asking for a reboot, the row says "a
reboot finishes them" and lanowl proposes that reboot at once, on the dashboard
(**Approve reboot** on the same row) and on Telegram: it is checked first and its alerts are held
while it restarts, as any reboot. A machine lanowl cannot reboot says "reboot it yourself".

### Docker containers

On every Linux machine of the update check that runs Docker, the same morning check looks at the
running containers, with the login it already uses. Nothing is switched on per machine. A
machine without Docker says nothing; one whose login may not use it (it needs the `docker`
group) says so on its row: no error, no message. It runs one fixed command that only reads
(`docker ps` and `docker inspect`), and then asks each image's registry, anonymously, whether the
tag has moved.
Docker Hub, GitHub's `ghcr.io`, Quay and any other public registry work; a registry on your own
network, or one that asks for a login, is not asked ("could not check" on the dashboard, nothing
more). Only the image's name and tag leave your network: never an address, a host or a container name.

It tells you in a message only when it is worth it, once for each thing:

- **The app's version changed.** From the image's own version label, else the `NGINX_VERSION`
  or `VERSION` kind of variable in its environment (`NGINX_VERSION` for nginx, `NODE_VERSION` for
  node), else, for a tag like `2025.3.1`, the tag itself: "container broker 3.4.1 → 3.4.2", with
  the command you would run, for instance `docker compose pull mosquitto && docker compose up -d mosquitto`.
- **A pinned tag has a newer one.** For `tunnel:2025.3.1`, `3.4.1`, `v1.2.3` or
  `1.27-alpine`, when the repository has a newer tag of the same shape (the same suffix, such as
  `-alpine`, the same number of parts; release candidates, betas and nightlies are ignored).
- **An advisory names the version that runs.** For a few well-known images (Mosquitto, nginx,
  Jellyfin, Node-RED, cloudflared) lanowl asks OSV.dev, and only OSV.dev, about the exact
  version, sending nothing but the package and the version. A **critical** one (CVSS 9 or more)
  is a message of its own, once; a high one comes with the morning's other findings.

Everything else stays quiet: a rebuilt image with the same app version (common with tags like
`latest` or `stable-alpine`) and a local build whose base image has a newer build are counted in
the weekly review, and nothing more. A local build says what it is built on with the labels
`org.opencontainers.image.base.name` and `org.opencontainers.image.base.digest`; without them it is
"local build, base unknown".

lanowl tells you; with your approval it updates a container (pull, recreate, health check,
rolled back by itself if it does not come back). It never does it on its own. lanowl's own
containers are left out here: its own updates are on [lanowl's version and updates](settings.md).

### Packages inside containers

In every running container whose image is a Node.js or a Python one (it says `NODE_VERSION` or
`PYTHON_VERSION`, or its command starts with `node` or `python`), the same morning check reads
what npm and pip installed, with one fixed read-only script run through `docker exec`: npm's own
record of the installed tree (`node_modules/.package-lock.json`), else `package-lock.json`, else
each `package.json` (an app installed globally, such as Node-RED itself); for pip, each package's
own record in site-packages. npm and pip are not run, nothing is written and the container makes
no network call. Development-only packages are left out.

Each package's name and version goes to OSV.dev, in batches, and nothing else does. A package
installed from a file, a folder, a git URL or another registry is never sent: its name may say whose
it is. When the fix is not within the ranges already asked for, lanowl reads what the newest
version of the module that brings it asks for, from the npm registry (one request a module, its
name only).

**Which ones the internet reaches.** From the security review's last reading of your machines
([below](#the-security-review)): each Cloudflare tunnel route, the nginx behind it and where
its locations send what. For Node-RED, lanowl also reads its port and HTTP root (three settings,
read as text and never run), which module has which node types, and of its flows only each node's
type, tab, wires and links, and an `http in` node's path and method. Never function code, credentials or
any other setting. An `http in` whose path a route leads to is internet-facing, and so is every module whose
nodes a message from it reaches, through wires, link nodes and subflows (a disabled node or tab
stops it). What lanowl cannot decide (an nginx regex location, a route with a path pattern, a port
nothing claims, a flow too large to follow whole) is marked "reach not decided", and the security
review judges it. A path segment that looks like a key (an obscure webhook path) is kept and shown
as `<hidden>`.

**What is said.** A **critical** advisory that has a fixed version, in a package used by a flow the
internet reaches, is a message of its own, once:

```
🔴 Critical advisory
VM hub (192.168.10.5): container flows-ui (myhome/node-red:latest)
• ejs 3.1.6 (npm): CVE-2022-29078 (CVSS 9.8) — template injection (+1 more)
  fixed in 3.1.10, within the ranges already asked for (an npm update installs it)
  in node-red-contrib-example; reached from the internet by POST /hook/:id
```

Everything else is on the container's row (its sheet's Maintenance tab → Show the containers): "npm packages: 23
with known advisories (2 critical, 14 high, 7 medium; 21 with a fix)", and the list, worst
first, each with what fixes it ("within the ranges already asked for", "update the module
itself", "its newest version still asks for ws ^7.0.0"), the modules it comes in with, and the
endpoints that reach it. The weekly review counts them. The first check says all of it in one
message.

lanowl changes no package: an update of a palette module can change how your flows behave.

### Updating a container

A container whose app has a newer version (a moving tag such as `latest` or `stable-alpine`), run
by Docker Compose from a public registry, on a machine you let lanowl update (`upgrade` in its
`manage`, as for apt), gets an **Update** button in the machine's sheet (Maintenance → Show the
containers), and the owl may propose it too. A pinned tag (`2025.3.1`) is not offered: its tag
is in your compose file, which lanowl never edits (the hint says what to change). A container
you built yourself is not offered either: rebuild it.

The card shows the exact commands, and nothing runs until you approve:

1. the running image is kept under its own name (`<image>:lanowl-rollback`), so nothing prunes it;
2. `docker compose pull <service>`, then `docker compose up -d <service>` in the project's folder;
3. lanowl waits up to 2 minutes for the container to run on the new image (and to be healthy,
   if it has a healthcheck);
4. if it does not, lanowl reads the container's last 20 log lines, puts the old image back and
   starts it again. The result quotes those log lines as the container wrote them, and compose's
   own error line when compose is what failed. A compose command that fails before anything
   changed (it cannot read an `env_file`, say) stops there, and says so.

On success: "broker 3.4.1 → 3.4.2, running". The rollback image stays until the next update of that
container replaces it.

### An ESXi host

The morning check reads the host's build and compares it with Broadcom's table of every ESXi
build (VMware's knowledge base article 316595, a public page: lanowl asks for the page, and sends
nothing of yours). A newer release is a later build of your update line (8.0.3), or of a later line
of the same release (8.0.2 → 8.0.3), never another major release. lanowl reads the release notes
of each one: a release whose notes name a VMware security advisory (VMSA) or a CVE is a security
release.

"ESXi 8.0 Update 3b (build 24280767) → ESXi 8.0 Update 3d (build 24585383, 4 Mar 2025), 2 releases
behind — 1 was a security release: 8.0 Update 3d (VMSA-2025-0004)". It pages once for each newest build,
when a release you miss fixed a vulnerability; otherwise it waits on the Maintenance tab. The machine's
sheet lists the releases since yours (each with its advisories and a link to its release notes)
and **How to update it by hand**.

lanowl never updates an ESXi host itself: it may be one of its VMs, and would switch itself off
halfway. The steps use the host's own reading: the datastore to copy the offline bundle to, the
VMs to shut down, the ones its autostart will not start again (and the ones it starts although
they are off now), and whether SSH comes back with the host.

Once the host runs another build, one message says it: the build now and before, and which of the
VMs running at the last check are running again, or not. When lanowl is one of those VMs, it
looks ten minutes after it starts again, if the host had just booted; otherwise at the next
morning check, or your **Check now**.

What it runs on the host only reads: `vmware -vl`, `esxcli system stats uptime get`,
`vim-cmd vmsvc/getallvms`, `esxcli vm process list`, the autostart's
`vim-cmd hostsvc/autostartmanager/get_defaults` and `get_autostartseq`, and `chkconfig --list`.

### A Reolink camera or NVR

The morning check reads the device's model, hardware version and firmware from its own API
(`GetDevInfo`), and compares the firmware with Reolink's download list for that exact hardware
(reolink.com's download centre, a public list: lanowl asks for the list, and sends nothing of
yours). A newer firmware is said on the Maintenance tab: "firmware v3.1.0.200_24010101 →
v3.2.0.300_24060601 (6 Jun 2024)". It pages once, when the newer firmware's notes name a
security fix (a CVE, a vulnerability, a security fix or issue: a feature such as "password
recovery via security email" does not count). Several cameras of the same model on the same
firmware are one line in the message.

lanowl never installs firmware. The device's sheet shows what is new in it and **How to update it
by hand**: the download (a link to Reolink's own file), the device's web page or the Reolink app,
and for an NVR that its cameras stop recording while it upgrades. The next morning check, or
**Check now**, reads the new version.

### The monthly vulnerability scan

On `scan.day` at `scan.at` (or **Deep scan** now), the devices of every site are scanned for
service versions with nmap's `vulners` script: the main network's, a remote site's through its
tunnel, your server on the internet at its own address. You choose which devices, one by one:
at setup each device has a **Deep scan** choice (off for cameras, smart-home gear and phones,
on for the rest, until you change it), and later its settings have a `scan` switch. Some cheap
devices hang under a version scan; switch those off. A device you never chose for follows its
group: the groups in `deny_groups` are left out. lanowl's own machine and an address on none of
your sites' networks (a ping target on the internet) are never scanned. In the inventory:

```yaml
    - ip: 192.168.88.21
      name: Garden camera
      group: cameras
      scan: false                  # never version-scanned, nor port-scanned by the owl
```

The daily telnet and ftp check asks every site's devices, switched off or not: two
connection attempts, no nmap. A version scan
matches many CVEs that are not real (Debian and Ubuntu fix flaws without changing the version
a service announces), so each match is checked against fixed sources: the exact package
installed, asked of OSV.dev (the distributions' own security data), or NVD's record of the
CVE. What is still affected goes to the owl with the machine's own facts: does the flaw's
condition hold here? Only one that applies, with CVSS 7 or more, pages. What leaves your
network for this is package names, versions and CVE ids, never an address or a name.

## The security review

```yaml
exposure:
  enabled: true
  page_from: "2026-11-01"          # watch what it finds for a while before it pages
  outside_scan: {top_ports: 1000, max_rate: 20}
  public_names: []                 # your own host names, looked at from outside
```

One of your `public_names` that leads to a private address from inside your network is shown as
"not requested": lanowl asks only what answers on the internet.

After the update check (or at its hour, `updates.at`, when `updates` is off), lanowl reads, read only, what decides how exposed each machine is: who
may log in and how, what listens, the firewall, which management services answer and from
where, UPnP, an open resolver, the firmware's age; and, from the update check, the packages
inside a Linux machine's containers ([above](#packages-inside-containers)), so that what lanowl
could not decide about their reach is judged here. It never reads a password, a key, a Wi-Fi
passphrase or a password hash. It also looks from outside: your public server is scanned from
here, and your home's public address from that server, but only if that address is really your
router's (behind a provider's shared NAT, nothing inbound can reach you anyway). Each remote
site the same way: when your server is the hub of the sites' WireGuard tunnels, it knows the
address each tunnel comes from (`wg show`'s endpoints and allowed IPs: public keys only), and
that address is scanned from the server only when the site's router holds it. Behind the
provider's NAT, or behind a modem or the provider's router, it is said and not scanned: the
address may be shared. The Security tab shows it in the review's card: **From the internet**,
one line per site.

On a MikroTik router it also reads, for you:

- **Who may reach the LAN.** The forward chain, read top-down the way the router reads it, for a
  new connection from each of the router's networks that is neither LAN nor WAN (by its interface
  lists): the guest network, a neighbour's, a VPN or an overlay. Each rule that applies, and what
  gets through at the end, in words: "From bridge-guest (192.168.20.0/24, list GUEST): rule 11
  «drop guest → LAN»: DROP to every LAN device", "rule 8 «office → printer»: ACCEPT to
  192.168.10.31 (Printer, office) — every protocol and port", "no rule applies to it:
  anything arriving on zt0 reaches every LAN device, every protocol and port". A rule that jumps to
  another chain is not followed: it says so.
- **Who talks to the internet.** Its connection table, once a day: for each device, how many
  connections, which protocols and ports, how many remote addresses; what the internet reaches
  through a port forward or UPnP; and what crosses from one of its networks into another. A
  device that was not calling out on any of the last days lanowl read is marked new. A camera or
  a smart plug that starts calling out is what to look for; a computer or a phone talking to the
  internet is normal. It is one moment of the day, and a fact for the review only: no message of
  its own.

A Reolink camera or NVR (`kind: reolink`, with `security` in `manage`) is read from its own API:
P2P (Reolink's relay, which reaches it from anywhere), UPnP, which ports are on (the plain-http
admin page, RTSP, ONVIF), its gateway, its accounts, and whether push notifications, e-mail and
FTP are on, and its firmware level from the morning check. Never a password, a mail or FTP
login, or an address. A Shelly (`kind: shelly`) is read the way its own app reads it: whether it
has a local login, its cloud (on, connected), MQTT, an outbound websocket, an open access point,
Bluetooth control. On a Linux machine, Tailscale (its state, and serve and funnel: a funnel is a
public door) and ZeroTier's networks; a pending Tailscale login link is hidden, since whoever
opens it adds the machine to their own network.

The owl reads it all and names each problem with one of a fixed set of checks (ssh accepts
passwords, a management service exposed, a firmware out of support, and so on), so the same
problem keeps the same name every day. That is what lets you **Accept** it once, with a note.
It is accepted until you undo it, or until the problem has been gone for three reviews. A machine
that could not be read keeps its findings, marked "kept from an earlier review": not read is not
fixed. The review's summary leaves out what you accepted; the Security tab folds what you accepted into one line, grouped by
kind, and each one's **Undo** is on its device's sheet.

Pages start from `page_from` (watch what it finds for a couple of weeks first), and then
only for a new critical finding, once.

**How to fix it** shows the owl's written fix for that machine: the exact steps, in an order that cannot
lock you out, how to check it, and how to undo it. Nothing runs.

## What changed

```yaml
configwatch: {enabled: true}
```

Every morning after the update check (or **Compare now**), each machine's configuration is
compared with yesterday's: a MikroTik's `/export`, a Linux machine's effective sshd settings,
accounts, sudo rules, keys, crontabs, services, listening ports, firewall and VPN peers. The
owl says what each change does and how risky it is, knowing what you ran on the machine in
between. A change in a part that decides who gets in, that the owl did not explain, is listed
anyway. The first comparison is the baseline. Nothing pages: a high or critical change rides
the next digest and stays under Open until you mark it handled ("It was me").

## Slowly changing

```yaml
drift: {enabled: true, at: "07:30"}
```

Once a day the owl reads a week of the sweep's own numbers, per device and per day, and names
what is slowly getting worse: a camera that is gone a little longer each evening, a line that
flaps a little more each week. Latency alone is never a finding, nor something already over. Only
a high one rides a digest; the rest is on Now and in the weekly review.

A device that fails at the **same hours every day**, about ten minutes or more, is named even when
it is not getting worse ("not answering around 21:00, about 30 min, on 7 of the last 7 days"). It
rides one digest, and is not told again while it stays. Low-priority devices (a TV) and those with
`expect_offline` are left out.

## Logins and logs

```yaml
hostlog:
  enabled: true
```

For Linux machines with `manage: [logs]` (by lanowl's key), lanowl reads the auth log every two
minutes: ssh logins, failed passwords, invalid users, sudo, and kernel warnings. Two things are
an alert at once, without waiting for the model: a burst of failed logins or a flood of
connections. On a machine on the internet (`logs.public`), where failed logins never stop, a
burst is not news: there, a login that worked from an address you do not trust (`logs.trusted`)
is the alert. The owl reads the lines no rule explains. lanowl's own logins are recognised by user and address, so they are never mistaken
for someone else. The router's log is read the same way.

Every device with `manage: [logs]` — a MikroTik access point, OpenWrt, UniFi, ESXi, a Linux
machine — also has its own log read once an hour (`devwatch`; on a Linux machine the journal's
errors and kernel lines, and its auth lines too when the two-minute read above does not cover
it): a login that does not fit and failed passwords again and again are the owl's to tell, with
the device's own lines — at once from a critical device or when it reads like someone getting
in, else in the next digest ([Device kinds](../reference/kinds.md#every-hour-its-ports-and-its-log)).

Each security event stays under Open until you mark it **handled**.

## Backups

```yaml
backups:
  enabled: true
  day: 1
  at: "03:00"
  keep: 6
  keep_before_days: 90
  store: {host: "192.168.88.11", path: "/srv/lanowl-backups"}
  self: {daily: 7}
```

On day `day` of every month, every machine with `manage: [backup]` is backed up onto
`store`: a Linux machine lanowl reaches by its key, on a disk of its own (not the datastore of
the VMs it backs up). The last `keep` are kept per machine, and one is taken before every
update (kept `keep_before_days`). How each kind is backed up: [Device kinds](../reference/kinds.md).

lanowl also backs **itself** up daily (`self.daily` kept): its database (history, memory,
actions, conversations, dismissals, pauses), its secrets, and the config it runs with.

> **Not encrypted.** The backups hold your network's passwords and keys in the clear. Keep the
> store's path as private as `secrets.yaml`.

A copy that came out empty or was cut short is a failure, never a backup. One that went well but
could not take everything (a path that is not there) says what is missing.

One message when a monthly run had a failure, or when a machine has had no good backup for two
months. **Back up everything now** on the Maintenance tab, `/backups` on Telegram.

### Setting it up from the dashboard

Backups start switched off, like every optional feature: until then a device's page shows
`backup` with "switched off in config.yaml", and `lanowl --check` says
`○ backup … off: backups.enabled in config.yaml`. Three steps:

1. **The store.** In Settings → Devices, open the Linux machine with the disk (or add it):
   kind `linux`, its login "its own login: lanowl's ssh key", and the user. Run the line the
   page gives on that machine, as that user.
2. **Settings → Backups**: switch it on, `store.host` that machine's address, `store.path` a
   folder on it that only you can read. The save checks the store first: a machine that is not
   one of your devices, or one lanowl reaches only by password, is said there, with what to
   do, and nothing is saved (the backups are written over lanowl's key).
3. **Restart** (the banner offers it). Each machine with `backup` ticked on its page is then
   backed up monthly, and **Back up everything now** is on the Maintenance tab.
