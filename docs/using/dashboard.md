# The dashboard

lanowl serves its own dashboard, at `http://<lanowl's host>/` (port `web.port`). It needs no
internet and loads nothing from anywhere else, so it works precisely when the internet does
not. It is made for a phone first: add it to your home screen and it opens like an app. On a
computer the tabs sit in a sidebar, with lanowl's own vitals under them (last sweep, last
audit, how long it has been running).

**Search** (⌘K, or the magnifier on a phone) finds devices by name or address, the Timeline's
events, messages and log checks, jumps to a tab, or puts what you typed into Ask, ready to
send.

Each thing has one home, and the other tabs link to it: a security item to decide lives under
Security → Open (Now's Needs you holds the ones that matter, with the same buttons), an update under
Maintenance, a story on the Timeline. One machine's missing release, said by the update check
and by the owl's review, is one item: one **Accept** takes both. When a site is picked (Home, the office…), every tab it
filters says so in a blue line, with **Show all sites**.

It is closed until you log in: see [Logging in](#logging-in). The **gear** in the header opens
[Settings](settings.md): config.yaml, your devices, and the first-run setup.

![The Now tab](../img/home-wide.png)

## Now

What needs you, first: the headline, then **Needs you** right under it. On a computer the
internet, the owl and the sites sit beside them.

- **The headline** says the state of the network in one line: "Cam Garage is down", "All
  clear", or "All answering · 2 need you" when every device answers but something waits in
  **Needs you** (tap the count to jump there; the pill at the top reads "All answering" then).
  It is the same number as beside **Needs you**: one count; the Now tab's badge adds the open
  problems to it. It also says how
  many of all devices answer (asleep and paused said apart, the same count as the digest's),
  the internet (its drops in 24 hours, from the record), and each site.
- **The incident card**, when there is one: the problem, its severity, since when, and its
  trail: when it stopped answering, what lanowl sent about this incident and where it went
  (with the day, when not today), the owl's diagnosis, a proposal waiting for you. A service that fails every
  other minute stays on it, marked as coming and going, until its incident is over. **Open**
  shows the device; **Ask about it** starts a question with its facts.
- **Dropped this week**: under the headline, one grey line, "3 devices dropped at least once
  this week", with **See them on Devices** (the Devices tab, filtered to those devices). It is
  not drawn when none dropped. Scheduled sleep and paused devices do not count, nor an outage
  that began while one of your own actions ran, or within two minutes after it ended, on that
  device, on the main router (for a device of your home network), or on a device it is reached
  through (its `depends_on` in [the inventory](../setup/inventory.md)): a router restarting for its update takes
  everything behind it down for a minute. That is your work, drawn in blue on the device's bar,
  and the line says "your own actions aside". A device behind an access point says so with
  `depends_on`; without it, its outage during the access point's update counts as a drop.
- **Groups**: a tile for each group with something down, saying what. A device that is down now
  and has already dropped earlier in the week says so under its name ("2nd time this week"). The
  groups where nothing is down are one line ("11 groups, all answering"); a tap opens their tiles.
- **Needs you**: proposals waiting for your approval, a device whose ssh host key changed (the
  key lanowl knew, the one it offers now, and **Accept the new key**), the security findings
  that matter (each saying what story it is part of, with **Open the story**), the machines
  Maintenance has something for (each name opens its sheet at its Maintenance tab), and each device on a
  network for the first time by name, with what the owl said of it (its note about that device,
  or the part of its sentence that names it) and the buttons that settle it: **Watch**,
  **Known**, or **I don't know it**, which asks the owl what it is. One on a guest network (`discovery.guest_nets`) does not need you: it is only on
  Devices and in the Timeline, and the owl does not name it in a digest.
  Buttons that change something are blue with a tick; the ones that only open something end
  with an arrow.
  **Dismiss**, in a card's corner, takes it off this list and out of its count, on every
  browser; on a phone, swipe the card left. Nothing else changes: the finding stays open on
  Security, Maintenance or Devices, and the alerts and the digest go on as before (to say you
  can live with a finding, use **Accept**). The card comes back when there is something new: another
  package or version, another device, a wider way in, a finding that got worse, or a security
  event that happens again on another day. As with Accept, the security review's finding of one
  kind on one machine is one finding: reworded, or about another detail of the same severity, it
  stays dismissed. **Undo** is in the message right after, and **Dismissed by you**, under the
  list, keeps what you dismissed with **Put back**. A proposal, a changed ssh host key and a failed
  check of lanowl itself cannot be dismissed: they stay until settled.
- **Internet**: online, on the backup line, or down, through which link, and the day's latest
  drop in one line (tap it to see where it broke). One drop is one event: a blip while the router
  switched to the backup is part of the main link's drop ("no internet for ~30s of it"). The
  targets' answers, drops and blips in 24 hours, seven days as a bar and the recent events are
  one tap away, open by themselves while the internet is not fine. lanowl's own gaps (its own
  link dropped, or the router was restarting for your action) are drawn and said once, never
  counted as the internet's drops.
- **Sites**: each site with its devices answering and its unnamed devices.
- **The owl**: what it says now (its last audit), what is getting worse this week (its own
  look at the week and the monitor's numbers: the same list the digest carries; gear asleep on
  schedule is left out), **What it said before** (each change of mind in the last day), a box
  for a follow-up question, and **Audit now** (the digest goes to Telegram too). When the
  monitor's reading now differs from the owl's, the card says so. When something waits under Needs you, the owl's "Nothing needs you" is not shown there. When a scheduled audit was
  skipped because nothing changed, the card says "Nothing has changed since: checked again
  at" with the time. A sentence of the owl's that states another count of devices up than
  the one printed beside it is dropped before it is shown.

![An internet blip and its evidence](../img/wan-wide.png)

## Devices

Every watched device, grouped, with its state now, its latency over 24 hours and seven days
of answers. **New on your networks** comes first while anything is new: each with what the owl
said of it, the message that went out, and a note when its name looks like a device you
watch (the name only: lanowl does not decide they are one device). Each device says under its
name what waits for you on it: **To approve**, **Host key**, **Security**, **Update** or **Not
read**. Filter by site, by what waits for you, by what is down, by what went down this week, by
what is asleep, or sort the least stable first. Under the list: each site's DHCP devices that
nobody watches, with **Watch** and **Known**, and the named services (one line that opens them,
open by itself while one fails). **Watch** writes the device into
`inventory.yaml` (after a sheet that names the change) and pings it at once: it is on the page
when the sheet closes, no restart needed. **Known** only stops it counting as unknown.

Tap a device for its sheet (centered on a computer, rising from the bottom on a phone). On top,
whichever tab is open, **Waiting on you**: what it is waiting for, with its buttons (an
approval, a changed host key, its findings not accepted, an update). Then five tabs, and the
sheet opens at what you tapped: an update at Maintenance, a security finding at Security, a
warning, a log check or a configuration change at History, on that item.

- **Overview**: down since when, the share of answers in 24 hours and seven days, its
  outages, a latency chart with lost probes, seven days as a bar, and its **Alerts** switch, to
  pause it (still pinged and graphed, no alerts: [Pausing a device](pausing.md); Telegram is
  told).
- **History**: its own seven days, by day: outages, the messages about them, the log checks
  that name it, its configuration's changes, actions, and the owl's verdicts that named it. A
  long week shows the newest five that matter; **Show all** opens the whole week in place.
- **Maintenance**: its updates (the list of what an update would install, its containers, how
  to update it by hand), its reboot and its backup, each confirmed in a sheet that says what runs.
- **Security**: the review's findings on it and the update check's, the accepted ones with
  their **Undo**, and its matches in the monthly scan.
- **Details**: its address, importance, what it is reached through, its checks, its ports
  (with Mute), its log, whether lanowl has a login for it, and what lanowl may do with it and
  why not.
- The pencil renames it. The inventory's name stays underneath.
- The gear opens its settings in the sheet itself: the page of Settings → Devices, and **‹**
  back to the sheet. A device not in `inventory.yaml` gets **Add a device**, filled in with what
  lanowl knows of it. After a save the sheet says it is waiting for a restart, with **Restart**
  right there.

![A device's sheet](../img/sheet-wide.png)

## Timeline

Seven days, everything lanowl saw, said and did: outages grouped into incidents, the
internet, security events and log checks, the configurations' changes, the owl's verdicts (each
time they changed), actions, new devices and every message lanowl sent. **Everything** shows all
of it: the routine rows are drawn quiet, never left out. Today is open; every other day is one
line with its count, and a tap opens it. Inside a day the routine log reads, where nothing
needed you, are one line of their own that opens them all.

One event is one row. A blip and the main link's drop that overlap are one drop ("no internet
for ~30s of it"). A log check and the security item it raised are one row, with the item's
state (to decide, handled). The changes one configuration read found are one row, each change a
line that opens its device. An action asked again on the same device soon after is one row with
each run inside.

Your own work is one story. Actions that ran on two devices or more, one after the other, are
one row, **Your work, 10:12–10:31**: what ran on how many devices and how it ended. Then **Around
it**, every outage and internet drop that came right after one of its actions, every log check that
found something on one of its machines in the three hours after an action ran there, and what the
owl said meanwhile. Each line is said as *after #41*, never as caused by it. **The actions, one by
one** opens the list. The next configuration read's changes on those machines say they came
after your work, and Security says it too. A row of the story still shows on its own under its
filter (an outage under Outages) and on its device's sheet, with a link back to the story.

Each event carries what was said about it: the message about it sits under it, not apart, with
what it said (not only its title), and says where it went: Telegram, Webhook, both, or Not sent. A new device
carries what the owl said and **the same story**, the log checks and configuration changes that
name its address, MAC or name within a day, or a network those name, each saying why it is
there. A log check opens to the lines it read. An approval says
which browser it came from.

Filter by kind: Outages, Internet, Security & logs, The owl, New devices, Actions, Messages.
With a site picked, the owl's verdicts and the messages are the ones that name a device of that
site (a weekly review that names a device of each site is under each); one that names none (the
owl's all is well, lanowl's own news) is under **All sites**. The counts on
the kinds are that site's. Tapping an action opens it in a sheet (its steps, what it found, its buttons); tapping anything
about a device opens that device's sheet at it.
**Seven days at a glance** (a lane per device, moments when several went down together shaded,
the outages right after your own actions in blue) is folded to one line; **Show the lanes**
opens it.

![The Timeline](../img/log-wide.png)

## Security

What could let someone in. One card, **How exposed the network is**:

- **Open**: every finding not accepted, the worst first, each saying where it came from (the
  owl's review, the update check, a log) and what story it is part of; the tab's badge is how
  many (Maintenance's is its **To update**). **How to fix** shows the
  owl's written fix for you to apply yourself; **Accept** takes it off the list until it
  changes (with a note, if you like).
- **From the internet**: what each site looks like from outside, one line each.
- **The owl's summary** of this morning's review, about what is not accepted.
- **Accepted by you**, folded: grouped by kind ("Accept ssh passwords · 3"), one line per
  wording with the machines it names. Each one's **Undo** is on its device's sheet.
- **Check now** runs the update check, then the review.

Under the card: **What changed** (the configurations' changes of the last 48 hours with the
owl's reading of each; a morning's many changes are one card, the older ones one line away; a
story's changes, such as a route that names a new device or the changes after your own updates
of those machines, are one card; **Compare now** runs
it), **Logs** (how many log checks of the last 48 hours found something, each on the Timeline
with the lines it read, and each host whose auth log lanowl reads: its connections, its failed
logins, the ssh scanners counted), and **Handled this week** (the security events you marked
handled, "It was me" or "Fixed").

![The Security tab](../img/sec-wide.png)

More: [Updates, backups and the security review](security.md).

## Maintenance

Updates, reboots, backups and the monthly scan, what needs you first.

- **To update**: each machine with something to install (updates, a newer RouterOS, ESXi or
  firmware, a container, package lists too old to say) or a reboot pending, with **Update**,
  **Approve** or **Reboot** where they apply. A machine whose package lists are old says so with
  what they already list ("lists 30d old · 1 update known"); its **Update** reads them again
  first. A tap opens its sheet at its Maintenance tab.
- **Not read**: a machine the check could not read, and why.
- **Everything else**, folded: the machines whose update you accepted (still out, but neither in
  **To update** nor in Needs you until something new shows up; **Undo** is on the machine's sheet),
  the machines up to date, and those not checked (no update feed for them, or backed up only).
- **Backups**: how many were backed up in the last two months, where they go, the machines with
  no backup set up (folded), and **Back up everything now**.
- **Deep scan**: when it last ran, what applies, every machine's matches behind a fold, and
  **Deep scan now**.
- **Check now** reads every machine again.

![The Maintenance tab](../img/maint-wide.png)

## Ask the owl

A conversation with the model, with the same tools as the Telegram bot. You watch it work:
its thinking, each check as it runs, and the answer as it is written. **Stop** stops it;
**Ask again** retries; follow-ups remember the conversation. Earlier conversations are kept
across restarts, so one started on the phone can go on at the computer. When the last
conversation is more than a day old the tab opens on a new, empty chat, with a few questions
made from what is happening now (a device that is down, the last internet drop, an open
security finding); the old conversation is still first in the list.

Beside it (on a phone, one tap away: **The model**), the model's side. First its row: the
switch that puts the owl to sleep and wakes it, the model's name, when it audits, when it last
did, and the weekly review. Then four lines, each opening in place:

- **Memory**: the notes it keeps. Add, edit or forget them.
- **Proposed and run**: the last five things it proposed, what you decided and what happened,
  and the rest behind **more**. What waits for you or is running is in Needs you, and the line
  says how many.
- **Track record**: each diagnosis, checked with hindsight once the problem was over.
- **The model's shell**: its two sandboxes' daily check (fenced off from your network; only a
  failed check reaches Needs you, and opens this line) and the latest 15 commands they ran.

On a phone the side also says how long lanowl has been running and when it last swept the
network, which a wider screen shows in the sidebar.

![Ask the owl](../img/ask-wide.png)

More: [Asking the owl](asking.md).

## Logging in

The dashboard has one password, and no user name. Until it has one, it asks for a **setup
code** and then the password. The code proves you can reach lanowl's machine, not just the
page; lanowl makes it at its first start and prints it on request:

```bash
docker exec lanowl lanowl --setup-code
```

The code works once. The password's hash goes into `config.yaml` (`web.password_hash`), and
the dashboard opens on the [first-run setup](settings.md#the-first-run-setup). The other ways
to set a password:

- **Telegram:** send `/password` to the bot, then the password (8 characters or more). The
  bot deletes your message as soon as it has read it and keeps only a hash. `/password`
  again changes it.
- **config.yaml:** make a hash, and put the line it prints under `web:`, then restart lanowl.

```bash
docker compose -f docker/compose.yaml run --rm lanowl lanowl --hash-password
```

```yaml
web:
  password_hash: "scrypt$32768$8$1$…"
```

A password in `config.yaml` wins: `/password` then only points to it. `lanowl --check` says
where the password comes from, or that there is none.

A browser stays logged in for 30 days after its last visit, across restarts and upgrades of
lanowl. **Log out** and **Log out everywhere** are in Settings (the gear), under This browser. A new
password, from either place, logs every browser out.

Five wrong passwords in a row lock the login for 15 minutes, for every browser, and Telegram
is told once, with the address the last try came from. `/password` sets a new one and lifts
the lock. A good login sends nothing.

The login is a cookie, so the password crosses your network only when you log in. Over plain
HTTP anyone who can watch your LAN's traffic could read it then; put lanowl behind a reverse
proxy with HTTPS if that matters to you (and list its name in `web.allowed_hosts`).

`web.login: false` switches the login off, for a dashboard that already sits behind a login of
your own (Authelia, Authentik, Tailscale). `--check` says so while it is off.

## Approving

Anything on the dashboard that changes something (approving a proposal, a reboot, an update)
opens a sheet that says what runs, on which device, and the risk; your tap on its button is
the approval. lanowl records which browser approved or rejected it (its address, what it is,
and a short tag of its login), shown on the Timeline and in Ask's Proposed and run; when an
approved action has run, the Telegram line that says so names it too. Reject, End and Cancel need no sheet: they can only stop something. There is no
PIN: the page is behind its login.

## Who can reach it

Only a browser logged in with the password. Keep it on your LAN all the same. It accepts only
JSON requests and IP-address host names, which stops another web page from driving it through
your browser. Pausing a device is told on Telegram, and so is every save in Settings.
