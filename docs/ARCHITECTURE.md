# Argus: architecture

`argus` confines chosen applications to a secure tunnel interface or to a local
proxy. It needs no account or control server and sends no telemetry. It has two
outside contacts, both optional: the exit detection, which asks an IP echo service
of your choice through the tunnel or proxy, and the check for a newer release on
GitHub (`update.rs`).

## Status

| Part | State |
|---|---|
| Config, backend contract, secure launch sequence | Done |
| Windows backend: filters, launch, freeze, proxy mode, time zone and region | Done |
| Windows: network and process events | Done |
| Supervisor with exit verification | Done |
| Dashboard and tray (`gui` feature) | Done on Windows |
| Linux and macOS backends, including their time zone sync | Not started, returns `Unsupported` |

## Programs

- `argus-gui [--hidden] [config.toml]` is the dashboard and tray. Build it with
  `--features gui`. Without an argument it uses `%ProgramData%\argus\config.toml`.
- `argus run <config.toml> [app name]...` is the same protection in a console, until
  Ctrl+C. Named apps are launched as soon as that is safe.
- `argus check <config.toml>` tests a configuration.
- `argus exit <config.toml>` detects and prints the exit location.

`argus-gui` and `argus run` need administrator rights to protect anything.

## Modules

```
src/
  config.rs                   strict config.toml parsing and validation
  config/package.rs           Microsoft Store apps: AUMID, folder of the current version
  config/versioned.rs         programs whose folder changes with every version
  config/save.rs              saving without losing comments
  config/site.rs              rules for sites, which the browser extension enforces
  backend.rs                  SecurityBackend trait, secure_launch()
  browser.rs                  the browser extension: what it learns, the native messaging host
  browser/extension.rs        the browser extension, built in
  browser/change.rs           what a change of a site rule opens, and so whether to ask
  console.rs                  from a terminal command to the program it really runs
  supervisor.rs               the state machine below
  verify.rs                   exit check against [verification]
  update.rs                   the latest release on GitHub, its download and SHA-256
  lang.rs                     the chosen language, t!() and tf!() for every text
  lang/ru.rs                  the Russian dictionary, by the English texts of the source
  activity.rs                 the last 1000 log lines, in memory only
  geo_sync.rs                 exit detection: echo service, database, time zone
  geo_sync/bound.rs           HTTP client pinned to one network interface
  geo_sync/proxy.rs           proxy addresses and system proxy settings
  geo_sync/tables.rs          IANA -> Windows zones, country -> GeoID and zone
  geo_sync/places.rs          city names, the zones of a country
  geo_sync/names.rs           country names, whatever the language of Windows
  windows_backend.rs          trait implementation, tunnel and proxy lookup
  windows_backend/wfp.rs      tier 1: filter plan and WFP engine
  windows_backend/process.rs  tiers 2 and 3: launch, job objects, freeze
  windows_backend/environment.rs  tier 4: time zone, region, rollback
  windows_backend/events.rs       network and new-process notifications
  windows_backend/network.rs      what reveals a changed tunnel server
  windows_backend/package.rs      Store packages: install folder, manifest, activation
  windows_backend/listener.rs     which process serves the proxy port
  windows_backend/elevation.rs    restart as administrator, protected folder
  windows_backend/termination.rs  cleanup on Ctrl+C, logoff and shutdown
  windows_backend/autostart.rs    the task that starts Argus with Windows
  windows_backend/setup.rs        installs, updates and removes Argus
  windows_backend/update.rs       keeps a checked download where only administrators write
  windows_backend/instance.rs     a second start only shows the window of the first
  windows_backend/usage.rs        bytes per program, from the network events of Windows
  windows_backend/console.rs      copies of interpreters, commands, the system PATH
  windows_backend/console_pipe.rs the command in a terminal asks the running Argus
  windows_backend/pipe.rs         named pipes of the running Argus, and how clients trust them
  windows_backend/extension.rs    puts the browser extension into its folder
  windows_backend/browser_pipe.rs the browser extension asks the running Argus
  gui.rs                      window, tabs and the app's life cycle
  gui/controller.rs           owns the supervisor and the config file
  gui/head.rs                 the head of Argus: which eyes are open, and the light around it
  gui/splash.rs               the start, which follows the real state
  gui/desktop.rs, gui/canvas.rs   the user's own clock and the notice, drawn without egui
  gui/clock.rs                time, date and city of a region
  gui/traffic.rs              bytes and latency of the tunnel, kept for 31 days
  gui/traffic/programs.rs     the same bytes per program
  gui/autostart.rs            the switch for starting with Windows
  gui/setup.rs                the window for installing, updating and removing
  gui/updates.rs              the daily check for a newer version, and its installation
  gui/tips.rs                 cards that tell what Argus can do, and where
  gui/browser.rs              the state for the browser extension, and the rules it changes
  gui/fonts.rs                Geologica and Golos Text, built in
  gui/related.rs              the other executables of an app: services, workers, updaters
  gui/draft.rs                connection settings while they are being edited
  gui/views.rs, gui/views/    the pages: overview, apps, browsers, firewall, journal, settings
  gui/views/processes.rs      the tree of an app's processes, opened from the overview
  gui/views/browsers.rs       browsers with the extension, the rules for sites, how to install it
  gui/theme.rs                colors, fonts, controls, flags and app icons
  gui/firewall.rs             Windows Firewall model and the verdict per program
  gui/firewall/com.rs         reads and writes rules through COM, finds policy rules
  gui/firewall/engine.rs      the writing: planning, rollback, in-memory fake
  gui/firewall/explain.rs     one plain sentence per rule
  gui/firewall/form.rs        editor settings, new rules, hints about risks
  gui/firewall/preset.rs      ready-made sets of rules, and recognizing them
  gui/firewall/follow.rs      moves rules to the folder of a new version
  gui/firewall/groups.rs      rules grouped by program, verdicts, help text
  gui/views/firewall.rs, gui/views/firewall/   programs and their page, every rule, the editor
  gui/catalog.rs              installed programs and their icons
  gui/loader.rs               reads and writes the firewall, reads the catalog, in the background
  gui/tray.rs, gui/icon.rs    tray icon, its commands and the drawn status icon
  gui/menu.rs, gui/menu/      the window that is the menu of the tray icon on Windows
  main.rs, bin/argus-gui.rs   entry points
build.rs                      icon and version of the programs
extension/                    the browser extension, Manifest V3 for Chromium and Firefox
planned:
  linux_backend.rs            nftables, cgroup v2, rtnetlink
  macos_backend.rs            pf anchor, SCDynamicStore
```

## What each tier is for

**Tier 1 is the guarantee.** The filters are bound to the tunnel's LUID, so when
the tunnel disappears the kernel is already blocking; nothing has to react in
time. Tiers 2 and 3 stop an app from misbehaving while offline, and close the DNS
gap described below. They are not what prevents packet leaks.

Filters for each protected executable, with that app's own rules, at the ALE connect and accept layers for
IPv4 and IPv6, heaviest first:

1. Permit if the local interface is the tunnel (omitted while the app is offline).
2. Permit loopback (if `allow_loopback`).
3. Block, marked final so no other firewall rule can override it.

An executable that several apps use gets the strictest of their rules.

Updates are a single transaction, so there is no moment without rules.

A blocked TCP connection fails at once with "access denied". Blocked UDP is dropped
on the way out without an error, so an app only notices that no reply comes.

## Proxy mode

With `[proxy]` instead of `[tunnel]`, protected apps may connect only to the
proxy's address and port on this machine. WFP cannot see which program is at the
other end of a connection, so the proxy's identity is enforced on its side:

- Before any rule is applied, every process listening on the port must be the
  configured executable.
- An accept rule then lets only that executable answer on the port, so nothing can
  take it over while the proxy is down.

Differences from tunnel mode:

- **Direct DNS from protected apps is always blocked:** ports 53 and 853 are closed
  to them, even on loopback, where a local resolver could pass lookups on.
- **DNS can still leak through Windows.** If an app asks Windows to resolve a name
  instead of passing it to the proxy, the Windows DNS service sends the lookup over
  the normal network. Set the app to resolve through the proxy. `guard_dns = true`
  blocks such lookups, but also DNS for everything else except the proxy.
- `allow_loopback` is off by default. Some apps use loopback internally and may
  need it.
- SOCKS over UDP does not work if the proxy uses a separate port for it.

## Tier 4: exit detection and environment sync

1. Ask an echo service for the public address. In tunnel mode the socket is pinned
   to the tunnel adapter; in proxy mode host names are resolved by the proxy.
   Neither ever falls back to a direct connection.
2. Find the country and time zone, best source first: the database's own time zone,
   its coordinates (`tzf-rs`), the zone that a service reports, then the country
   alone. The first service only knows the country. For countries with several zones,
   such as the US, the next ones are asked as well, once per exit address. If none
   knows the zone, it is left unchanged, not guessed. The region is set in any case.
3. Save the original settings to `%LOCALAPPDATA%\argus\environment.toml`, then
   change the time zone and region.

**Rollback.** Both settings survive a reboot, and no handler runs after a forced
kill or a power cut. The saved file covers those cases: the next start restores from
it. Settings the user changed in the meantime are kept.

**Database.** None is bundled. GeoLite2 needs a MaxMind account and restricts
redistribution; DB-IP Lite requires attribution. Point `geo_sync.database` at a
file, or compile one in with the `embed-geo-db` feature.

**Zone table.** It comes from Windows' own CLDR data, corrected where that lagged
behind IANA. `cargo test --lib -- --ignored` compares all entries again. It needs a
Windows version that knows the newest zones, such as "British Columbia Standard
Time"; older ones report an error for those exits.

**Side effects.** The time zone is system-wide: calendars, logs and scheduled tasks
see it too. The region belongs to the user running the agent. Windows' "Set time
zone automatically" can override the sync, so switch it off. Language, keyboard
layouts and number formats are not changed.

## Supervisor

One thread makes all decisions. Others read `Arc<RwLock<AgentState>>` and send
commands through a `SupervisorHandle`: launch, pause, resume, reload, stop.

| State | Filters | Protected apps |
|---|---|---|
| Protected | tunnel or proxy permitted | running |
| Checking, also while the tunnel carries nothing | block only | frozen |
| Blocked: the exit was rejected or did not answer | block only | frozen |
| Tunnel lost | block only | frozen |
| Kill switch (`lock_mode`) | block only | running, without network |
| Failed: the filters could not be set | unknown | frozen |
| Paused | none | running unprotected |

Order matters:

- **Tunnel lost:** freeze first, then apply the block-only policy. That policy
  lifts the DNS guard so the tunnel client can resolve its server.
- **Tunnel back, or server changed:** freeze, check the exit against
  `[verification]`, sync the time zone and region, permit the path, then resume.
- **Launch:** only happens while apps may run. The process is created suspended, the
  path is looked up again, and then it is resumed. A Store app cannot be created
  suspended: Windows starts it itself through `IApplicationActivationManager`. So the
  path is checked first, and the filters, which are bound to the tunnel, are the
  protection in the instant after. The process that comes up is joined to a job
  object, which makes `on_agent_exit = "terminate"` work for it, and is killed if it
  is elevated or is a program the rules do not cover. If it cannot join the job (it
  may be in another one), the journal says that it will not close with Argus.
- **Reload:** settings are replaced in place. The filters change in one transaction,
  so there is no gap.
- **Start:** apply filters, then lift the blocks that an update left (see Updating),
  then restore the environment in case the last run crashed. The filters come first
  because they detect a second running agent, whose sync must not be undone.
- **Exit:** kill `terminate` apps, resume the others, remove the filters, restore
  the environment.

**Events are hints to look again.** `NotifyIpInterfaceChange`, `NotifyRouteChange2`
and `NotifyUnicastIpAddressChange` report network changes, and a job object port
reports new child processes. A look every 2 seconds covers missed events.

**The DNS guard must not outlive the tunnel.** It blocks DNS outside the tunnel for
all programs, the tunnel client included. Many clients keep their adapter while they look
for another server, so an adapter that is up proves nothing. The guard is therefore in
force only while the exit is verified: in `Protected` and `Locked`. If no service
answers twice in a row, or once after a network change, apps are frozen and the guard is
lifted until the tunnel works again. Without `[geo_sync]`, exit rules or
`[verification]` there are no checks, and a dead tunnel goes unnoticed as long as its
adapter exists.

While the guard is off, the names of the IP services may be looked up outside the
tunnel. The requests themselves never leave it.

**Server changes.** A tunnel client often keeps its adapter when it switches servers.
`path_revision` therefore also covers the tunnel's addresses and routes, and the
routes that clients add to reach their server outside the tunnel. In proxy mode it
covers the proxy's process. A switch that leaves no such trace, for example inside
a proxy client, is only noticed by the regular check: every `interval_secs`, or
every 60 seconds without `[verification]`. Until then apps keep running at the new
exit. Other network changes only bring the next check forward, at most every 10
seconds: Windows reports changes of every adapter, address and route, often every few
seconds, and holding the apps for each of them would stop them all the time.

**Child processes** with another executable get the same rules as soon as they are
seen. They are listed in the dashboard and can be added to `helpers`, which covers
them from the start. `AppState.processes` carries every process of an app as last
surveyed, with the process that started it when that one is in the list too: a parent
that has ended may have passed its number on, so only parents within the list count.
Clicking an app on the overview shows them as a tree. The rules match the executable everywhere, so if an app starts
`powershell.exe`, every PowerShell on the machine is confined until the agent quits.

`ExitLocation` implements `Display` as a status line, for example
`NL · 203.0.113.7 · Europe/Amsterdam`.

## Rules of one app

Each `[[app]]` can override the general rules: `lock_mode`, `allow_loopback` and
`on_agent_exit`. It can also accept only certain exits:

| `exit_rule` | The app may run at |
|---|---|
| `any` (default) | every exit of the tunnel |
| `ips` | the addresses in `allowed_ips` |
| `country` | any exit in `allowed_country` |

At another exit, `on_wrong_exit` decides: `freeze` suspends the app, `offline` lets
it run without a network. Other apps are not affected. A launch waits for the right
exit. These rules need the exit to be known, so an app with a rule stays held when
the echo service does not answer.

Some tunnels use several exit addresses on one server. A country rule suits them better
than saved addresses.

`[verification]` is different: it applies to all apps at once.

## Dashboard and tray

The window only displays the shared state and sends commands, so protection does not
depend on it. Closing it leaves the tray icon running. "Quit" runs the full exit
sequence above before the program ends. While protected apps run, the window first
names them and asks: without Argus they go online past the tunnel. Console programs in
an interpreter copy are named apart, because their persistent block keeps them offline
instead, and so are the apps that close with Argus. The list follows the apps, so
whoever closes them first sees it empty. A Windows shutdown or an update does not ask.
The same difference shows while protection is paused: a copy is "without network", not
"without protection", and a command typed meanwhile says that protection is off.

**Tray menu.** A right click opens a window drawn by Argus: status, exit and both times on
top, then switches for the protection, the kill switch, the clock and the notices, then the
protected apps. Like the clock it is a layered window, in a thread that lives as long as
the menu. A switch moves at once and goes back after two seconds if it had no effect. The
commands name the wanted state, so a fast second click cannot do the opposite. With a
screen reader running, the plain menu of Windows opens instead, with the same items.

**Saving.** A change is validated, written, then reloaded. `Config::save` edits the
existing file, so comments survive, and replaces it in one step. Rules such as the
kill switch apply at once; connection settings wait for "Save and apply". Switching
between tunnel and proxy resets `guard_dns` and `allow_loopback` to the defaults of
the new mode.

**Settings file.** The default folder is created so that only administrators can
write to it. A folder or file there that belongs to a normal user is refused, since
any program could have planted it. A file given as an argument is not checked.

**Former name.** The program was called `guard`. If Argus has no settings yet, it
takes over `%ProgramData%\guard\config.toml`, and also the saved time zone and region
of a `guard` that crashed. The packet filters keep their identifiers, so the two
programs refuse to run at the same time.

**Own region.** `[home]` names the country and time zone that Windows gets back when
protection is switched off. Without it, what Windows had before comes back.

**Languages.** The source holds the English texts, inside `t!("...")` or, with values,
`tf!("... {name}", name)`. `lang/ru.rs` maps each of them to Russian, so a switch takes
effect with the next picture and needs no restart. Word forms are one entry separated by
`|`: two in English, three in Russian. A test reads the source and fails if a text lacks its
translation, or if the two name different values. Config files, state files and the way
Argus recognizes its own firewall rules do not depend on the language; lines already in the
journal stay as they were written.

**On the desktop.** The clock and the notice are layered windows in a thread of their
own, so they work while the dashboard is hidden. The clock is above all programs, or
with `clock_on_top = false` directly above the desktop, and lets clicks through. From the
settings it can be dragged and resized; its place is kept as a share of the screen, so it
survives another resolution. Its letters are dark on a bright background: twice a second
it reads the pixels of its own rectangle, takes the average brightness and forgets them.
A window made while Windows still starts can end up among the usual ones although its
style says topmost, so twice a second the clock also checks that no visible usual window
lies above it and puts itself back. When that has not helped four times in a row, the
window is made anew. A
change has to be clear and to last for two looks, so a film does not make it flicker. The
notice appears when the country or time zone of a *verified* exit changes; a new address in
the same region is not announced. It waits while a program fills the screen. Both can
be switched off in `[desktop]`.

**Statistics.** The numbers are the counters of the tunnel adapter, so they include
programs that Argus does not protect. They are not available for a proxy. `traffic.txt`
next to the settings holds sums per half hour for 31 days and no addresses. Latency is
measured on the exit checks that run anyway, so it causes no traffic.

The same chart can be split by program. The bytes come from the events that Windows'
network stack writes for tracing (`Microsoft-Windows-Kernel-Network`), in a session that
needs administrator rights. Only transfers from or to an address of the tunnel count, and
only the program and the size are kept, in `traffic_programs.txt`: the paths of programs
and their sums per half hour. They leave out headers and retransmissions, so they add up
to a little less than the adapter's counters.

**Start with Windows.** The switch registers a task that starts `Argus.exe --hidden` at
logon with the highest privileges. Whoever can replace the program of such a task becomes
administrator, so it runs a copy in `Program Files\Argus`, not the file that was opened.
The copy is not updated by itself; the settings say when it differs.

**Installing.** `Argus.exe` is its own installer. Started from anywhere but
`Program Files\Argus`, it offers to install or update, with the version read from the file
that is there. After the user agreed, it starts itself again with administrator rights and
the choices as arguments. The new file is copied next to the old one first, and only then
is the running Argus closed, to keep the time without protection short. It is closed with
the message of a Windows shutdown, which makes it resume the programs and restore the time
zone; a process that does not answer is not killed, as that would leave programs frozen.
Removing does the same, and then deletes the task, the shortcut, the entry in the list of
apps and the program. A running program cannot delete its own file, so a hidden `cmd.exe`
waits for its end.

**Updating.** Unless `desktop.check_updates` is off, the dashboard asks GitHub for the
latest release 20 seconds after the start and then every three hours, an hour after a failure.
Only a release with a plain `x.y.z` tag that is newer than the running program is offered.
“Update” works only in the installed copy with administrator rights: it downloads
`Argus.exe` and `Argus.exe.sha256`, compares the file with that sum, its size and the
digest that GitHub reports, and saves it to `%ProgramData%\argus\update`, which only
administrators can change, so no program of the user can swap it before it runs. A file
whose version resource differs from the tag is refused. Right before the download is
started, Argus adds blocks for every executable of its filters to its persistent
sublayer: not persistent themselves, under a provider of their own, with the lowest
weight, so they change nothing while it runs. When it closes, they keep the apps offline,
and the new version removes them as soon as its own filters are in force. If the new
version never starts, they last until Argus starts again or Windows restarts, and
removing Argus deletes them; if the download cannot be started, they go at once. The
download is started with `--install --now`, and installs itself as above; afterwards it
deletes itself the same way.
The attestation of the release is not verified: the sum only proves that the file arrived
as it was published. The download is read in pieces of 64 KiB; the dashboard samples the
count of bytes and shows the average speed of the last three seconds and the time left.

**Finding the tunnel.** With `auto = true`, the adapter is recognized by the start of its
name or of the description of its driver (`KNOWN_TUNNELS` in `config.rs`). Hardware is never
chosen. If several are active, the first in the order of that list wins; two equally good
ones are an error, as with a prefix. So with `auto`, a second tunnel can take over when the
first one is gone. Whoever wants only one gives its name.

**Cards.** Cards tell what Argus can do, and where. They open at the first start and from
the settings. Each topic names the version that last changed it (`Topic::changed` in
`gui/tips.rs`); after an update, only the topics newer than the version seen open, marked
as new. A version seen before `ALL_CHANGED` opens all of them. Which version was seen is
kept in `%LOCALAPPDATA%\argus\tips.txt`.

**One instance.** A second start only
brings up the window of the first one. The event used for that has to belong to
administrators, so a normal program cannot keep Argus from starting.

**Countries.** Windows has no flags in its fonts, so they come from `assets/flags.png`.
The country of a saved address is stored with it. For an address typed by hand it is
known only with a location database, or once that address has been the exit.

**Catalog.** "Add app" lists the programs of the Start menu. Parts of Windows and
uninstallers are left out. Store apps are listed too, from the same folder. The
program of each comes from the `Executable` of its `Application` in the package's
`AppxManifest.xml`, read with `IAppxFactory`. Apps without a program of their own
(hosted web apps, parts of Windows in `SystemApps`) and framework packages are left
out. An app in the list is recognised by its AUMID.

**Store apps.** Such an app is saved with `package = "PackageFamilyName!AppId"`, and
`path` is its main program. Its folder, `WindowsApps\Name_1.2.3.0_x64__id\`, changes
with every update, so every look of the supervisor asks Windows for the family's
current version (`GetPackagesByPackageFamily`). Only when the full name changes, the
folder is scanned for `.exe` files, `path` moves into the new folder, and the old
version's programs stay covered until they are deleted or Argus restarts. All
executables of the current version get the app's rules, which is deliberate: the
whole app folder is the app. They are computed, never written to `config.toml`, and
two configurations that differ only in them are equal.

**Windows Firewall.** The page is made for people who know nothing of networks: it lists
programs, not rules, and says for each what it may do, in one of a few answers
(`gui/firewall/access.rs`, `Verdict`): goes online, only through the tunnel, only the
local network, internet blocked, or no permission where Windows wants a rule for every
program. Tabs show the protected apps, the programs without internet, or all of them. A
block "Needs attention" appears only for a protected app that Windows keeps offline, or
that has no second lock. The page of a program offers four choices (`Allowance`): no
limits, only through the tunnel, only the local network, block the internet. They are
the presets of Argus, plus switching off the blocks of others (never deleting them) and,
for "no limits", a switch for incoming connections. A fifth choice, "set up by hand",
embeds the custom part of the editor (directions, adapters, ports, addresses, networks)
with the rules it will make. The other programs of the app (updater, service, helpers,
from `gui/related.rs`) are counted under the choices; a click lists them with their
answers, and the ticked ones get the same choice, the others stay as they are. The tunnel
client and Argus itself get "no limits" only. Each change can be taken back from the
notice that follows it: `undo` inverts the changes against the rules as Windows keeps
them afterwards.

**Warnings.** Low on the left of the overview (`gui/views/weak.rs`), a block lists what
leaves a gap in the protection, serious ones first (red), each tagged with where it comes
from and with a button to the place that deals with it:
- tunnel: DNS that is not kept in the tunnel; a tunnel adapter that Windows takes for an
  ordinary network, so no second lock is possible;
- firewall: a rule that cuts off the tunnel client, Argus or every program (it opens that
  rule); Windows Firewall off for the current network; a protected app that Windows keeps
  offline (it opens its page); protected apps without a second lock; rules for an old
  version of a program;
- apps: a console program running past Argus in a terminal opened before it was added;
- Argus: no start with Windows; a time zone that does not follow the exit.

Each warning can be closed, or all at once. A closed one stays closed while Argus runs,
unless it changes (another app without a second lock, for example). The list is worked
out every few seconds and the block is not shown when nothing is wrong.

Rules of Windows itself (`@` resource groups, not of the tunnel client or a policy) and
those of programs that are gone are left out and counted at the bottom, with a button that
removes the latter. "All rules, for experts" opens the list of every rule: grouped by
program, one sentence each, arrows for outgoing and incoming rules (green: they allow,
red: they block, orange: both), and the editor. Argus cannot override a block there, and where outgoing traffic is
blocked by default an app also needs an allow rule. The page of each app says whether
it has one. That answer covers rules for programs, ports, addresses and adapters; rules
for services, Store apps or single users are listed but not counted.

The page of an app also offers the preset "Only through the tunnel" as a second lock:
Windows keeps it by itself, so the app stays off cable and Wi-Fi while Argus is closed,
updating or not yet started. It is not offered for a copy (offline without Argus anyway),
when the tunnel adapter looks physical (the rule would cut the tunnel), or while the
firewall is off for the current network. An app just added from the catalog or by its
file gets a notice that says so. Under its title the firewall page has one line of state:
whether the firewall is on for the network of now, and, when outgoing connections need a
rule, that programs without one stay offline. Each rule tells who most likely made it: Windows (`@` resource
groups), the tunnel client, Argus, a group policy, a Store app, the prompt of Windows
that lets a program on the network (inbound allow, no group), or an installer.

The page also edits, and only on an explicit click. Writing needs administrator rights;
without them the editor is read-only and offers the restart. All COM work runs on the
loader's background thread, and the list is read again after every write. New rules get
the group "Argus". The writing sits behind small traits, so the planning is tested
against an in-memory fake. A rule is deleted by renaming the enumerated rule to a unique
GUID and removing that name, because `Remove` deletes by name and rules share names. A
rule is found again by comparing every field of the snapshot; if anything differs, the
write is refused. An edit that fails half way is rolled back. Rules of the kill switch
(`IncyKillSwitch*`) and group-policy rules are never changed. Windows and service rules
can only be switched on or off, after a confirmation. Rules that would block the tunnel
client or all programs get a warning, and rules that block everything cannot be created.
Where the tunnel client's kill switch keeps programs in the tunnel, an allow rule for a
program that Argus does not protect gets a warning too: it opens a way past the tunnel. The
preview example keeps its writes in memory and never touches the real firewall.

**Presets.** A block beats an allow in Windows Firewall, so a preset is made of blocks for
everything that is not wanted. "Only through the tunnel" blocks `Lan` and `Wireless` for
all addresses but 127.0.0.0/8 and leaves the tunnel alone because Windows does not count a
virtual adapter as either. If the tunnel adapter does claim to be Ethernet or Wi-Fi, the
editor says so. A preset adds allow rules only where Windows blocks outgoing traffic by
default and no tunnel kill switch relies on that. Presets are recognized by what the rules
do, not by their names. These rules are a second layer: what protects the apps of Argus
are the packet filters of tier 1.

**Other executables of an app.** The editor lists the programs in the folder of the app,
with services and workers first, and gives the rules to all that are ticked.

**Rules follow updates.** A rule names one full path. Store packages, Squirrel apps and
browsers get a new folder with every version, and the old rule silently stops working.
`[[firewall]]` remembers the package or folder and the relative paths. Argus looks every 5
seconds whether the newest version has changed, and before it starts or resumes an app.
While a process of the old version runs, or a browser still has the old version on disk,
the rule is copied and the old one removed later. Rules of Argus are always followed,
others only after a click, and never those of a tunnel client or a policy.

**Working on the looks.** `cargo run --features gui --example gui_preview -- <config>`
opens the dashboard without enforcing anything. With `ARGUS_SHOTS` set to a folder, F12
saves what egui drew as a PNG there, which works even when other windows cover it.

**Other systems.** The window itself is cross-platform. On Linux the tray needs GTK
and its event loop, which is not set up yet.

## Where the requirements conflict with "zero-leak"

**Agent crash on Windows.** A dynamic WFP session removes the rules when the agent
dies, as required. Running apps then have normal network access, which is a leak.
Frozen apps stay frozen, since nothing is left to resume them.
- `on_agent_exit = "terminate"` closes the gap for apps the agent launched: the
  kernel kills them along with the agent. The default is `"release"`, as specified.
- Covering apps started elsewhere needs persistent block filters, which survive a
  crash but require a recovery path if the agent never returns.

**DNS.** The Windows DNS service sends lookups on behalf of apps, so per-app
filters never see them. `guard_dns` blocks ports 53 and 853 outside the tunnel for
*all* programs while the tunnel works. It does not cover DNS over HTTPS by the OS
resolver (off by default), LLMNR or mDNS.

**Process monitoring is not pre-launch.** ETW, WMI and the Linux proc connector
report a process after it has started. On Windows this causes no leak, because the
filters match the path before the app ever runs.

## Browser extension

The extension in `extension/` opens a site only at the exits its rule allows. The
rules are `[[site]]` in `config.toml`: a domain, whether its subdomains count,
`allowed_ips` and `allowed_countries`. Either is enough. The country is the one Argus has
confirmed for the current exit, not the one saved with an address. The exit comes from Argus, so the browser must go through the same
tunnel or proxy; see "Which browser asks" below.

**The link.** A browser starts Argus.exe as a native messaging host: Chromium passes the
extension's origin, Firefox the manifest and the extension's id, and
`run_if_browser_host` recognizes either before the dashboard starts. That copy runs
without administrator rights and only passes messages, in the browser's framing, to the
pipe `\\.\pipe\argus-browser` of the running Argus and back. The pipe works like the
one of console programs (`windows_backend/pipe.rs`): it belongs to the administrators,
the host checks that, and Argus answers only Argus.exe itself, run by the user of the
desktop.

**Where the extension is.** Its files are built into Argus.exe (`browser/extension.rs`).
Setup and every start with administrator rights write them to
`%ProgramFiles%\Argus\extension`, or to `%ProgramData%\argus\extension` if Argus is not
installed (`windows_backend/extension.rs`). The browser loads that folder unpacked, so only
administrators may change it. The manifest gets the version of Argus, since browsers keep a
background script until the version of its extension changes. Removing Argus removes both.

**Registration.** Browsers start the file that a manifest names, and find the manifest
through a key in the registry. Argus answers only its own file, so whichever Argus
starts its dashboard with administrator rights makes the browsers start that one
(`windows_backend/browser_host.rs`; what to write is decided in `browser/host.rs`). It
corrects keys and manifests that name something else and writes nothing if all is right.

- The keys are in the part of the registry of the desktop's user, by SID: Argus may have
  its rights from another account. Not in `HKEY_LOCAL_MACHINE`: Edge and Firefox look
  at the user's keys first, so a stale one there would win.
- The manifests are in `%ProgramData%\argus\browser`, which everyone can read and only
  administrators can change.
- It runs on a thread of its own. If it fails, the journal says why, and the protection
  goes on.
- Removing Argus takes back the keys that name a manifest of Argus, from everyone who is
  signed in, and the manifests.

A browser keeps a host running as long as the extension wants it, also after another
Argus was installed. Such a host is refused: Argus corrects the registration, puts that
into the journal once, and the host passes the reason on and ends, so that the browser
starts the registered file next. The extension waits 5 seconds before that, and up to a
minute if it is refused again. For the same reason an update or a removal of Argus first
ends the hosts that run from the installed file, because Windows does not let go of a
running one; they have nothing to restore.

**What crosses it.** The host sends `watch` and gets a `Snapshot` on every change, and
the same one again every 10 seconds so that a gone host is noticed: the status, the
route, the exit, whether the exit is checked and in use (only in `Protected` and
`Locked`) and when it was last confirmed, the rules, the exits a rule may offer, the
browser, and the language Argus shows, which the extension speaks too. The exits offered
are the current one, those in the rules of apps and sites, and up to eight others that
were in use since Argus started, with the time each went out of use. A request can add,
change or delete a rule, or put into the journal that a rule was switched off in one
browser. The dashboard saves a change like any other; it publishes the snapshot on every
turn, also while its window is hidden. The pipe needs administrator rights, so without
them, and in previews, there is none.

**Who may change a rule.** Any program of the user can start the host and ask in the name
of the extension, so by itself a request may only close more. `browser/change.rs`
compares all rules before and after: for every domain that a rule names, and for the
names below it, whether the host could open at an exit at which it stays closed now. That
covers a new exit or country, subdomains left out, a rule moved to another domain or deleted, and a
rule below another one. An address in place of a country closes more only if Argus itself
has found the address to be in that country; what the extension or the settings say about
it does not count. If nothing opens, the change is saved at once. Otherwise the
window of Argus comes up and asks: it names the site, the rule now and afterwards, and
the browser. That window runs with administrator rights, so programs of the user cannot
click in it. A closed window, no answer in 2 minutes, or rules that changed meanwhile
count as no. There is one question at a time, and after a refusal none for 5 seconds,
twice as long after every further refusal in a row, up to 10 minutes. While the user is
asked, the host tells the extension so, and the extension waits longer than Argus does
(150 seconds). What was asked is kept in its storage, since the popup closes as soon as
the user turns to Argus.

**The page “Browsers”.** It lists the installed browsers that Argus registers itself with,
and any other whose extension listens. A browser counts as connected while a host of it
holds a `watch` on the pipe. The rules can be added, changed and deleted there without a
question, since only the user can click in that window. A new rule starts with the current
exit; without a known one it allows nothing, so the site stays closed.

**Which browser asks.** The exit of Argus is the browser's only if the browser goes
through the tunnel too. For each connection Argus walks up from the host to the first
process that is not `cmd.exe` (Chromium starts hosts through it, Firefox directly) and
says in the snapshot whether that executable is one of the protected apps. If it is not,
the popup and the page of a closed site warn that the browser may go past the tunnel.
Sites still open at a fitting exit: with a tunnel for the whole system the browser goes
through it without being a protected app, and Argus cannot tell that case apart.

**In the browser.** `declarativeNetRequest` closes a site: its pages are redirected to
`blocked.html` with the address after `#`, and everything else is blocked. The rules
are dynamic, so they outlast a restart of the browser; until the host answers again,
the background counts Argus as unreachable and the sites as closed. A site is closed at
a wrong exit, while the exit is not known, and while Argus cannot be reached. If
Argus cannot read its settings, it says so instead of sending no rules, and the rules
heard before go on closing. That is also what an older Argus comes to that does not know
a key such as `allowed_countries`: it refuses the settings as a whole. An older extension
sees a rule without a fitting address and closes the site. The most
specific rule decides, so a site that may open gets an `allow` rule of a higher priority
if a wider rule closes the domain above it. Tabs that
are already open on it are moved to the same page. Switching a rule off in one browser,
or the whole extension, is kept in that browser's storage.

**Settings of the browser.** In Chromium a rule can also set the cookies of its site and
block its location, through `contentSettings`, an optional permission asked for at the first use. Argus knows
nothing of it: it is a preference of one browser and opens no exit, so it stays in the
extension's storage under the rule's domain. The browser can clear only everything an
extension has set at once. So the background remembers what it has set, only adds and
overwrites as long as nothing goes, and otherwise clears and sets the rest again. After a
start of the browser everything is set anew. A setting is dropped together with its rule,
which the background sees by comparing the last two lists from Argus.

**Notices.** `standing` in `common.js` sums up how the sites with rules stand, and
`noticeFor` compares that with what the user heard last, which is kept in
`storage.session`: empty after a start of the browser, so that the first state is only
noted. Being checked is a passage and never told. The background waits until a state has
lasted, longer after recent notices. A page can read whatever an extension writes into it,
so notices that name an exit or another site are those of the browser; `pageNotice`
decides which may be shown in a page, and leaves the exit out.

## Console programs

A program of the terminal reaches its executable through wrappers, and often that
executable is an interpreter shared with every other script. Three parts deal with it.

**Resolving** (`console.rs`, no OS calls). The command is looked up in `PATH` with
`PATHEXT`, as a terminal does, passing over Argus's own folder of commands. Batch files
are read for the line with `%*`; every value a `SET` gives a variable is a candidate, in
the order of the file, and the first command whose program exists wins. That covers the
shims of npm (old and new), pnpm and npm itself. Scoop's `.shim` files name their target.
Launchers of pip and uv are executables with a zip archive appended and the path of
Python before it; Python then runs the launcher itself as its script. A `python.exe` of a
virtual environment leads to the base Python through `pyvenv.cfg`, and the environment is
kept. A command that leads to a bare interpreter is refused, and so are Store aliases,
Volta and interpreters that cannot be copied yet.

**Finding them** (`Search::discover`). For the list in the form, every folder of `PATH` is
read once, except the folders of Windows and Argus's own; of the files of one command the
one with the earliest extension in `PATHEXT` wins, as in a terminal, and each command
counts once. A file is kept if it leads to an interpreter, or to a program under the
user's profile. To stay quick, an executable is opened only if it is smaller than 8 MiB
and its last 64 KiB hold the marks of an appended archive; others cannot be launchers.

**Copies** (`windows_backend/console.rs`). Node.js, Bun and Deno are single files and are
copied as they are. Python is copied with the DLLs of its folder into
`console\<command>\Scripts\`, with a `pyvenv.cfg` one level up whose `home` is the original
folder, so the standard library is found there. A virtual environment's packages are added
with a `.pth` file. Copies are compared byte for byte at every start and every change of
settings and renewed when the original changed; a copy in use is moved aside first.
`ProtectedApp.path` is the copy and `args` starts with the script, so every existing rule,
the freezing and the launch work as for any program.

A copy must never be usable without Argus. WFP keeps **persistent** blocks for the
copies, weight 1, in a persistent sublayer that the running agent also puts its own
filters into. Within a sublayer the heaviest match decides, so the agent's permits (12
to 15) override the block while it runs, and nothing in another sublayer can, because the
block clears the action right. The dynamic provider remains, and still tells whether
another agent is running.

**Commands** (`windows_backend/console_pipe.rs`). `%ProgramData%\argus\bin\<command>.exe`,
first in the PATH of the system and writable only by administrators, are hard links to a copy of the running `Argus.exe` whose PE header says "console", so a
terminal waits for it and shares its console. Started from that folder, `main` does
nothing but this: refuse administrator rights, connect to `\\.\pipe\argus-console`, check
that administrators own the pipe, and send its arguments as typed, its folder, its
environment and its standard handles, made inheritable. Argus checks the client process
(its executable is in the folder, it is not elevated, it is the user of the desktop),
waits until it is safe like any launch, and then asks the command to create the program
suspended (`Reply::Create`). A new process gets the console of the process that creates
it, whatever parent it is given, and Argus has none: created by Argus, a console program
would get a console window of its own, write there and close it at its end, and the
terminal would show nothing. Argus checks what the command created (a child of the
command, the expected executable, a thread of that process), puts it in its job and
resumes it. A handle to it, duplicated into the command, lets the command wait and pass
on the exit code, which it also sends back for the journal. Before the program runs, the
command says in one line on stderr that Argus protects it, unless stderr is a file or a
pipe, and the dashboard counts the start for a notice. Ctrl+C ends the command
while it waits and goes to the program once it runs.

“Start” in the dashboard does not create a console program directly: in a console of its
own, the window would close with the program and take its output, an error included.
`open_terminal` starts `cmd.exe /k <command>` instead, as the user of the desktop and in
the user's profile folder, and the command goes the way above. When the command is alone in
its console, as when started from Run, it waits for Enter after an error or an exit code
other than 0.

The journal keeps one line per entry; details follow after a line break and show when
the entry is clicked. The window library is built without a clipboard, so
`gui/clipboard.rs` puts what egui copies on the clipboard of Windows at the end of each
frame and turns Ctrl+V into a paste.

Console programs seldom carry an icon, and Windows gives all of those the same plain one.
`gui/catalog.rs` takes the icon of the program only when the file has one (an
`RT_GROUP_ICON` resource), never that of an interpreter. Otherwise it looks for `icon.ico`,
`logo.png` and the like in the folder of the program, or of the script up to the root of
its package (`package.json`, `pyproject.toml`); folders above a package are not searched,
since they belong to other things. Without a picture the dashboard draws the sign of a
terminal.

The job of such a program reports new processes under a key of its own. The event thread
suspends each one at once; the supervisor resumes it after its next survey, filters and
freezing, and only if it was in that survey. Suspension counts nest, so a process that had
to be frozen stays frozen.

## Known limits

- **Filters match the executable path.** A copied executable is not covered. Apps
  that update into a new `app-x.y.z` folder next to `Update.exe`, such as Discord, are
  followed automatically, and so are Store apps added from the catalog. A Store app
  added by choosing its file is an ordinary path, and is lost at the next update.
- **Store apps** have a `WindowsApps` folder that cannot be listed, but whose package
  folders can be read. A folder with more than 512 programs, or deeper than 8 levels,
  is covered only in part. Processes of a package that are not in its folder, such as
  a system broker, are covered as soon as they are seen, like any child process. The
  working directory is ignored when launching them. An uninstalled app leaves its
  entry pointing at a missing file. Like any missing file, it gets no filter, and the
  page of the app says so; the other apps stay protected.
- **Child processes with a different executable** have network access for the moment
  until the supervisor has seen them, unless listed in `helpers`. If the app was
  started outside `argus`, that can take until the next look, up to 2 seconds.
- **The command is the same for every user.** Its folder is first in the PATH of the
  system, because Windows puts that before the user's, where programs installed for all
  users would otherwise win. Other users, services and scheduled tasks reach Argus too,
  and it refuses them.
- **The original interpreter** of a console program is not protected. Running
  `node path\to\cli.js` yourself bypasses the copy and its rules, and so does the
  command in a terminal that was open before the program was added, since its PATH is
  the old one. Every 10 seconds Argus looks for processes of the original interpreter
  whose command line names the script of a console program: the page of the app, its
  status and a notice then say that it runs without protection.
- **Delegated traffic** is not covered: an app can ask another program (BITS, the
  default browser, a local proxy) to connect for it.
- **`config.toml` needs an administrator-only location.** If normal programs can
  write to it, they can switch protection off. The dashboard's default is safe; with
  your own path it is up to you.
- **Rules follow updates only while Argus runs.** An executable that is new in an update
  has no rule until it is ticked in the editor.
- **The task for autostart** belongs to the account that switched it on. If the rights
  came from another administrator's password, Argus starts when *that* user signs in.
- Administrators and kernel drivers can remove any of this.

## Other platforms

**Linux.** Place apps in a dedicated cgroup and match it in an nftables output
chain with `socket cgroupv2` and `oifname`. Children inherit the cgroup, which
avoids the path problem above. nftables rules survive an agent crash, so Linux
fails closed. `POSIX_SPAWN_START_SUSPENDED` does not exist here: have the child
enter the cgroup and stop itself before `exec`. `fanotify` with
`FAN_OPEN_EXEC_PERM` can hold back executions started elsewhere; the proc
connector cannot. For tier 4, call `SetTimezone` on `org.freedesktop.timedate1` and
start apps with matching `TZ`, `LANG` and `LC_ALL`. The locale must be installed, or
programs fall back to `C`.

**macOS.** pf cannot match applications, only users and groups, and only for TCP
and UDP. The launcher can run apps under a dedicated group and block that group
outside `utun`, but apps started from Finder are not covered. True per-app
filtering needs a Network Extension, and blocking launches needs Endpoint
Security. Apple must approve the Endpoint Security entitlement, and both need a
signed app. For tier 4, use `systemsetup -settimezone`, which needs root, and the
same variables; `CFTimeZone` only affects the calling process.

## Tests

`cargo test` needs no special rights. The packet filter tests install real rules,
so they are ignored by default and need an elevated terminal:

```powershell
cargo test --test windows_firewall -- --ignored --test-threads=1
```

This one runs the whole agent on a connected tunnel, also from an elevated terminal.
A test app keeps trying to bypass the tunnel through launch, kill switch, tunnel
loss, a wrong exit address, pause and exit. "Tunnel loss" points the agent at a missing adapter, so the tunnel
is left alone:

```powershell
$env:ARGUS_TUNNEL = 'wg0'; $env:ARGUS_ROUTER = '192.168.1.1'
cargo test --test windows_end_to_end -- --ignored --nocapture
```

It cannot check `guard_dns` if the tunnel client blocks direct DNS itself, and then says
so. The packet filter tests cover that rule.

This one changes the real time zone and region for a moment. It needs no elevation:

```powershell
cargo test --test windows_environment -- --ignored
```
