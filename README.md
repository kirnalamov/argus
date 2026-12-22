# Argus

![Argus. Apps go online only through the internal network](docs/images/logo.png)

Argus is a kill switch for single programs on Windows. The programs you choose reach the
internet only through your internal network or a local proxy, and all others work as
usual. If the tunnel drops, the chosen programs lose the network in the same second and
freeze until it is back.

Argus does not create a network itself: it works with the one you are already connected
to. It is named after the giant with a hundred eyes from Greek myth, who never closed all
of them at once.

> Argus does not provide access to any network, contains no servers and is not meant for
> getting around blocks. Its job is to restrict programs: to keep them off the internet
> when the connection they need is missing.

Everything happens on your computer: no account, no servers of our own and no telemetry.
Argus contacts the outside for two things only: it asks, through the tunnel or proxy, what
your external address is at the moment, and every three hours it asks GitHub whether there is a
newer version. Both can be switched off.

![Overview: protection is on, country of the exit, traffic and journal](docs/images/overview.png)

## What it does

- **A kill switch for each program.** The rules sit in the Windows kernel (WFP) and are
  tied to the adapter of the internal network. Once the adapter is gone, there is no way
  out, and nothing has to react first.
- **Freezing.** While there is no protection, a program is paused and loses nothing.
- **Allowed exits.** A program can be limited to certain IP addresses or to a country.
- **Console programs**, such as `gemini`, `claude`, `aider` or `npm`: you add the command,
  and typing it in a terminal starts the program under protection, in the same window.
  Each one can have rules of its own, even when they all run on Node.js or Python.
- **Sites in the browser.** An extension for Chrome, Edge, Brave and Firefox opens chosen
  sites only at the exits you allow, and closes them at any other. The rules are on the
  page “Browsers”. It needs Argus newer than 0.3.3; see
  [how to install and use it](extension/README.md#install).
- **Time zone and region** of Windows follow the country of the exit, and come back when
  you switch protection off.
- **Windows Firewall in plain words.** What each program is allowed to do, ready-made
  presets (“Only through the tunnel”, “Only websites”, “Only the local network”, “Block
  completely”) and a search for the helper `.exe` files of the same app.
- **Rules keep up with updates.** Apps from the Microsoft Store, browsers and programs
  with folders like `app-1.2.3` have a new path after every update. Argus moves the rules
  there by itself and says so in the journal.
- **The processes of each app.** Click an app on the main page to see what it has started
  and what those started in turn, each running or frozen. The same rules cover all of them.
- **A traffic chart**: the whole tunnel together or app by app, for an hour, a day or
  30 days.
- **A clock and notifications** above all windows: your real time, at the place and in the
  size you like. On a bright background, the digits turn dark by themselves.
- **A menu in the tray** with the status, the country of the exit and switches for the
  protection, the network of the apps, the clock and the notifications.
- **English and Russian.** The language follows Windows and can be changed in the
  settings at any time.

## What it looks like

The addresses, the tunnel and the traffic in these pictures are made up.

**Apps.** Each program has its own rules: any exit, saved IP addresses or a country.

![The page of an app with a list of saved IP addresses](docs/images/apps.png)

**Firewall.** Presets for all `.exe` files of an app at once.

![The editor for firewall rules with its presets](docs/images/firewall.png)

<details>
<summary>More pictures: traffic by app, and the settings</summary>

![Traffic chart by app](docs/images/usage.png)

![Settings: usual region and the clock on the screen](docs/images/settings.png)

</details>

## Installation

You need 64-bit Windows 10 or 11 and administrator rights.

1. Download `Argus.exe` from the
   [Releases](https://github.com/kirnalamov/argus/releases) page. It is a single file and
   its own installer.
2. Start it and press “Install”. Argus goes to `C:\Program Files\Argus` and into the Start
   menu. “Run without installing” leaves the file where it is.
3. Press “Restart as administrator” if Argus asks for it. Cards then tell what it
   can do, and where.
4. In the settings, Argus finds the adapter of your internal network by itself. If it does
   not know yours, switch the automatic choice off and pick it, or choose a proxy. Save.
5. On the “Apps” page, add the programs to protect.

`Argus.exe` is not signed, so SmartScreen may warn about an unknown publisher. To check
that the file arrived intact, compare it with the sum in `Argus.exe.sha256`:

```powershell
Get-FileHash .\Argus.exe -Algorithm SHA256
```

From version 0.2.1 on, each release also carries an attestation: GitHub Actions signs
that this very file was built in this repository, from the tagged commit. A file that
was changed or built elsewhere fails the check. It needs the
[GitHub CLI](https://cli.github.com):

```powershell
gh attestation verify .\Argus.exe --repo kirnalamov/argus
```

The attestation says where the file comes from, not that the code is safe, and Windows
does not read it: SmartScreen warns all the same.

### Updating

When a new version is out, the main page says so, with a link to what is new and an
“Update” button. Argus downloads `Argus.exe` and `Argus.exe.sha256` from the release,
checks the sum and lets the new file install itself, as if you had started it: it closes
the running Argus, replaces it and starts it again. There is no protection for those few
seconds. Settings and rules stay. If the sum does not match, nothing is changed and the
error is shown. While it downloads, a bar shows how much has arrived, the speed and the
time left.

After an update, the cards of what is new in that version open once by themselves, marked
“New in Argus <version>”. All cards can be opened again in the settings.

The button is there only in the installed copy with administrator rights; elsewhere a
“Download” button opens the page of the release. You can always update by hand: download
the new `Argus.exe`, start it and press “Update”. The version you have is on the start
screen and in the settings.

**The check.** At the start and then every three hours, Argus asks
`https://api.github.com/repos/kirnalamov/argus/releases/latest`. The request carries only
what HTTP needs, with the User-Agent `Argus/<version>`: no identifier, no settings, no
language. GitHub sees your address and the version, as with any download. If the check
fails, it tries again an hour later. Switch it off in the settings under “Updates”, or with
`check_updates = false` in `[desktop]`.

**What the sum does and does not prove.** It catches a file that was damaged or cut short
on the way. Argus also compares the file with the sum that GitHub computed on upload, when
GitHub reports one, takes files only of this repository and only over HTTPS, refuses a
file whose own version differs from the release, and keeps the download in a folder that
only administrators can change (`%ProgramData%\argus\update`) until it has installed
itself. But the sum comes from the same release as the file: whoever could replace the
file there could replace the sum as well. Argus does not verify the attestation (Sigstore)
yet, so the update does not prove that the file was built by this repository's workflow.
For that, check the file yourself with `gh attestation verify`, as shown above, and update
by hand.

### Removing

Windows settings → Apps → Installed apps → Argus → Uninstall. Argus first resumes the
programs and gives Windows its time zone and region back. The settings and the firewall
rules you made in Argus stay, unless you switch on their removal in the same window. The
commands of console programs, their entry in PATH and the rule that keeps their copies
offline are always removed; the copies themselves go with the settings.

### Starting with Windows

The switch is in the installer, and in the settings under “Startup”. Argus creates a task
in the Task Scheduler and starts when you sign in, without a window and without asking for
rights. The task starts the copy in `C:\Program Files\Argus`, which ordinary programs
cannot replace to gain administrator rights that way.

### Console programs

“Add an app” → “Console program…”, then choose the command from the list of console
programs that Argus found in PATH, or type it as you would in a terminal and press
“Find”. The list shows the programs for Node.js and Python and those installed in your
own folders; programs of Windows itself are left out. Argus follows the command through
the wrappers of npm, pnpm, pip, pipx, uv and Scoop to the program that really runs, and
shows the way.

- A program of its own, such as `claude.exe`, is protected by its path, like any other.
- A program for **Node.js, Bun, Deno or Python** runs in an interpreter that other scripts
  share. Argus gives it a copy of the interpreter of its own in
  `%ProgramData%\argus\console\<command>`, so its rules touch nothing else. That copy has
  no network at all while Argus is not running; this rule stays in Windows until Argus is
  removed. When the interpreter is updated, Argus renews the copy.
- With “Start it with the command in a terminal”, Argus puts
  `%ProgramData%\argus\bin` first in the PATH of the system, so that no copy of the
  program installed for all users, such as `npm` from the Node.js installer, comes before
  it. Only administrators can change that folder. The command there asks the running Argus to
  start the program, as a child of the terminal, with its arguments, folder and environment,
  and returns its exit code. While Argus is not running, the command says so and fails.
  Terminals that were open before need to be opened again. A terminal with administrator
  rights is refused.
- The PATH of the system is the same for everyone. Other users of the computer, services
  and scheduled tasks that run the command reach Argus too and are refused; they can
  still start the program by its full path.
- New processes that a console program starts wait from their first moment until Argus has
  put its rules on them.

`argus resolve <command>` in the console version shows the same way without adding anything,
and `argus commands` prints the list of console programs found in PATH.

Not covered: starting the original interpreter yourself, as in `node path\to\cli.js`;
aliases of Microsoft Store apps; programs installed through Volta; interpreters other than
those above, such as Java or Ruby.

### Where things are kept

| What | Where |
|---|---|
| Settings | `%ProgramData%\argus\config.toml` |
| Traffic totals of 31 days | `traffic.txt` and `traffic_programs.txt` next to it |
| Former time zone and region | `%LOCALAPPDATA%\argus\environment.toml` |
| The installed program | `C:\Program Files\Argus\Argus.exe` |
| A downloaded update, until it has installed itself | `%ProgramData%\argus\update\Argus.exe` |
| Copies of interpreters for console programs | `%ProgramData%\argus\console\` |
| Commands of console programs | `%ProgramData%\argus\bin\`, first in the PATH of the system |

The traffic files hold no addresses or websites: only the amount for every half hour, and
in the second one the paths of the programs. Counting by app works while Argus runs with
administrator rights.

All keys of the settings file are described in [config.example.toml](config.example.toml).

## What Argus does not promise

- Only the programs you added are protected. All others use the network as usual.
- Protection lasts as long as Argus runs. When it is closed, its rules go away. Whether
  the programs are then released or closed is up to the settings.
- The presets on the “Firewall” page create ordinary Windows rules. Those stay without
  Argus, but nobody moves them to new versions of the programs then.
- Argus cannot hold a program that has administrator rights: it can change any rule.
- In proxy mode, Windows itself may look up the names of websites past the proxy. Switch
  on DNS through the proxy in the program.

More about it: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Building

You need [Rust](https://rustup.rs) 1.88 or later and the Visual C++ Build Tools.

```powershell
cargo build --release --features gui --bin argus-gui
```

The result is `target\release\argus-gui.exe`. Pictures, fonts, the icon and the C++
libraries are already inside.

Checks:

```powershell
cargo fmt --check
```

```powershell
cargo clippy --features gui --all-targets
```

```powershell
cargo test --features gui --lib
```

To look at the window without changing anything in the system:

```powershell
cargo run --features gui --example gui_preview -- config.toml
```

With the variable `ARGUS_SHOTS` set to a folder, F12 saves a picture of the window there.

### GitHub Actions

[build.yml](.github/workflows/build.yml) checks and builds every commit on `main`. The
finished `Argus.exe` is among the artifacts of the run. To publish a release, raise
`version` in `Cargo.toml` and push a tag with the same number:

```powershell
git tag v0.1.0
```

```powershell
git push origin v0.1.0
```

For a tag, the build also signs an attestation of `Argus.exe` with `actions/attest`.
That is why the build job has the `id-token`, `attestations` and `artifact-metadata`
permissions.

## Work of others

Flags: [Twemoji](https://github.com/jdecked/twemoji), © Twitter, Inc and other
contributors, [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). More in
[assets/README.md](assets/README.md).

Fonts: Geologica and Golos Text, SIL Open Font License 1.1. More in
[assets/fonts/README.md](assets/fonts/README.md).
