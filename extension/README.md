# Argus for browsers

The extension opens chosen sites only at the exits you allow and closes them at any
other one. It works with Argus for Windows, which knows the exit: Argus keeps the rules
in its settings (`[[site]]` in `config.toml`), and the extension asks it over native
messaging. Without Argus the extension does not know the exit, so sites with rules stay
closed and the others open as usual.

**You need** Argus newer than 0.3.3, from the [releases](https://github.com/kirnalamov/argus/releases)
or built from this repository. Argus 0.3.3 and older do not know rules for sites: they
have no link to the extension, and cannot read settings that contain such rules.

One code base serves Chromium browsers (Chrome, Edge, Brave and others, version 121 or
newer) and Firefox 128 or newer. It is Manifest V3 and needs no build step.

## What it does

- The popup shows whether the extension is on in this browser, the exit Argus uses and
  its route (tunnel or proxy), the rule for the open site, and all rules.
- **Add a site** saves a rule in Argus: the site, with or without its subdomains, and
  the exits at which it opens: addresses, countries or both. A country counts only once
  Argus has checked that the current exit is there. Argus writes it to `config.toml` like any other change.
- A click on a rule, or on the open site, opens the rule: other exits, with or without
  subdomains, another site, or no rule at all. A change that only closes more is saved at
  once. One that opens anything, and deleting a rule, must be confirmed in the window of
  Argus. The form warns about an exit that Argus has never met, which is mostly a typing
  error, and offers the current one.
- A rule can be switched off in one browser. It stays in Argus and in other browsers,
  and the journal of Argus notes the change.
- In Chromium browsers a rule can also set **cookies** for its site (as set in the
  browser, kept until the browser closes, or blocked) and its **location** (as set in
  the browser, or blocked). See "Settings of the browser".
- At a wrong exit, while Argus checks a new exit, and while Argus cannot be reached,
  pages of the site are replaced by a page of Argus that says why. Everything else the
  site would load is blocked. The page opens the site by itself once the exit fits.
- **Notices** say when the exit has changed, a site was closed or is open again, a rule was
  added, and Argus cannot be reached. The bell in the popup switches them off.
- The power button switches the checks off in this browser. The protection of Windows
  apps does not change.

## Install

The same steps are in Argus: “Browsers” → “How to install”.

1. **Install and start Argus**, with administrator rights as usual. The extension comes
   with it and needs no download: it is in `C:\Program Files\Argus\extension`, or in
   `C:\ProgramData\argus\extension` if you run Argus without installing it. Argus registers
   itself with Chrome, Edge, Brave, Chromium and Firefox for the user of the desktop, so
   that they start this very file for the extension. If another copy of Argus was
   registered, for example a build of your own, the running one takes over. Removing
   Argus takes the registration back.

2. **Chrome, Edge, Brave:** open `chrome://extensions` (`edge://extensions` in Edge),
   switch on developer mode, choose **Load unpacked** and paste the path of
   that folder into the line “Folder”.
   The key in `manifest.json` keeps the id at `jeemkeomifchlmkidbpoabilmknopjmm`, which
   the registered host expects.

   Pin the eye of Argus to the toolbar.

   **Firefox:** open `about:debugging#/runtime/this-firefox`, choose **Load Temporary
   Add-on…** and pick `manifest.json` in that folder. A temporary add-on goes when Firefox
   closes. If sites are not closed, allow the extension to access all sites in
   `about:addons` → Argus → Permissions.

3. **Check the link.** Within a minute, the page “Browsers” in Argus says “Connected” for
   this browser, and a click on the eye shows the exit.

A new version of Argus brings its extension into the same folder. The browser takes it at
its next start, or when you press the reload button of Argus on the page of extensions.
To remove the extension from a browser, use the same page. The rules stay in Argus.

The browsers do not let a program add an extension by itself unless it comes from their
stores, so step 2 remains.

To work on the extension, load the folder `extension` of this repository instead. The key
in its manifest gives it the same id.

If the popup says that the browser started another copy of Argus, a host from before is
still running. Argus has corrected the registration by then; reload the extension or
restart the browser. The journal of Argus names the file.

## Use

**Add a rule.** Open the site, click the eye and choose **Add a site**. Or press “Add a
site” on the page “Browsers” in Argus, which takes the current exit as the first one.
From then on the site opens only at the exits in its rule.

**Choose the exits.** A rule can name IP addresses, countries, or both; one that fits is
enough. A country suits a tunnel that changes its address on the same server.

**When a site is closed,** the browser shows a page of Argus that says why. Connect to an
exit that fits, and the site opens by itself.

| The page “Browsers” says | What it means |
|---|---|
| Connected | The extension gets the exit and the rules from Argus |
| Connected · not protected itself | The same, but the browser is not among the protected apps. If your tunnel does not cover the whole system, add the browser on the page “Apps” |
| Not connected | The extension is not installed, or the browser is closed |
| Opens now | The exit fits the rule of the site |
| Closed: the exit does not fit | Connect to another exit, or allow this one |
| Closed: the exit is not known | Argus is checking the exit, or there is no protection |
| Closed: no exit is allowed | The rule has neither an address nor a country |

**Change or delete a rule** in Argus or in the popup. What the popup asks for has to be
confirmed in the window of Argus if it opens anything. In Argus itself a click is enough.

## Settings of the browser

What a rule sets besides the exits belongs to this browser: it is kept in the storage of
the extension, not in Argus, and needs no confirmation there.

| | Chromium browsers | Firefox |
|---|---|---|
| Cookies: as in the browser, until the browser closes, blocked | yes | no |
| Location: as in the browser, which mostly asks; blocked | yes | no |

Firefox gives extensions no `contentSettings`, and nothing else that blocks the cookies
or the location of a single site reliably, so the controls are not shown there.

- "Allow" and "Ask" set nothing: what the user has chosen in the browser applies.
- A setting covers what its rule covers, with or without the subdomains. The most specific
  rule that sets anything decides.
- The extension takes back what it has set when the rule is deleted or moved to another
  site, when the setting goes back to the default, and when the rule or the extension is
  switched off in this browser. The browser keeps the settings of extensions apart from
  the user's own, so those stay as they were. While Argus cannot be reached, the settings
  stay.
- Blocking cookies does not delete those already stored.

## Notices

Most notices are those of the browser, which Windows shows in its corner. A page would be
the wrong place for them: it sees every element that an extension adds, and it can search
the text even in a closed shadow root (`window.find` does), so it would learn the exit or
which other sites have rules. Only what concerns the open site alone is shown in the corner
of its own page, without the exit: that it is open again, or that a rule for it was added.
Such a page can tell that a notice of Argus is there.

- The script runs in a page only at the moment a notice is shown. Where the browser lets no
  extension run, the browser shows the notice itself. Tabs of private windows count only
  if the user has allowed the extension there.
- A change is told once it has lasted 3 seconds, the loss of Argus after 10. With every
  notice of the last 5 minutes that takes twice as long, up to a minute. A tunnel that
  comes back to the same exit is not told at all, and neither is anything at the start of
  the browser. Several sites share one notice, and a new one replaces the last.
- The tunnel going down is told by Argus itself, not here.
- The one in the page leaves after 7 seconds, but not under the pointer or with the focus
  on its button. How long the browser's stay on screen is up to Windows; after 20 seconds
  the extension takes them out of the list of notifications too.

## Permissions

| Permission | What for |
|---|---|
| `nativeMessaging` | To ask Argus |
| `declarativeNetRequest`, access to all sites | To close any site a rule may name |
| `tabs` | To know which site is open, and to move open pages of a closed site |
| `storage`, `alarms` | To remember the state, and to look for Argus again every minute |
| `scripting` | To show a notice in the page of the site it is about |
| `notifications` | For all other notices |
| `contentSettings`, optional | For the settings of the browser above. The browser asks for it when one is used for the first time; Chrome says that the extension can change settings that control websites' access to features such as cookies, JavaScript, geolocation, microphone or camera. The extension uses only those in the table |

## How it is built

| File | What it does |
|---|---|
| `manifest.json` | Both browsers: `service_worker` for Chromium, `scripts` for Firefox |
| `common.js` | Shared by all pages: which rule covers a host, whether a site is closed, the rules of `declarativeNetRequest`, flags and texts |
| `background.js` | The native port to Argus, the state in `storage.local`, the closing rules, pages already open |
| `notice.js` | The notice in the corner of a page |
| `popup.html`, `popup.js` | The popup: state, this site, the rules, the form of a rule |
| `blocked.html`, `blocked.js` | The page in place of a closed site |
| `style.css`, `blocked.css` | The look of Argus: colors, Geologica and Golos Text |
| `demo.js` | States for a look without a browser: serve the folder and open `popup.html?demo=wrong`; the notices are in `test/notices.html` |

The protocol is in `src/browser.rs`. Tests of the shared logic, and of the background
script in a make-believe browser:

```powershell
node --test extension/test/common.test.js extension/test/background.test.js
```

## Language

The popup and the page of a closed site speak the language Argus shows, which comes with
its state, and remember it for the time Argus cannot be reached. Until Argus has answered
once, they speak the language of the browser, as the entry in `chrome://extensions`
always does. A new language needs a folder in `_locales` and its code in `LANGUAGES` in
`common.js`.

## Limits

- The extension trusts the exit of Argus. That is the browser's exit only if the
  browser goes through the tunnel too: with a tunnel for the whole system, or with the
  browser among the apps Argus protects. Argus tells which browser started the host;
  if it is not a protected app, the popup and the page of a closed site warn about it,
  but sites still open at a fitting exit. With a proxy, the browser must use the same
  proxy.
- The time an exit was last in use is known only since Argus started.
- Argus registers itself for the user only, which an organization can forbid by a policy
  of the browser.
