// Keeps the link to Argus and closes the sites whose exit is not the current one.
//
// The state lives in storage.local, so that the popup and the page in place of a site
// follow it, and so that rules from the last contact with Argus still close sites
// after the browser restarts:
// - enabled: whether the extension checks sites in this browser (default true);
// - offHere: { domain: true } for rules switched off in this browser;
// - link: { connected, agent, problem } as the host last told;
// - known: { sites, exits, at } from the last time Argus answered;
// - settings: { domain: { cookies: "block" } }: what a rule also sets in this browser;
// - applied: { cookies: [{ primaryPattern, setting }] }: what the extension has set in the
//   browser, or null while that is not certain;
// - edit: { change, settings, state, error }: a change of a rule that Argus asks the user about
//   ("asking"), that did not happen ("failed"), or that waits for a permission of the
//   browser ("draft"). The popup closes as soon as the user turns to another window, so it
//   finds here what it was about.
// - notices: false if the user wants no notices.
// In storage.session, which a restart of the browser empties:
// - told: how the sites stood when the user last heard of them (see `standing`);
// - noticed: when the last notices were shown.
"use strict";

if (typeof importScripts === "function" && !globalThis.Argus) {
  importScripts("common.js", "notice.js");
}

const { api } = globalThis.Argus;
const A = globalThis.Argus;
const BLOCKED_PAGE = api.runtime.getURL("blocked.html");
const REPLY_MS = 15000;
/** Longer than the user has to answer in the window of Argus. */
const ANSWER_MS = 150000;

let port = null;
let retry = null;
let nextId = 1;
/** How often in a row Argus refused the host that the browser started. */
let refusals = 0;
const waiting = new Map();
let lastLink = null;

function connect() {
  if (port) return;
  clearTimeout(retry);
  retry = null;
  let opened;
  try {
    opened = api.runtime.connectNative(A.HOST);
  } catch (error) {
    setLink({ connected: false, agent: null, problem: { host: String(error && error.message) } });
    later();
    return;
  }
  port = opened;
  let refused = false;
  opened.onMessage.addListener((message) => {
    if (message.type === "state") {
      refused = Boolean(message.problem && message.problem.refused);
      if (refused) refusals++;
      else if (message.connected) refusals = 0;
    }
    heard(message);
  });
  opened.onDisconnect.addListener((gone) => {
    // Chromium says why in lastError, Firefox in the port.
    const error = (api.runtime.lastError && api.runtime.lastError.message) || (gone.error && gone.error.message);
    if (port === opened) port = null;
    for (const { done } of waiting.values()) done(A.message("errorNoHost"));
    waiting.clear();
    // A refused host ends by itself, and what it said is the reason that counts.
    if (!refused) setLink({ connected: false, agent: null, problem: { host: error || "" } });
    later();
  });
}

function later() {
  if (!retry) {
    retry = setTimeout(() => {
      retry = null;
      connect();
    }, A.retryDelay(refusals));
  }
}

function heard(message) {
  if (message.type === "state") {
    setLink({ connected: message.connected, agent: message.agent || null, problem: message.problem || null });
  } else if (message.type === "asking") {
    const request = waiting.get(message.id);
    if (request) request.asking();
  } else if (message.type === "reply") {
    const request = waiting.get(message.id);
    waiting.delete(message.id);
    if (request) request.done(message.error || null);
  }
}

async function setLink(link) {
  const text = JSON.stringify(link);
  if (text === lastLink) return;
  lastLink = text;
  const change = { link };
  // The language Argus shows, kept so that pages open in it before Argus answers.
  if (link.agent && A.LANGUAGES.includes(link.agent.language)) change.language = link.agent.language;
  if (link.agent && !A.unread(link.agent)) {
    change.known = { sites: link.agent.sites, exits: link.agent.exits, at: Date.now() };
  }
  // First of all the state, so that an older one never lands on a newer one.
  await api.storage.local.set(change);
  if (change.language) await A.useLanguage(change.language);
}

/**
 * Sends a request to Argus and resolves to an error text, or null on success. Calls
 * `asking` when Argus asks the user first.
 */
function ask(request, asking) {
  connect();
  if (!port) return Promise.resolve(A.message("errorNoHost"));
  const id = nextId++;
  return new Promise((resolve) => {
    const giveUp = () => {
      waiting.delete(id);
      resolve(A.message("errorNoAnswer"));
    };
    let timer = setTimeout(giveUp, REPLY_MS);
    waiting.set(id, {
      asking() {
        clearTimeout(timer);
        timer = setTimeout(giveUp, ANSWER_MS);
        asking();
      },
      done(error) {
        clearTimeout(timer);
        resolve(error);
      },
    });
    port.postMessage({ ...request, id });
  });
}

/**
 * Changes a rule, and keeps in the storage what the user is asked about. `settings` are
 * those of this browser for the rule; they follow once Argus has saved it.
 */
async function changeSite(change, settings) {
  let asked = null;
  const error = await ask({ type: "change_site", change }, () => {
    asked = api.storage.local.set({ edit: { change, settings, state: "asking", error: null } });
  });
  if (asked) {
    await asked;
    if (error) await api.storage.local.set({ edit: { change, settings, state: "failed", error } });
    else await api.storage.local.remove("edit");
  }
  if (!error && !change.old && change.new) announce({ kind: "added", rule: change.new }).catch(() => {});
  if (!error) {
    const store = await api.storage.local.get("settings");
    let all = store.settings;
    if (change.old) all = A.withSettings(all, change.old, null);
    if (change.new) all = A.withSettings(all, change.new.domain, settings);
    await api.storage.local.set({ settings: all });
  }
  return error;
}

function tell(message) {
  connect();
  if (port) port.postMessage(message);
}

let applying = Promise.resolve();

/** Puts the closing rules in step with the state. Runs one at a time. */
function apply() {
  applying = applying.then(applyNow).catch((error) => console.error("Argus:", error));
  return applying;
}

async function applyNow() {
  const store = await api.storage.local.get(["enabled", "offHere", "link", "known"]);
  const sites = A.knownSites(store);
  const closed = sites.filter((site) => A.isClosed(A.verdict(store, site)));
  const open = sites.filter((site) => !closed.includes(site));
  const old = await api.declarativeNetRequest.getDynamicRules();
  await api.declarativeNetRequest.updateDynamicRules({
    removeRuleIds: old.map((rule) => rule.id),
    addRules: A.blockRules(closed, BLOCKED_PAGE, open),
  });
  if (closed.length === 0) return;
  // Pages that are already open would keep talking to the site.
  const tabs = await api.tabs.query({});
  for (const tab of tabs) {
    const host = tab.url && A.hostOf(tab.url);
    if (host && closed.includes(A.ruleFor(sites, host))) {
      api.tabs.update(tab.id, { url: BLOCKED_PAGE + "#" + tab.url }).catch(() => {});
    }
  }
}

let setting = Promise.resolve();

/** Sets in the browser what the rules want, and takes back what they no longer want. */
function applySettings(anew) {
  setting = setting.then(() => applySettingsNow(anew)).catch((error) => console.error("Argus:", error));
  return setting;
}

async function applySettingsNow(anew) {
  // Missing in Firefox, and until the user has allowed it. Nothing is set then.
  if (!api.contentSettings) return;
  const store = await api.storage.local.get(["enabled", "offHere", "link", "known", "settings", "applied"]);
  for (const kind of Object.keys(A.SETTINGS)) {
    const wanted = A.contentRules(store, kind);
    const applied = anew ? null : (store.applied || {})[kind];
    const { clear, set } = A.contentChange(applied, wanted);
    if (!clear && !set.length) continue;
    const note = async (rules) => {
      store.applied = { ...store.applied, [kind]: rules };
      await api.storage.local.set({ applied: store.applied });
    };
    // If the background ends halfway, everything is set anew next time.
    await note(null);
    // Only what this extension has set. The user's own settings lie below it.
    if (clear) await api.contentSettings[kind].clear({});
    for (const rule of set) await api.contentSettings[kind].set(rule);
    await note(wanted);
  }
}

const NOTICE = "argus";
/** Then the browser's notice also leaves the list of the system. */
const NOTICE_MS = 20000;
/** Notices of the last minutes slow down the next ones. */
const RECENT_MS = 5 * 60000;
let settling = null;
let settlingFor = null;
let clearing = null;

/** Tells the user when the sites stand differently, once that has lasted for a while. */
async function watch() {
  const now = A.standing(await api.storage.local.get(["enabled", "offHere", "link", "known"]));
  const text = JSON.stringify(now);
  if (text === settlingFor) return;
  settlingFor = text;
  clearTimeout(settling);
  const { noticed = [] } = await api.storage.session.get("noticed");
  if (text !== settlingFor) return;
  if (!now) {
    // Switched off by the user, who knows it. After that everything starts anew.
    await api.storage.session.remove("told");
  } else if (now.state !== "checking") {
    const recent = noticed.filter((at) => at > Date.now() - RECENT_MS).length;
    settling = setTimeout(() => settled(now).catch((error) => console.error("Argus:", error)), A.settleTime(now, recent));
  }
}

async function settled(now) {
  const { told = null, noticed = [] } = await api.storage.session.get(["told", "noticed"]);
  const notice = A.noticeFor(told, now);
  await api.storage.session.set({ told: A.heardOf(told, now) });
  if (!notice || !(await announce(notice))) return;
  const recent = noticed.filter((at) => at > Date.now() - RECENT_MS);
  await api.storage.session.set({ noticed: [...recent, Date.now()] });
}

/** Shows a notice in the open page if it is only about that, else as one of the browser. */
async function announce(notice) {
  const store = await api.storage.local.get(["notices", "link", "known"]);
  if (store.notices === false) return false;
  const sites = A.knownSites(store);
  clearTimeout(clearing);
  api.notifications.clear(NOTICE);
  const [tab] = await api.tabs.query({ active: true, lastFocusedWindow: true });
  const page = tab && A.pageNotice(notice, sites, tab.url && A.hostOf(tab.url));
  if (page && (await showInPage(tab.id, { ...page, close: A.message("noticeClose") }))) return true;
  const { title, line } = A.noticeText(notice, sites);
  const options = {
    type: "basic",
    iconUrl: api.runtime.getURL(notice.kind === "no_argus" ? "images/icon128-grey.png" : "images/icon128.png"),
    title,
    message: line,
  };
  // Firefox does not know this one, and its notices make no sound of their own.
  if (!A.isFirefox()) options.silent = true;
  await api.notifications.create(NOTICE, options);
  clearing = setTimeout(() => api.notifications.clear(NOTICE), NOTICE_MS);
  return true;
}

/** Says whether the page took it. Extensions may not run on some. */
async function showInPage(tabId, words) {
  try {
    await api.scripting.executeScript({ target: { tabId }, func: globalThis.showArgusNotice, args: [words] });
    return true;
  } catch {
    return false;
  }
}

/** Forgets the settings of rules that Argus no longer has. */
async function forgetSettings(before, now) {
  const gone = before.filter((site) => !now.some((other) => other.domain === site.domain));
  if (!gone.length) return;
  const { settings } = await api.storage.local.get("settings");
  const left = gone.reduce((all, site) => A.withSettings(all, site.domain, null), settings);
  if (Object.keys(left).length !== Object.keys(settings || {}).length) await api.storage.local.set({ settings: left });
}

api.storage.onChanged.addListener(async (changes, area) => {
  if (area !== "local") return;
  if (changes.known && changes.known.oldValue && changes.known.newValue) {
    forgetSettings(changes.known.oldValue.sites, changes.known.newValue.sites);
  }
  if (changes.offHere) {
    const before = changes.offHere.oldValue || {};
    const now = changes.offHere.newValue || {};
    const browser = await A.browserName();
    for (const domain of Object.keys(now)) {
      if (now[domain] && !before[domain]) tell({ type: "off_here", domain, browser });
    }
  }
  if (changes.enabled || changes.offHere || changes.link || changes.known) {
    apply();
    watch().catch((error) => console.error("Argus:", error));
  }
  if (changes.enabled || changes.offHere || changes.link || changes.known || changes.settings) applySettings();
});

api.runtime.onMessage.addListener((message, sender, reply) => {
  if (sender.id !== api.runtime.id) return false;
  if (message.type === "change_site") {
    changeSite(message.change, message.settings).then((error) => reply({ error }));
    return true;
  }
  if (message.type === "open_argus") {
    tell({ type: "open_argus" });
    reply({});
    return false;
  }
  if (message.type === "connect") {
    connect();
    reply({});
    return false;
  }
  return false;
});

// The link may have broken while the background slept.
api.alarms.create("argus-link", { periodInMinutes: 1 });
api.alarms.onAlarm.addListener(() => connect());
api.runtime.onStartup.addListener(() => {
  connect();
  // The browser may have forgotten what was set.
  applySettings(true);
});
api.runtime.onInstalled.addListener(() => {
  connect();
  applySettings(true);
});
api.notifications.onClicked.addListener((id) => api.notifications.clear(id));
if (api.permissions && api.permissions.onAdded) {
  api.permissions.onAdded.addListener(() => applySettings());
}

// Errors are told in the language Argus showed last until it answers again. Whatever
// Argus was asking about when the background ended, its answer will not come here.
api.storage.local.get(["language", "edit"]).then(async ({ language, edit }) => {
  await A.useLanguage(language);
  if (edit && edit.state === "asking") {
    await api.storage.local.set({ edit: { ...edit, state: "failed", error: A.message("errorNoAnswer") } });
  }
});

// What was stored before is history: until the host answers, nothing is known, and
// the sites with rules stay closed.
setLink({ connected: false, agent: null, problem: null }).then(() => {
  connect();
  apply();
  watch().catch((error) => console.error("Argus:", error));
});
