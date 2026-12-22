// The background script in a browser made of plain objects.
// Run with: node --test extension/test/background.test.js
"use strict";

const test = require("node:test");
const assert = require("node:assert");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const FOLDER = path.join(__dirname, "..");
const NL = { ip: "203.0.113.7", country: "NL" };
const DE = { ip: "198.51.100.24", country: "DE" };
const github = { domain: "github.com", subdomains: true, exits: [NL] };
const figma = { domain: "figma.com", subdomains: false, exits: [DE] };

const event = () => {
  const listeners = [];
  return {
    addListener: (listener) => listeners.push(listener),
    fire: (...values) => listeners.map((listener) => listener(...values)),
  };
};

/** A content setting as the browser keeps it: the user's own below the extension's. */
class ContentSetting {
  constructor() {
    this.user = { "https://user.example/*": "block" };
    this.extension = {};
    this.clears = 0;
  }
  async set({ primaryPattern, setting }) {
    this.extension[primaryPattern] = setting;
  }
  async clear() {
    this.clears++;
    this.extension = {};
  }
}

/** Starts the background with what is stored, and waits until it has connected. */
async function start({ stored = {}, allowed = true, tabs = [], refuses = false } = {}) {
  const data = structuredClone(stored);
  const session = {};
  /** What the user saw: notices of the browser, and those in pages. */
  const shown = [];
  let time = 0;
  let timers = [];
  const changed = event();
  const port = { onMessage: event(), onDisconnect: event(), sent: [], postMessage: (message) => port.sent.push(message) };
  const onMessage = event();
  const contentSettings = { cookies: new ContentSetting(), location: new ContentSetting() };
  const pick = (keys) => Object.fromEntries([keys].flat().filter((key) => key in data).map((key) => [key, structuredClone(data[key])]));
  const write = (change) => {
    const changes = {};
    for (const [key, newValue] of Object.entries(change)) {
      const oldValue = data[key];
      if (JSON.stringify(oldValue) === JSON.stringify(newValue)) continue;
      if (newValue === undefined) delete data[key];
      else data[key] = structuredClone(newValue);
      changes[key] = { oldValue, newValue: structuredClone(newValue) };
    }
    if (Object.keys(changes).length) changed.fire(changes, "local");
  };
  const chrome = {
    runtime: {
      id: "argus",
      getURL: (file) => "chrome-extension://argus/" + file,
      connectNative: () => port,
      onMessage,
      onStartup: event(),
      onInstalled: event(),
    },
    storage: {
      local: {
        get: async (keys) => pick(keys),
        set: async (change) => write(change),
        remove: async (keys) => write(Object.fromEntries([keys].flat().map((key) => [key, undefined]))),
      },
      session: {
        get: async (keys) => structuredClone(Object.fromEntries([keys].flat().filter((key) => key in session).map((key) => [key, session[key]]))),
        set: async (change) => void Object.assign(session, structuredClone(change)),
        remove: async (key) => void delete session[key],
      },
      onChanged: changed,
    },
    notifications: {
      create: async (id, { title, message }) => shown.push({ id, title, message }),
      clear: async () => true,
      onClicked: event(),
    },
    scripting: {
      executeScript: async ({ target, args }) => {
        if (refuses) throw new Error("Cannot access a chrome:// URL");
        shown.push({ tab: target.tabId, ...args[0] });
      },
    },
    declarativeNetRequest: { getDynamicRules: async () => [], updateDynamicRules: async () => {} },
    tabs: { query: async () => tabs, update: async () => {} },
    alarms: { create() {}, onAlarm: event() },
    permissions: { onAdded: event(), contains: async () => allowed },
    i18n: { getMessage: (key) => key, getUILanguage: () => "en" },
  };
  if (allowed) chrome.contentSettings = contentSettings;
  const later = (run, wait) => {
    timers.push({ run, at: time + wait });
    return timers.at(-1);
  };
  const forget = (timer) => void (timers = timers.filter((other) => other !== timer));
  const world = vm.createContext({ chrome, console, setTimeout: later, clearTimeout: forget, URL, navigator: {}, structuredClone });
  world.fetch = async () => {
    throw new Error("no texts here");
  };
  for (const file of ["common.js", "notice.js", "background.js"]) {
    vm.runInContext(fs.readFileSync(path.join(FOLDER, file), "utf8"), world, { filename: file });
  }
  const settle = async () => {
    for (let turn = 0; turn < 30; turn++) await new Promise(setImmediate);
  };
  await settle();
  return {
    data,
    chrome,
    port,
    settle,
    shown,
    /** Lets time pass, with everything that was to happen in it. */
    async pass(ms) {
      const end = time + ms;
      for (;;) {
        const next = timers.filter((timer) => timer.at <= end).sort((one, other) => one.at - other.at)[0];
        if (!next) break;
        forget(next);
        time = next.at;
        next.run();
        await settle();
      }
      time = end;
    },
    async loses() {
      port.onMessage.fire({ type: "state", connected: false, agent: null, problem: "not_running" });
      await settle();
    },
    cookies: contentSettings.cookies,
    location: contentSettings.location,
    write,
    allow() {
      chrome.contentSettings = contentSettings;
      chrome.permissions.onAdded.fire({ permissions: ["contentSettings"] });
    },
    /** Argus tells its state. */
    async hears(sites, change = {}) {
      const agent = { status: "protected", exit: NL, exit_known: true, settings_read: true, sites, exits: [NL], ...change };
      port.onMessage.fire({ type: "state", connected: true, agent, problem: null });
      await settle();
    },
    /** The popup asks for a change; Argus answers it with `error`. */
    async changes(change, settings, error = null) {
      onMessage.fire({ type: "change_site", change, settings }, { id: "argus" }, () => {});
      await settle();
      const { id } = port.sent.at(-1);
      port.onMessage.fire({ type: "reply", id, error });
      await settle();
    },
  };
}

const blocked = (host) => ({ [`https://${host}/*`]: "block", [`http://${host}/*`]: "block" });

test("a rule's cookies are blocked in the browser and taken back with the rule", async () => {
  const it = await start();
  await it.hears([github, figma]);
  it.write({ settings: { "github.com": { cookies: "block" } } });
  await it.settle();
  assert.deepEqual(it.cookies.extension, blocked("*.github.com"));
  await it.hears([figma]);
  assert.deepEqual(it.cookies.extension, {});
  assert.deepEqual(it.data.settings, {});
  assert.deepEqual(it.cookies.user, { "https://user.example/*": "block" });
  // The same rule made anew starts without the old setting.
  await it.hears([github, figma]);
  assert.deepEqual(it.cookies.extension, {});
});

test("settings are lifted with the default, the rule off here, and the extension off", async () => {
  const settings = { "github.com": { cookies: "block" }, "figma.com": { cookies: "session_only" } };
  const it = await start();
  await it.hears([github, figma]);
  it.write({ settings });
  await it.settle();
  assert.equal(Object.keys(it.cookies.extension).length, 4);
  it.write({ offHere: { "github.com": true } });
  await it.settle();
  assert.deepEqual(it.cookies.extension, { "https://figma.com/*": "session_only", "http://figma.com/*": "session_only" });
  it.write({ enabled: false });
  await it.settle();
  assert.deepEqual(it.cookies.extension, {});
  it.write({ enabled: true, offHere: {} });
  await it.settle();
  assert.equal(Object.keys(it.cookies.extension).length, 4);
  it.write({ settings: { "figma.com": { cookies: "session_only" } } });
  await it.settle();
  assert.deepEqual(Object.keys(it.cookies.extension), ["https://figma.com/*", "http://figma.com/*"]);
});

test("settings hold while Argus is away or cannot read its settings", async () => {
  const it = await start();
  await it.hears([github]);
  it.write({ settings: { "github.com": { cookies: "block" } } });
  await it.settle();
  const { clears } = it.cookies;
  it.port.onMessage.fire({ type: "state", connected: false, agent: null, problem: "not_running" });
  await it.settle();
  await it.hears([], { settings_read: false, exit_known: false, status: "failed" });
  assert.deepEqual(it.cookies.extension, blocked("*.github.com"));
  assert.equal(it.cookies.clears, clears, "nothing was lifted, not even for a moment");
  assert.deepEqual(it.data.settings, { "github.com": { cookies: "block" } });
});

test("a new rule brings its settings once Argus has saved it", async () => {
  const it = await start();
  await it.hears([github]);
  await it.changes({ old: null, new: figma }, { cookies: "block" });
  await it.hears([github, figma]);
  assert.deepEqual(it.cookies.extension, blocked("figma.com"));
  // A rule that moves to another site takes them along.
  const moved = { ...figma, domain: "figma.example" };
  await it.changes({ old: "figma.com", new: moved }, { cookies: "block" });
  await it.hears([github, moved]);
  assert.deepEqual(it.cookies.extension, blocked("figma.example"));
  // A refused one changes nothing.
  await it.changes({ old: "github.com", new: github }, { cookies: "block" }, "refused");
  assert.deepEqual(it.data.settings, { "figma.example": { cookies: "block" } });
});

test("the location is blocked and asked for again apart from the cookies", async () => {
  const it = await start();
  await it.hears([github]);
  it.write({ settings: { "github.com": { cookies: "block", location: "block" } } });
  await it.settle();
  assert.deepEqual(it.location.extension, blocked("*.github.com"));
  const { clears } = it.cookies;
  it.write({ settings: { "github.com": { cookies: "block" } } });
  await it.settle();
  assert.deepEqual(it.location.extension, {});
  assert.deepEqual(it.cookies.extension, blocked("*.github.com"));
  assert.equal(it.cookies.clears, clears, "the cookies stayed blocked all the time");
  assert.deepEqual(it.location.user, { "https://user.example/*": "block" });
});

test("nothing is set without the permission, and at once when it comes", async () => {
  const it = await start({ allowed: false });
  await it.hears([github]);
  it.write({ settings: { "github.com": { cookies: "block" } } });
  await it.settle();
  assert.deepEqual(it.cookies.extension, {});
  it.allow();
  await it.settle();
  assert.deepEqual(it.cookies.extension, blocked("*.github.com"));
});

test("everything is set anew after a restart of the browser", async () => {
  const it = await start();
  await it.hears([github]);
  it.write({ settings: { "github.com": { cookies: "block" } } });
  await it.settle();
  it.cookies.extension = { "https://stale.example/*": "block" };
  it.chrome.runtime.onStartup.fire();
  await it.settle();
  assert.deepEqual(it.cookies.extension, blocked("*.github.com"));
});

const FIGMA_TAB = { id: 5, url: "https://figma.com/file" };

test("nothing is told at the start, and the exit once it has changed for good", async () => {
  const it = await start();
  await it.pass(60000);
  await it.hears([github, figma]);
  await it.pass(60000);
  assert.deepEqual(it.shown, []);
  await it.hears([github, figma], { exit: DE });
  assert.deepEqual(it.shown, [], "not before it has lasted");
  await it.pass(5000);
  assert.deepEqual(it.shown.map((one) => one.title), ["noticeClosed"]);
  await it.hears([github, figma], { exit: DE, exit_checked: 5 });
  await it.pass(60000);
  assert.equal(it.shown.length, 1);
});

test("a tunnel that flaps back to the same exit is not worth a notice", async () => {
  const it = await start();
  await it.hears([github, figma]);
  await it.pass(5000);
  for (let turn = 0; turn < 10; turn++) {
    await it.hears([github, figma], { exit_known: false, status: "checking" });
    await it.pass(20000);
    await it.hears([github, figma], { exit: DE });
    await it.pass(1000);
    await it.hears([github, figma]);
    await it.pass(2000);
  }
  await it.loses();
  await it.pass(5000);
  await it.hears([github, figma]);
  await it.pass(60000);
  assert.deepEqual(it.shown, []);
});

test("a tunnel that changes again and again fills the screen less and less", async () => {
  const it = await start();
  await it.hears([github, figma]);
  await it.pass(5000);
  for (let turn = 0; turn < 40; turn++) {
    await it.hears([github, figma], { exit: turn % 2 ? NL : DE });
    await it.pass(4000);
  }
  assert.ok(it.shown.length <= 2, String(it.shown.length));
});

test("an opened site is told in its own page, without the exit", async () => {
  const it = await start({ tabs: [FIGMA_TAB] });
  await it.hears([figma]);
  await it.pass(5000);
  await it.hears([figma], { exit: DE });
  await it.pass(5000);
  assert.equal(it.shown.length, 1);
  assert.equal(it.shown[0].tab, 5);
  assert.ok(!JSON.stringify(it.shown).includes(DE.ip));
  // The next one names an exit: the page must not see it.
  await it.hears([figma]);
  await it.pass(60000);
  assert.equal(it.shown[1].tab, undefined);
});

test("where no script may run, the browser tells it", async () => {
  const it = await start({ tabs: [FIGMA_TAB], refuses: true });
  await it.hears([figma]);
  await it.pass(5000);
  await it.hears([figma], { exit: DE });
  await it.pass(5000);
  assert.deepEqual(it.shown.map((one) => one.id), ["argus"]);
});

test("losing Argus is told once, and nothing with notices off", async () => {
  const it = await start();
  await it.hears([github]);
  await it.pass(5000);
  await it.loses();
  await it.pass(200000);
  assert.deepEqual(it.shown.map((one) => one.title), ["noArgus"]);
  it.write({ notices: false });
  await it.hears([github]);
  await it.pass(60000);
  assert.equal(it.shown.length, 1);
});

test("a new rule is told, an edited or refused one is not", async () => {
  const it = await start();
  await it.hears([github]);
  await it.changes({ old: null, new: figma }, {});
  assert.deepEqual(it.shown.map((one) => one.title), ["noticeAdded"]);
  await it.changes({ old: "figma.com", new: { ...figma, exits: [NL] } }, {});
  await it.changes({ old: null, new: figma }, {}, "no");
  assert.equal(it.shown.length, 1);
});
