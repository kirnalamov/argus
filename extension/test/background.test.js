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
async function start({ stored = {}, allowed = true, tabs = [] } = {}) {
  const data = structuredClone(stored);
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
      onChanged: changed,
    },
    declarativeNetRequest: { getDynamicRules: async () => [], updateDynamicRules: async () => {} },
    tabs: { query: async () => tabs, update: async () => {} },
    alarms: { create() {}, onAlarm: event() },
    permissions: { onAdded: event(), contains: async () => allowed },
    i18n: { getMessage: (key) => key, getUILanguage: () => "en" },
  };
  if (allowed) chrome.contentSettings = contentSettings;
  const world = vm.createContext({ chrome, console, setTimeout: (...a) => setTimeout(...a).unref(), clearTimeout, URL, navigator: {}, structuredClone });
  world.fetch = async () => {
    throw new Error("no texts here");
  };
  for (const file of ["common.js", "background.js"]) {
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
