// Run with: node --test extension/test/common.test.js
"use strict";

const test = require("node:test");
const assert = require("node:assert");
const fs = require("node:fs");
const path = require("node:path");

require("../common.js");
const A = globalThis.Argus;

const NL = { ip: "203.0.113.7", country: "NL" };
const DE = { ip: "198.51.100.24", country: "DE" };
const github = { domain: "github.com", subdomains: true, exits: [NL] };
const slack = { domain: "app.slack.com", subdomains: false, exits: [DE] };

function store(agent, extra = {}) {
  return { enabled: true, link: { connected: Boolean(agent), agent, problem: null }, ...extra };
}

function agent(exit, exitKnown = true) {
  return { status: exitKnown ? "protected" : "checking", exit, exit_known: exitKnown, sites: [github, slack], exits: [] };
}

test("a rule covers its subdomains only if asked", () => {
  assert.ok(A.covers(github, "github.com"));
  assert.ok(A.covers(github, "gist.github.com"));
  assert.ok(A.covers(github, "GitHub.com."));
  assert.ok(!A.covers(github, "notgithub.com"));
  assert.ok(A.covers(slack, "app.slack.com"));
  assert.ok(!A.covers(slack, "files.app.slack.com"));
});

test("the most specific rule wins", () => {
  const all = { domain: "slack.com", subdomains: true, exits: [NL] };
  assert.strictEqual(A.ruleFor([all, slack], "app.slack.com"), slack);
  assert.strictEqual(A.ruleFor([all, slack], "files.slack.com"), all);
  assert.strictEqual(A.ruleFor([all, slack], "example.com"), null);
});

const rich = {
  ...agent(NL),
  sites: [github, slack],
  exits: [NL, { ...DE, seen: 1000 }, { ip: "192.0.2.5", country: "FR", app: true }],
};

test("the form of a rule starts with the rule, of a new one with the site and the current exit", () => {
  const fresh = A.formFor(null, "gist.github.com", rich);
  assert.strictEqual(fresh.typed, "gist.github.com");
  assert.ok(fresh.all);
  assert.deepStrictEqual(fresh.exits.map((exit) => exit.chosen), [true, false, false]);
  const edited = A.formFor(slack, "github.com", rich);
  assert.strictEqual(edited.typed, "app.slack.com");
  assert.ok(!edited.all);
  assert.deepStrictEqual(edited.exits.map((exit) => exit.chosen), [false, true, false]);
  assert.ok(edited.exits[0].now && !edited.exits[1].now);
  // An exit that Argus does not offer is there because the rule has it.
  const odd = { ...github, exits: [{ ip: "192.0.2.99", country: null }] };
  assert.ok(A.formFor(odd, null, rich).exits.some((exit) => exit.ip === "192.0.2.99" && exit.chosen));
  assert.ok(A.formFor(null, null, rich).typed === "");
});

test("a form that is left alone changes nothing", () => {
  const deep = { domain: "gist.github.com", subdomains: true, exits: [DE, NL] };
  for (const rule of [github, slack, deep]) {
    assert.ok(A.sameSite(rule, A.siteFrom(A.formFor(rule, null, rich), rule)), rule.domain);
  }
});

test("another domain, scope or exit is a change, another order is not", () => {
  const both = { ...github, exits: [NL, DE] };
  assert.ok(A.sameSite(both, { ...github, exits: [DE, { ...NL, country: null }] }));
  assert.ok(!A.sameSite(both, github));
  assert.ok(!A.sameSite(github, { ...github, exits: [DE] }));
  assert.ok(!A.sameSite(github, { ...github, subdomains: false }));
  assert.ok(!A.sameSite(github, { ...github, domain: "gitlab.com" }));
  // A new rule for everything is for the name the site is known by.
  const form = { typed: "app.slack.com", all: true, countries: [], exits: [{ ...NL, chosen: true }, { ...DE, chosen: false }] };
  assert.deepStrictEqual(A.siteFrom(form, slack), {
    domain: "slack.com",
    subdomains: true,
    exits: [NL],
    countries: [],
  });
});

test("a setting follows the scope of its rule and the most specific rule that has one", () => {
  const state = store(agent(NL), { settings: { "github.com": { cookies: "block" }, "app.slack.com": { cookies: "session_only" } } });
  assert.deepStrictEqual(A.contentRules(state, "cookies"), [
    { primaryPattern: "https://*.github.com/*", setting: "block" },
    { primaryPattern: "http://*.github.com/*", setting: "block" },
    { primaryPattern: "https://app.slack.com/*", setting: "session_only" },
    { primaryPattern: "http://app.slack.com/*", setting: "session_only" },
  ]);
  assert.strictEqual(A.settingFor(state, "gist.github.com", "cookies").value, "block");
  assert.strictEqual(A.settingFor(state, "files.app.slack.com", "cookies"), null);
  // A more specific rule without a setting of its own does not lift that of the wider one.
  state.link.agent.sites.push({ domain: "gist.github.com", subdomains: true, exits: [DE] });
  assert.strictEqual(A.settingFor(state, "gist.github.com", "cookies").site.domain, "github.com");
  // Nothing is wanted for a rule that is off here, and nothing with the extension off.
  assert.strictEqual(A.contentRules({ ...state, offHere: { "github.com": true } }, "cookies").length, 2);
  assert.strictEqual(A.settingFor({ ...state, offHere: { "github.com": true } }, "github.com", "cookies"), null);
  assert.deepStrictEqual(A.contentRules({ ...state, enabled: false }, "cookies"), []);
  // Nor for a value that is unknown or no rule stands for.
  assert.deepStrictEqual(A.contentRules({ ...state, settings: { "github.com": { cookies: "allow" }, "x.org": { cookies: "block" } } }, "cookies"), []);
});

test("the browser's settings are cleared only when something is taken back", () => {
  const rule = (host, setting) => ({ primaryPattern: `https://${host}/*`, setting });
  const [a, b] = [rule("a.org", "block"), rule("b.org", "block")];
  assert.deepStrictEqual(A.contentChange([a], [a]), { clear: false, set: [] });
  assert.deepStrictEqual(A.contentChange([a], [a, b]), { clear: false, set: [b] });
  const softer = rule("a.org", "session_only");
  assert.deepStrictEqual(A.contentChange([a, b], [softer, b]), { clear: false, set: [softer] });
  assert.deepStrictEqual(A.contentChange([a, b], [b]), { clear: true, set: [b] });
  assert.deepStrictEqual(A.contentChange(null, [a]), { clear: true, set: [a] });
});

test("only settings other than the browser's own are kept", () => {
  const kept = A.withSettings(undefined, "a.org", { cookies: "block", location: "session_only", sound: "block" });
  assert.deepStrictEqual(kept, { "a.org": { cookies: "block" } });
  assert.deepStrictEqual(A.withSettings(kept, "a.org", { cookies: null }), {});
  assert.deepStrictEqual(A.withSettings(kept, "a.org", null), {});
});

/** How things stand with `exit`, as the user may have heard of it. */
const stands = (exit, extra) => A.standing(store(agent(exit), extra));
const AWAY = { state: "no_argus" };

test("a notice tells of sites that closed or opened, all in one", () => {
  assert.deepStrictEqual(A.noticeFor(stands(NL), stands(DE)), { kind: "closed", sites: ["github.com"], exit: DE });
  const both = agent(NL);
  both.sites = [github, { ...github, domain: "x.org" }, slack];
  const now = A.standing(store(both));
  const elsewhere = A.standing(store({ ...both, exit: { ip: "192.0.2.1", country: "FR" } }));
  assert.deepStrictEqual(A.noticeFor(elsewhere, now).sites, ["github.com", "x.org"]);
  assert.strictEqual(A.noticeFor(elsewhere, now).kind, "opened");
});

test("a change of the exit is told if no site closes or opens", () => {
  const dutch = agent(NL);
  dutch.sites = [{ domain: "a.org", subdomains: true, exits: [], countries: ["NL"] }];
  const other = { ...dutch, exit: { ip: "203.0.113.99", country: "NL" } };
  const notice = A.noticeFor(A.standing(store(dutch)), A.standing(store(other)));
  assert.deepStrictEqual(notice, { kind: "exit", sites: [], exit: { ip: "203.0.113.99", country: "NL" } });
});

test("no notice when nothing has changed or nobody knows what was before", () => {
  assert.strictEqual(A.noticeFor(stands(NL), stands(NL)), null);
  assert.strictEqual(A.noticeFor(null, stands(NL)), null);
  assert.strictEqual(A.noticeFor(null, AWAY), null);
  // Being checked is only a passage, and does not replace what was heard before.
  const checking = A.standing(store(agent(NL, false)));
  assert.deepStrictEqual(checking, { state: "checking" });
  assert.strictEqual(A.noticeFor(stands(NL), checking), null);
  assert.deepStrictEqual(A.heardOf(stands(NL), checking), stands(NL));
  // Nor is it news what the user did: a changed, a new and a switched off rule.
  const changed = agent(NL);
  changed.sites = [{ ...github, exits: [DE] }, slack, { ...github, domain: "new.org" }];
  assert.strictEqual(A.noticeFor(stands(NL), A.standing(store(changed))), null);
  assert.strictEqual(A.noticeFor(stands(NL), stands(NL, { offHere: { "github.com": true } })), null);
  assert.strictEqual(stands(NL, { enabled: false }), null);
});

test("Argus going away and coming back is told once each", () => {
  const before = stands(NL);
  assert.deepStrictEqual(A.noticeFor(before, AWAY), { kind: "no_argus", sites: [] });
  const away = A.heardOf(before, AWAY);
  assert.strictEqual(A.noticeFor(away, AWAY), null);
  assert.deepStrictEqual(A.noticeFor(away, stands(NL)), { kind: "opened", sites: ["github.com"], exit: NL });
});

test("notices come slower the more there were lately", () => {
  assert.strictEqual(A.settleTime(stands(NL), 0), 3000);
  assert.strictEqual(A.settleTime(AWAY, 0), 10000);
  assert.strictEqual(A.settleTime(stands(NL), 2), 12000);
  assert.strictEqual(A.settleTime(stands(NL), 50), 60000);
});

test("a page only ever reads about itself", async (t) => {
  t.mock.method(globalThis, "fetch", async (url) => ({
    json: async () => JSON.parse(fs.readFileSync(path.join(__dirname, "..", url), "utf8")),
  }));
  await A.useLanguage("en");
  const sites = [github, slack];
  const opened = { kind: "opened", sites: ["github.com"], exit: NL };
  const added = { kind: "added", rule: github };
  for (const notice of [opened, added]) {
    const words = A.pageNotice(notice, sites, "gist.github.com");
    assert.ok(words && !JSON.stringify(words).includes(NL.ip), JSON.stringify(words));
    assert.strictEqual(A.pageNotice(notice, sites, "app.slack.com"), null);
    assert.strictEqual(A.pageNotice(notice, sites, null), null);
    assert.ok(A.noticeText(notice, sites).line.includes(NL.ip));
  }
  for (const notice of [
    { kind: "exit", sites: [], exit: NL },
    { kind: "no_argus", sites: [] },
    { kind: "closed", sites: ["github.com"], exit: DE },
    { kind: "opened", sites: ["github.com", "app.slack.com"], exit: NL },
  ]) {
    assert.strictEqual(A.pageNotice(notice, sites, "github.com"), null, notice.kind);
  }
  assert.deepStrictEqual(A.noticeText({ kind: "closed", sites: ["github.com"], exit: DE }, sites), {
    title: "github.com is closed: wrong exit",
    line: "Needs exit 203.0.113.7",
  });
  await A.useLanguage(null);
});

test("rules heard before go on closing while Argus cannot read its settings", () => {
  const known = { sites: [github], exits: [NL], at: 1 };
  const kept = (change) => {
    const state = { known, link: { connected: true, agent: { ...agent(NL), sites: [], ...change } } };
    const sites = A.knownSites(state);
    return sites.length ? A.verdict(state, sites[0]) : "no rules";
  };
  assert.strictEqual(kept({ settings_read: false, exit_known: false }), "checking");
  // An older Argus does not say so. It does not know the exit then either.
  assert.strictEqual(kept({ exit_known: false }), "checking");
  assert.strictEqual(kept({ exit_known: true }), "no rules");
  // The last rule was deleted.
  assert.strictEqual(kept({ settings_read: true, exit_known: false }), "no rules");
});

test("a site opens at every checked exit in its countries", () => {
  const dutch = { domain: "github.com", subdomains: true, exits: [], countries: ["NL"] };
  assert.strictEqual(A.verdict(store(agent(NL)), dutch), "open");
  assert.strictEqual(A.verdict(store(agent({ ip: "203.0.113.99", country: "NL" })), dutch), "open");
  assert.strictEqual(A.verdict(store(agent(DE)), dutch), "wrong");
  assert.strictEqual(A.verdict(store(agent(NL, false)), dutch), "checking");
  assert.strictEqual(A.verdict(store(agent({ ip: "203.0.113.7", country: null })), dutch), "wrong");
  // What an older Argus or extension makes of it: no exit fits.
  assert.strictEqual(A.verdict(store(agent(NL)), { ...dutch, countries: undefined }), "wrong");
});

test("a country is typed by its name or code and kept by the form", async (t) => {
  t.mock.method(globalThis, "fetch", async (url) => ({
    json: async () => JSON.parse(fs.readFileSync(path.join(__dirname, "..", url), "utf8")),
  }));
  await A.useLanguage("ru");
  assert.strictEqual(A.countryNamed(" нидерланды "), "NL");
  assert.strictEqual(A.countryNamed("de"), "DE");
  assert.strictEqual(A.countryNamed("EU"), null);
  assert.strictEqual(A.countryNamed("203.0.113.7"), null);
  const rule = { ...github, countries: ["DE", "CH"] };
  assert.strictEqual(A.needs(rule), "203.0.113.7, в стране Германия или в стране Швейцария");
  assert.deepStrictEqual(A.firstNeed({ ...rule, exits: [] }), { text: "Германия", country: "DE", whole: true, more: 1 });
  await A.useLanguage(null);
  const form = A.formFor(rule, null, rich);
  assert.ok(A.sameSite(rule, A.siteFrom(form, rule)));
  form.countries[1].chosen = false;
  assert.deepStrictEqual(A.siteFrom(form, rule).countries, ["DE"]);
  assert.ok(!A.sameSite(rule, A.siteFrom(form, rule)));
});

test("an exit that only this rule names may be a typing error", () => {
  const form = (rule) => A.formFor(rule, null, rich);
  const typo = { ...github, exits: [{ ip: "203.0.113.17", country: null }] };
  assert.strictEqual(A.strangeExit(form(typo), typo, rich).ip, "203.0.113.17");
  assert.strictEqual(A.strangeExit(form(github), github, rich), null);
  // Seen before, or in the rule of an app.
  assert.strictEqual(A.strangeExit(form(slack), slack, rich), null);
  const app = { ...github, exits: [{ ip: "192.0.2.5", country: "FR" }] };
  assert.strictEqual(A.strangeExit(form(app), app, rich), null);
  // In another rule too.
  const twice = { ...rich, sites: [typo, { ...slack, exits: typo.exits }] };
  assert.strictEqual(A.strangeExit(A.formFor(typo, null, twice), typo, twice), null);
});

test("only an address passes for one", () => {
  for (const good of ["203.0.113.7", "2001:db8::1", "::ffff:203.0.113.7"]) assert.ok(A.isAddress(good), good);
  for (const bad of ["203.0.113", "203.0.113.256", "203.0.113.07", "1.2.3.4.5", "abc", "20:3", ":", ""]) {
    assert.ok(!A.isAddress(bad), bad);
  }
});

test("a time is told in words", async (t) => {
  t.mock.method(globalThis, "fetch", async (url) => ({
    json: async () => JSON.parse(fs.readFileSync(path.join(__dirname, "..", url), "utf8")),
  }));
  await A.useLanguage("ru");
  assert.strictEqual(A.ago(1000, 1010), "только что");
  assert.strictEqual(A.ago(1000, 1000 + 125), "2 мин назад");
  assert.strictEqual(A.ago(1000, 1000 + 3 * 3600), "3 ч назад");
  assert.strictEqual(A.ago(1000, 900), "только что");
  assert.strictEqual(A.counted("sites", 1), "1 сайт");
  assert.strictEqual(A.counted("sites", 3), "3 сайта");
  assert.strictEqual(A.counted("sites", 5), "5 сайтов");
  await A.useLanguage(null);
});

test("a site opens only at its exits, and only while the exit is known", () => {
  assert.strictEqual(A.verdict(store(agent(NL)), github), "open");
  assert.strictEqual(A.verdict(store(agent(DE)), github), "wrong");
  assert.strictEqual(A.verdict(store(agent(NL, false)), github), "checking");
  assert.strictEqual(A.verdict(store(null), github), "no_argus");
  assert.strictEqual(A.verdict(store(agent(DE), { offHere: { "github.com": true } }), github), "off_here");
  assert.strictEqual(A.verdict(store(null, { enabled: false }), github), "free");
  assert.ok(A.isClosed("wrong") && A.isClosed("checking") && A.isClosed("no_argus"));
  assert.ok(!A.isClosed("open") && !A.isClosed("off_here") && !A.isClosed("free"));
});

test("the texts are in the language of Argus, then in its last one, then in the browser's", () => {
  const says = (language) => ({ ...agent(NL), language });
  assert.strictEqual(A.pickLanguage(store(says("ru"))), "ru");
  assert.strictEqual(A.pickLanguage(store(says("en"), { language: "ru" })), "en");
  assert.strictEqual(A.pickLanguage(store(null, { language: "ru" })), "ru");
  // An older Argus does not say, and a newer one may know a language we do not have.
  assert.strictEqual(A.pickLanguage(store(agent(NL))), null);
  assert.strictEqual(A.pickLanguage(store(says("de"), { language: "ru" })), "ru");
  assert.strictEqual(A.pickLanguage({}), null);
});

test("every language has a folder, and its texts are filled in like the browser does", async (t) => {
  const locales = path.join(__dirname, "..", "_locales");
  assert.deepStrictEqual(fs.readdirSync(locales).sort(), [...A.LANGUAGES].sort());
  const table = (code) => JSON.parse(fs.readFileSync(path.join(locales, code, "messages.json"), "utf8"));
  const wait = {};
  t.mock.method(globalThis, "fetch", async (url) => {
    const code = url.split("/")[1];
    if (wait[code]) await wait[code];
    return { json: async () => table(code) };
  });
  t.after(() => A.useLanguage(null));

  for (const code of A.LANGUAGES) {
    assert.ok(await A.useLanguage(code));
    assert.ok(!(await A.useLanguage(code)), "nothing changes the second time");
    assert.strictEqual(A.language(), code);
    const expected = table(code).rulesCount.message.replace("$1", "3").replace("$2", "4");
    assert.strictEqual(A.message("rulesCount", ["3", "4"]), expected);
  }

  // A slow load of a language that is no longer wanted does not win.
  await A.useLanguage(null);
  let release;
  wait.en = new Promise((resolve) => (release = resolve));
  const slow = A.useLanguage("en");
  await A.useLanguage("ru");
  release();
  assert.strictEqual(await slow, false);
  assert.strictEqual(A.language(), "ru");

  // Texts that cannot be read leave the old ones, and null means the browser's.
  globalThis.fetch.mock.mockImplementation(async () => Promise.reject(new Error("gone")));
  assert.strictEqual(await A.useLanguage("en"), false);
  assert.strictEqual(A.language(), "ru");
  assert.ok(await A.useLanguage(null));
  assert.strictEqual(A.message("rulesCount"), "rulesCount");
});

test("a refused host is tried again soon, then rarely", () => {
  assert.deepStrictEqual([0, 1, 2, 3, 4, 5, 50].map(A.retryDelay), [5000, 5000, 10000, 20000, 40000, 60000, 60000]);
});

test("a browser that Argus does not protect is named", () => {
  const seen = (browser) => store({ ...agent(NL), browser });
  assert.strictEqual(A.unprotectedBrowser(seen({ name: "chrome.exe", protected: false })), "chrome.exe");
  assert.strictEqual(A.unprotectedBrowser(seen({ name: "firefox.exe", protected: true })), null);
  // An older Argus does not say, and without Argus nothing is known.
  assert.strictEqual(A.unprotectedBrowser(seen(undefined)), null);
  assert.strictEqual(A.unprotectedBrowser(store(null)), null);
});

test("rules from the last contact close sites while Argus is away", () => {
  const away = { enabled: true, link: { connected: false, agent: null }, known: { sites: [github] } };
  assert.deepStrictEqual(A.knownSites(away), [github]);
  assert.strictEqual(A.verdict(away, github), "no_argus");
});

test("the closing rules match the site and nothing else", () => {
  const page = "chrome-extension://abc/blocked.html";
  const rules = A.blockRules([github, slack], page);
  assert.deepStrictEqual(rules.map((r) => r.id), [1, 2, 3, 4]);
  const main = new RegExp(rules[0].condition.regexFilter);
  const rest = new RegExp(rules[1].condition.regexFilter);
  for (const url of [
    "https://github.com",
    "https://github.com/",
    "http://gist.github.com/x?y#z",
    "https://user@github.com:8443/a",
  ]) {
    assert.ok(main.test(url), url);
  }
  for (const url of ["https://notgithub.com/", "https://github.com.example/", "https://example.com/?u=github.com"]) {
    assert.ok(!main.test(url), url);
  }
  assert.ok(rest.test("wss://live.github.com/socket"));
  assert.strictEqual(rules[0].action.redirect.regexSubstitution, page + "#\\0");
  assert.deepStrictEqual(rules[1].condition.excludedResourceTypes, ["main_frame"]);
  const exact = new RegExp(rules[2].condition.regexFilter);
  assert.ok(exact.test("https://app.slack.com/client"));
  assert.ok(!exact.test("https://files.app.slack.com/"));
  assert.ok(!exact.test("https://slack.com/"));
});

test("a site that may open stays open below a closed one", () => {
  const gist = { domain: "gist.github.com", subdomains: false, exits: [DE] };
  const rules = A.blockRules([github], "page", [gist, slack]);
  // Nothing for slack, which no closed site covers.
  assert.strictEqual(rules.length, 4);
  const allows = rules.filter((rule) => rule.action.type === "allow");
  assert.deepStrictEqual(allows.map((rule) => Boolean(rule.condition.resourceTypes)), [true, false]);
  for (const rule of allows) {
    assert.ok(rule.priority > rules[0].priority);
    assert.ok(new RegExp(rule.condition.regexFilter).test("https://gist.github.com/x"));
    assert.ok(!new RegExp(rule.condition.regexFilter).test("https://github.com/x"));
  }
  assert.strictEqual(new Set(rules.map((rule) => rule.id)).size, 4);
  // The other way round, the closed one wins below the open one.
  assert.strictEqual(A.blockRules([gist], "page", [github]).length, 2);
});

test("a subdomain belongs to the name it is known by", () => {
  assert.strictEqual(A.baseDomain("app.slack.com"), "slack.com");
  assert.strictEqual(A.baseDomain("slack.com"), "slack.com");
  assert.strictEqual(A.baseDomain("www.bbc.co.uk"), "bbc.co.uk");
  assert.strictEqual(A.baseDomain("192.0.2.1"), "192.0.2.1");
  assert.strictEqual(A.baseDomain("localhost"), "localhost");
});

test("only web pages have a host", () => {
  assert.strictEqual(A.hostOf("https://GitHub.com/x"), "github.com");
  assert.strictEqual(A.hostOf("chrome://extensions"), null);
  assert.strictEqual(A.hostOf("not a url"), null);
});

test("the flags are in the order of the sheet", () => {
  const codes = fs.readFileSync(path.join(__dirname, "../../assets/flags.txt"), "utf8").split(/\s+/).filter(Boolean);
  assert.deepStrictEqual(A.FLAG_CODES, codes);
});

test("both languages have the same texts", () => {
  const read = (lang) => JSON.parse(fs.readFileSync(path.join(__dirname, `../_locales/${lang}/messages.json`), "utf8"));
  const en = read("en");
  const ru = read("ru");
  assert.deepStrictEqual(Object.keys(ru).sort(), Object.keys(en).sort());
  for (const key of Object.keys(en)) {
    const places = (text) => (text.match(/\$\d/g) || []).sort().join();
    assert.strictEqual(places(ru[key].message), places(en[key].message), key);
  }
});
