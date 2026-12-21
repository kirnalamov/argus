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
