// States for a look at the design without a browser: open popup.html?demo=wrong or
// blocked.html?demo=checking from a local web server. The extension never uses them.
"use strict";

globalThis.ArgusDemo = function (name) {
  const now = Math.floor(Date.now() / 1000);
  const language = new URLSearchParams(location.search).get("lang") || "ru";
  const NL = { ip: "203.0.113.7", country: "NL" };
  const DE = { ip: "198.51.100.24", country: "DE" };
  /** One number away from NL, as a typing error makes it. */
  const TYPO = { ip: "203.0.113.17", country: null };
  const sites = [
    { domain: "github.com", subdomains: true, exits: [NL] },
    { domain: "figma.com", subdomains: true, exits: [DE] },
    { domain: "notion.so", subdomains: true, exits: [NL] },
    { domain: "bank.example", subdomains: true, exits: [NL] },
  ];
  const agent = (exit, status = "protected") => ({
    version: "0.3.2",
    status,
    reason: null,
    route: { kind: "tunnel", name: "wg0" },
    exit,
    exit_known: status === "protected",
    exit_checked: now - 125,
    settings_read: true,
    sites,
    exits: [NL, { ...DE, seen: now - 3 * 3600 - 60 }],
    language,
  });
  const base = { enabled: true, language, offHere: { "notion.so": true }, known: { sites, exits: [NL, DE] } };
  const states = {
    open: { ...base, link: { connected: true, agent: agent(NL), problem: null } },
    wrong: { ...base, link: { connected: true, agent: agent(NL), problem: null } },
    checking: { ...base, link: { connected: true, agent: agent(NL, "checking"), problem: null } },
    off: { ...base, link: { connected: false, agent: null, problem: "not_running" } },
    nohost: { ...base, link: { connected: false, agent: null, problem: { host: "Specified native messaging host not found." } } },
    refused: {
      ...base,
      link: {
        connected: false,
        agent: null,
        problem: { refused: "C:\\Downloads\\Argus.exe \u2014 \u043d\u0435 \u0442\u043e\u0442 Argus, \u043a\u043e\u0442\u043e\u0440\u044b\u0439 \u0441\u0435\u0439\u0447\u0430\u0441 \u0440\u0430\u0431\u043e\u0442\u0430\u0435\u0442" },
      },
    },
    unprotected: {
      ...base,
      link: { connected: true, agent: { ...agent(NL), browser: { name: "chrome.exe", protected: false } }, problem: null },
    },
    disabled: { ...base, enabled: false, link: { connected: true, agent: agent(NL), problem: null } },
    typo: {
      ...base,
      link: {
        connected: true,
        agent: {
          ...agent(NL),
          sites: [{ ...sites[0], exits: [TYPO] }, ...sites.slice(1)],
          exits: [NL, { ...DE, seen: now - 3 * 3600 - 60 }, TYPO],
        },
        problem: null,
      },
    },
    country: {
      ...base,
      link: {
        connected: true,
        agent: {
          ...agent(NL),
          sites: [
            { ...sites[0], exits: [], countries: ["NL"] },
            { ...sites[1], countries: ["CH", "FR"] },
            ...sites.slice(2),
          ],
        },
        problem: null,
      },
    },
    unread: {
      ...base,
      link: {
        connected: true,
        agent: { ...agent(NL, "failed"), exit: null, sites: [], exits: [], settings_read: false },
        problem: null,
      },
    },
    cookies: {
      ...base,
      settings: { "github.com": { cookies: "block", location: "block" } },
      link: { connected: true, agent: agent(NL), problem: null },
    },
    muted: { ...base, notices: false, link: { connected: true, agent: agent(NL), problem: null } },
    empty: { enabled: true, link: { connected: true, agent: { ...agent(NL), sites: [] }, problem: null } },
  };
  // The form of a rule, on top of the state with the right exit.
  const wider = { domain: "github.com", subdomains: true, exits: [NL, DE] };
  const edit = (state, error) => ({ edit: { change: { old: "github.com", new: wider }, state, error } });
  Object.assign(states, {
    add: states.open,
    edit: states.open,
    edit_typo: states.typo,
    edit_country: states.country,
    edit_cookies: states.cookies,
    delete: states.open,
    asking: { ...states.open, ...edit("asking", null) },
    failed: {
      ...states.open,
      ...edit("failed", language === "ru" ? "в окне Argus отказали" : "refused in the window of Argus"),
    },
  });
  return structuredClone(states[name] || states.open);
};

/** Opens the part of the popup that a state is about. */
globalThis.ArgusDemo.show = function (name, popup) {
  if (name === "add") popup.openForm(null);
  if (["edit", "edit_typo", "edit_country", "edit_cookies", "delete"].includes(name)) popup.openForm(popup.sites()[0]);
  if (name === "delete") popup.askToDelete(true);
};
