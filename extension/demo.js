// States for a look at the design without a browser: open popup.html?demo=wrong or
// blocked.html?demo=checking from a local web server. The extension never uses them.
"use strict";

globalThis.ArgusDemo = function (name) {
  const language = new URLSearchParams(location.search).get("lang") || "ru";
  const NL = { ip: "203.0.113.7", country: "NL" };
  const DE = { ip: "198.51.100.24", country: "DE" };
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
    sites,
    exits: [NL, DE],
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
    empty: { enabled: true, link: { connected: true, agent: { ...agent(NL), sites: [] }, problem: null } },
  };
  return structuredClone(states[name] || states.open);
};
