// The popup: the state of Argus, this site, the rules, and a new rule.
"use strict";

const A = globalThis.Argus;
const api = A.api;
const t = A.message;
const $ = (id) => document.getElementById(id);

/** Opened as a plain page, for a look at the design: popup.html?demo=wrong. */
const DEMO = !(api && api.storage) ? new URLSearchParams(location.search).get("demo") || "open" : null;

let store = {};
let host = null;
let translated = false;
let exitsInForm = [];

function element(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

function translateStatic() {
  for (const node of document.querySelectorAll("[data-i18n]")) node.textContent = t(node.dataset.i18n);
  for (const node of document.querySelectorAll("[data-i18n-label]")) {
    node.setAttribute("aria-label", t(node.dataset.i18nLabel));
    node.title = t(node.dataset.i18nLabel);
  }
  for (const node of document.querySelectorAll("[data-i18n-region]")) {
    node.setAttribute("aria-label", t(node.dataset.i18nRegion));
  }
  document.documentElement.lang = t("lang");
}

function exitLine(exit, height) {
  const line = element("span", "with-flag numbers");
  line.append(A.flag(exit.country, height), exit.ip);
  return line;
}

function switchFor(site, checked, disabled) {
  const button = element("button", "switch");
  button.type = "button";
  button.setAttribute("role", "switch");
  button.setAttribute("aria-checked", String(checked));
  button.setAttribute("aria-label", t("ruleFor", [site.domain]));
  button.disabled = disabled;
  const track = element("span", "track");
  track.append(element("span", "knob"));
  button.append(track);
  button.addEventListener("click", () => setOffHere(site.domain, checked));
  return button;
}

async function save(change) {
  if (DEMO) {
    Object.assign(store, change);
    render();
    return;
  }
  await api.storage.local.set(change);
}

function setOffHere(domain, off) {
  const offHere = { ...(store.offHere || {}) };
  if (off) offHere[domain] = true;
  else delete offHere[domain];
  save({ offHere });
}

function send(message) {
  if (DEMO) return Promise.resolve({ error: null });
  return api.runtime.sendMessage(message);
}

function render() {
  const enabled = store.enabled !== false;
  const link = store.link || {};
  const agent = link.connected ? link.agent : null;
  const sites = A.knownSites(store);

  // The power button and what it says.
  const unprotected = enabled ? A.unprotectedBrowser(store) : null;
  const tone = !enabled ? "grey" : !agent ? "red" : agent.exit_known && !unprotected ? "green" : "amber";
  const power = $("power");
  power.dataset.tone = tone;
  power.setAttribute("aria-pressed", String(enabled));
  power.setAttribute("aria-label", t(enabled ? "turnOff" : "turnOn"));
  power.title = t(enabled ? "turnOff" : "turnOn");
  $("power-title").textContent = !enabled ? t("extensionOff") : !agent ? t("noArgus") : t("extensionOn");
  const exitLabel = $("power-exit");
  exitLabel.replaceChildren();
  exitLabel.hidden = !(enabled && agent && agent.exit);
  if (!exitLabel.hidden) exitLabel.append(A.flag(agent.exit.country), agent.exit.ip);
  let note;
  if (!enabled) note = t("extensionOffNote");
  else if (!agent) note = t("noArgusNote");
  else if (agent.exit_known) {
    note = [A.countryName(agent.exit.country), A.routeText(agent.route)].filter(Boolean).join(" · ");
  } else note = A.holdText(store);
  $("power-note").textContent = note;

  const warning = $("unprotected");
  warning.hidden = !unprotected;
  if (unprotected) warning.textContent = t("browserUnprotected", [unprotected]);

  // Without Argus.
  const panel = $("no-argus");
  panel.hidden = !enabled || Boolean(agent);
  if (!panel.hidden) renderNoArgus(link.problem);

  // This site.
  const siteSection = $("this-site");
  siteSection.hidden = !host || (enabled && !agent);
  siteSection.classList.toggle("dim", !enabled);
  if (!siteSection.hidden) renderSite(sites, enabled, agent);

  // The rules.
  const rulesSection = $("rules-section");
  rulesSection.classList.toggle("dim", !enabled);
  const on = sites.filter((site) => !(store.offHere || {})[site.domain]).length;
  $("rules-title").textContent = sites.length ? t("rulesCount", [String(on), String(sites.length)]) : t("rules");
  const list = $("rules");
  list.replaceChildren(...sites.map((site) => ruleRow(site, enabled)));
  $("no-rules").hidden = sites.length > 0;
  $("rules-note").textContent = !agent && sites.length ? t("rulesFromLastContact") : t("offHereNote");
  $("rules-note").hidden = sites.length === 0;
  const add = $("add-button");
  add.disabled = !agent;
  add.title = agent ? "" : t("addNeedsArgus");
}

function renderNoArgus(problem) {
  const text = $("no-argus-text");
  const code = $("no-argus-code");
  const button = $("no-argus-button");
  code.hidden = true;
  button.hidden = false;
  if (!problem) {
    text.textContent = t("connecting");
    button.hidden = true;
  } else if (problem.host !== undefined) {
    // The browser could not start Argus.exe as the host.
    text.textContent = t("hostMissing");
    code.textContent = problem.host;
    code.hidden = !problem.host;
    button.textContent = t("tryAgain");
    button.onclick = () => send({ type: "connect" });
  } else if (problem === "untrusted") {
    text.textContent = t("untrusted");
    button.hidden = true;
  } else if (problem.refused) {
    text.textContent = t("refused");
    code.textContent = problem.refused;
    code.hidden = false;
    button.textContent = t("tryAgain");
    button.onclick = () => send({ type: "connect" });
  } else if (problem.failed) {
    text.textContent = t("noArgusText");
    code.textContent = problem.failed;
    code.hidden = false;
    button.textContent = t("startArgus");
    button.onclick = () => send({ type: "open_argus" });
  } else {
    text.textContent = t("noArgusText");
    button.textContent = t("startArgus");
    button.onclick = () => send({ type: "open_argus" });
  }
}

function renderSite(sites, enabled, agent) {
  const card = element("div", "card");
  const site = A.ruleFor(sites, host);
  const row = element("div", "card-row");
  const text = element("div", "card-text");
  text.append(element("span", "card-name", host));
  row.append(text);
  card.append(row);
  if (!site) {
    text.append(element("span", "muted", t("noRuleHere")));
    const add = element("button", "small-button", t("addRule"));
    add.type = "button";
    add.disabled = !agent;
    add.addEventListener("click", () => openForm(host));
    row.append(add);
    card.style.paddingRight = "10px";
    $("site-card").replaceChildren(card);
    return;
  }
  const verdict = A.verdict(store, site);
  const need = element("span", "with-flag soft numbers");
  const first = site.exits[0];
  if (first) {
    need.append(A.flag(first.country), t("needsExit", [first.ip]));
    if (site.exits.length > 1) need.append(" " + t("andMore", [String(site.exits.length - 1)]));
  } else {
    need.textContent = t("noExits");
  }
  text.append(need);
  row.append(switchFor(site, verdict !== "off_here", !enabled));

  let words = {
    open: ["green", "siteOpen"],
    wrong: ["amber", "siteWrong"],
    checking: ["amber", "siteChecking"],
    no_argus: ["amber", "siteNoArgus"],
    off_here: ["muted", "siteOffHere"],
    free: ["muted", "siteFree"],
  }[verdict];
  if (verdict === "open" && A.unprotectedBrowser(store)) words = ["amber", "siteOpenUnprotected"];
  card.dataset.tone = words[0] === "muted" ? "" : words[0];
  const line = element("span", "card-verdict");
  line.dataset.tone = words[0];
  if (words[1] === "siteOpen") {
    line.insertAdjacentHTML(
      "beforeend",
      '<svg aria-hidden="true" width="14" height="14" viewBox="0 0 14 14" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="m3 7.5 2.5 2.5L11 4.5"/></svg>',
    );
  }
  line.append(t(words[1]));
  if (verdict === "wrong") {
    card.append(row, line, element("p", "", t("switchExit", [site.exits.map((e) => e.ip).join(", ")])));
  } else {
    text.append(line);
  }
  $("site-card").replaceChildren(card);
}

function ruleRow(site, enabled) {
  const verdict = A.verdict(store, site);
  const row = element("div", "row");
  const text = element("div", "row-text");
  text.append(element("span", "row-name" + (verdict === "off_here" ? " off" : ""), site.domain));
  const detail = element("span", "row-detail with-flag numbers");
  const first = site.exits[0];
  if (first) detail.append(A.flag(first.country), first.ip + (site.exits.length > 1 ? " +" + (site.exits.length - 1) : ""));
  const word = { open: "fits", wrong: "closed", checking: "waits", no_argus: "closed", off_here: "offHere" }[verdict];
  if (word) {
    const tail = element("span", A.isClosed(verdict) ? "closed" : "", " · " + t(word));
    detail.append(tail);
  }
  text.append(detail);
  row.append(text, switchFor(site, verdict !== "off_here", !enabled));
  return row;
}

// A new rule.

function openForm(prefill) {
  $("main-view").hidden = true;
  $("add-view").hidden = false;
  $("site").value = prefill || "";
  $("add-error").hidden = true;
  $("add-ip").hidden = true;
  const agent = store.link && store.link.agent;
  const current = agent && agent.exit_known && agent.exit ? agent.exit.ip : null;
  exitsInForm = ((agent && agent.exits) || []).map((exit) => ({ ...exit, chosen: exit.ip === current, now: exit.ip === current }));
  renderScope();
  renderExits();
  $("site").focus();
}

function closeForm() {
  $("add-view").hidden = true;
  $("main-view").hidden = false;
}

function typedHost() {
  const value = $("site").value.trim().toLowerCase();
  return A.hostOf(value.includes("://") ? value : "https://" + value) || value;
}

function renderScope() {
  const typed = typedHost() || "example.com";
  const base = A.baseDomain(typed);
  $("scope-all").textContent = t("scopeAll", [base]);
  $("scope-all-detail").textContent = t("scopeAllDetail", ["app." + base]);
  $("scope-one").textContent = t("scopeOne", [typed]);
}

function renderExits() {
  const box = $("exits");
  for (const old of box.querySelectorAll(".exit-choice")) old.remove();
  const before = $("add-ip");
  for (const exit of exitsInForm) {
    const label = element("label", "choice center exit-choice");
    const box = element("input");
    box.type = "checkbox";
    box.checked = exit.chosen;
    box.addEventListener("change", () => (exit.chosen = box.checked));
    label.append(box, A.flag(exit.country, 14), element("span", "choice-ip numbers", exit.ip));
    if (exit.now) label.append(element("span", "badge", t("now")));
    before.before(label);
  }
}

function addTypedIp() {
  const ip = $("new-ip").value.trim();
  if (!ip) return;
  if (!/^[0-9.]+$/.test(ip) && !ip.includes(":")) {
    showError(t("notAnAddress", [ip]));
    return;
  }
  const known = exitsInForm.find((exit) => exit.ip === ip);
  if (known) known.chosen = true;
  else exitsInForm.push({ ip, country: null, chosen: true, now: false });
  $("new-ip").value = "";
  $("add-ip").hidden = true;
  $("add-error").hidden = true;
  renderExits();
}

function showError(text) {
  const error = $("add-error");
  error.textContent = text;
  error.hidden = false;
}

async function submit(event) {
  event.preventDefault();
  if (!$("add-ip").hidden && $("new-ip").value.trim()) addTypedIp();
  const typed = typedHost();
  if (!typed) {
    showError(t("needsDomain"));
    return;
  }
  const all = document.querySelector('input[name="scope"]:checked').value === "all";
  const exits = exitsInForm.filter((exit) => exit.chosen).map(({ ip, country }) => ({ ip, country }));
  if (exits.length === 0) {
    showError(t("needsExitChoice"));
    return;
  }
  const site = { domain: all ? A.baseDomain(typed) : typed, subdomains: all, exits };
  const button = $("add-submit");
  button.disabled = true;
  try {
    const reply = await send({ type: "add_site", site });
    if (reply && reply.error) showError(reply.error);
    else closeForm();
  } catch (error) {
    showError(String(error && error.message));
  } finally {
    button.disabled = false;
  }
}

// Start.

async function load() {
  if (!DEMO) store = await api.storage.local.get(["enabled", "offHere", "link", "known", "language"]);
  // The language of Argus, not of the browser; the texts follow when it changes.
  if ((await A.useLanguage(A.pickLanguage(store))) || !translated) {
    translated = true;
    translateStatic();
    if (!$("add-view").hidden) {
      renderScope();
      renderExits();
    }
  }
  render();
}

async function currentHost() {
  if (DEMO) return DEMO === "wrong" ? "figma.com" : "github.com";
  const [tab] = await api.tabs.query({ active: true, currentWindow: true });
  if (!tab || !tab.url) return null;
  const blocked = api.runtime.getURL("blocked.html");
  // In place of a closed site, the site is the one it stands for.
  const url = tab.url.startsWith(blocked) ? tab.url.slice(tab.url.indexOf("#") + 1) : tab.url;
  return A.hostOf(url);
}

async function start() {
  if (DEMO) store = globalThis.ArgusDemo(DEMO);
  host = await currentHost();
  $("power").addEventListener("click", () => save({ enabled: store.enabled === false }));
  $("open-argus").addEventListener("click", () => send({ type: "open_argus" }));
  $("add-button").addEventListener("click", () => openForm(host));
  $("back").addEventListener("click", closeForm);
  $("cancel").addEventListener("click", closeForm);
  $("site").addEventListener("input", renderScope);
  $("other-ip").addEventListener("click", () => {
    $("add-ip").hidden = false;
    $("new-ip").focus();
  });
  $("new-ip-add").addEventListener("click", addTypedIp);
  $("new-ip").addEventListener("keydown", (event) => {
    if (event.key === "Enter") {
      event.preventDefault();
      addTypedIp();
    }
  });
  $("add-form").addEventListener("submit", submit);
  if (!DEMO) {
    api.storage.onChanged.addListener((changes, area) => area === "local" && load());
    send({ type: "connect" }).catch(() => {});
  }
  await load();
}

start();
