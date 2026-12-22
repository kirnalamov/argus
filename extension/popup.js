// The popup: the state of Argus, this site, the rules, and the form of a rule.
"use strict";

const A = globalThis.Argus;
const api = A.api;
const t = A.message;
const $ = (id) => document.getElementById(id);

/** Opened as a plain page, for a look at the design: popup.html?demo=wrong. */
const DEMO = !(api && api.storage) ? new URLSearchParams(location.search).get("demo") || "open" : null;

/** What the popup shows of the extension's storage. */
const STORED = ["enabled", "offHere", "link", "known", "language", "edit", "settings", "notices"];
let store = {};
let host = null;
let translated = false;
/** The form while it is open: { rule, exits, countries }, where `rule` is the one being edited. */
let form = null;
/** Whether the browser can set cookies and the like for single sites. */
const CAN_SET = DEMO ? new URLSearchParams(location.search).get("browser") !== "firefox" : A.canSet();
/** Whether the person has allowed the extension to do it. */
let allowed = Boolean(DEMO);
/** The person has left the form although Argus still asks. */
let leftWaiting = false;

const ICONS = {
  check:
    '<svg aria-hidden="true" width="14" height="14" viewBox="0 0 14 14" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="m3 7.5 2.5 2.5L11 4.5"/></svg>',
  warning:
    '<svg aria-hidden="true" width="16" height="16" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M8 2 14.5 13.5h-13z"/><path d="M8 6.5v3"/><path d="M8 11.6v.1"/></svg>',
  lock:
    '<svg aria-hidden="true" class="lock" width="16" height="16" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="7" width="10" height="7" rx="1.5"/><path d="M5.5 7V5a2.5 2.5 0 0 1 5 0v2"/></svg>',
  cookies:
    '<svg aria-hidden="true" width="14" height="14" viewBox="0 0 14 14" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"><path d="M12.4 7.6A5.5 5.5 0 1 1 6.4 1.6a2 2 0 0 0 2.4 2.4 2 2 0 0 0 3.6 3.6z"/><path d="M5 6h.01M7.5 9h.01M4.6 9.4h.01"/></svg>',
  location:
    '<svg aria-hidden="true" width="14" height="14" viewBox="0 0 14 14" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M7 12.8s4-3.7 4-7a4 4 0 0 0-8 0c0 3.3 4 7 4 7z"/><circle cx="7" cy="5.8" r="1.4"/></svg>',
  pencil:
    '<svg aria-hidden="true" class="pencil" width="14" height="14" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M10.5 3 13 5.5 5.5 13H3v-2.5z"/></svg>',
};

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

/** The text of a rule, which opens the rule in the form. */
function opener(site, className) {
  const agent = store.link && store.link.connected && store.link.agent;
  const button = element("button", className);
  button.type = "button";
  button.disabled = !agent;
  button.title = agent ? t("editRule", [site.domain]) : t("addNeedsArgus");
  button.addEventListener("click", () => openForm(site));
  return button;
}

/** The exits of a rule in one line. */
function exitsInShort(site) {
  const need = A.firstNeed(site);
  return need ? need.text + (need.more ? " +" + need.more : "") : t("noExits");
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
  renderNote();

  const warning = $("unprotected");
  warning.hidden = !unprotected;
  if (unprotected) $("unprotected-short").textContent = t("unprotectedShort", [unprotected]);

  const notices = store.notices !== false;
  $("notices").setAttribute("aria-pressed", String(notices));
  $("notices").setAttribute("aria-label", t("notices"));
  $("notices").title = t(notices ? "noticesOn" : "noticesOff");

  // Without Argus.
  $("logo").classList.toggle("asleep", enabled && !agent);
  const panel = $("no-argus");
  panel.hidden = !enabled || Boolean(agent);
  if (!panel.hidden) renderNoArgus(link.problem);

  // This site.
  const siteSection = $("this-site");
  siteSection.hidden = !host || (enabled && !agent);
  siteSection.classList.toggle("dim", !enabled);
  if (!siteSection.hidden) renderSite(sites, enabled, agent);

  // The rules.
  $("rules-section").classList.toggle("dim", !enabled);
  if (enabled && !agent) renderClosed(sites, link.problem);
  else renderRules(sites, enabled, agent);
}

/** The line under the exit. The name of the tunnel is there only if it fits. */
function renderNote() {
  const line = $("power-note");
  const agent = store.link && store.link.connected ? store.link.agent : null;
  line.classList.remove("one-line");
  line.title = "";
  if (store.enabled === false) line.textContent = t("extensionOffNote");
  else if (!agent) line.textContent = t("noArgusNote");
  else if (!agent.exit_known) line.textContent = A.holdText(store);
  else {
    const checked = agent.exit_checked ? t("exitChecked", [A.ago(agent.exit_checked)]) : "";
    const parts = [A.countryName(agent.exit.country), checked].filter(Boolean);
    const route = A.routeText(agent.route);
    line.title = route;
    line.classList.add("one-line");
    line.textContent = [parts[0], route, ...parts.slice(1)].filter(Boolean).join(" · ");
    if (line.scrollWidth > line.clientWidth) line.textContent = parts.join(" · ");
    line.classList.remove("one-line");
  }
}

function renderRules(sites, enabled, agent) {
  const on = sites.filter((site) => !(store.offHere || {})[site.domain]).length;
  $("rules-title").textContent = sites.length ? t("rulesCount", [String(on), String(sites.length)]) : t("rules");
  $("closed-count").hidden = true;
  $("rules").classList.remove("short");
  $("rules").replaceChildren(...sites.map((site) => ruleRow(site, enabled)));
  $("no-rules").hidden = sites.length > 0;
  $("rules-note").textContent = agent ? t("offHereNote") : t("rulesFromLastContact");
  $("rules-note").hidden = sites.length === 0;
  const add = $("add-button");
  add.hidden = false;
  add.disabled = !agent;
  add.title = agent ? "" : t("addNeedsArgus");
}

/** Without Argus: the sites that are closed until it answers. */
function renderClosed(sites, problem) {
  const off = sites.filter((site) => A.verdict(store, site) === "off_here").map((site) => site.domain);
  const closed = sites.filter((site) => !off.includes(site.domain));
  $("rules-title").textContent = t(problem === "not_running" ? "closedUntilStart" : "closedWithoutArgus");
  const count = $("closed-count");
  count.hidden = false;
  count.textContent = A.counted("sites", closed.length);
  $("rules").classList.add("short");
  $("rules").replaceChildren(
    ...closed.map((site) => {
      const row = element("div", "row closed-row");
      row.insertAdjacentHTML("beforeend", ICONS.lock);
      const text = element("div", "row-text");
      const detail = element("span", "row-detail with-flag numbers");
      const need = A.firstNeed(site);
      if (need) detail.append(A.flag(need.country));
      detail.append(exitsInShort(site));
      text.append(element("span", "row-name", site.domain), detail);
      row.append(text);
      return row;
    }),
  );
  $("no-rules").hidden = true;
  const notes = [t("rulesFromLastContact")];
  if (off.length) notes.push(t(off.length === 1 ? "openOffHereOne" : "openOffHereMany", [off.join(", ")]));
  $("rules-note").textContent = notes.join(" ");
  $("rules-note").hidden = sites.length === 0;
  $("rules-section").hidden = false;
  $("add-button").hidden = true;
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
    add.addEventListener("click", () => openForm(null));
    row.append(add);
    card.style.paddingRight = "10px";
    $("site-card").replaceChildren(card);
    return;
  }
  const verdict = A.verdict(store, site);
  const open = opener(site, "card-text card-open");
  open.append(...text.childNodes);
  text.replaceWith(open);
  if (site.domain !== host) open.append(element("span", "muted small-text", t("byRuleFor", [site.domain])));
  const need = element("span", "with-flag soft numbers");
  const first = A.firstNeed(site);
  if (first) {
    const words = first.whole ? t("inCountry", [first.text]) : first.text;
    need.append(A.flag(first.country), t("needsExit", [words]));
    if (first.more) need.append(" " + t("andMore", [String(first.more)]));
  } else {
    need.textContent = t("noExits");
  }
  open.append(need);
  open.insertAdjacentHTML("beforeend", ICONS.pencil);
  row.append(switchFor(site, !(store.offHere || {})[site.domain], !enabled));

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
  if (words[0] !== "muted") line.insertAdjacentHTML("beforeend", words[0] === "green" ? ICONS.check : ICONS.warning);
  line.append(t(words[1]));
  if (verdict === "wrong") {
    card.classList.add("roomy");
    card.append(line, element("p", "", t(A.countriesOf(site).length ? "switchExitCountry" : "switchExit", [A.needs(site)])));
  } else {
    open.append(line);
    if (CAN_SET && enabled && verdict !== "off_here") card.append(siteChips(site));
  }
  $("site-card").replaceChildren(card);
}

// What a rule also sets in this browser. Argus has no part in it.

/** What the chips say for each setting; "" is the browser's own. */
const CHIP_TEXTS = {
  cookies: { "": "cookiesAllowed", session_only: "cookiesUntilClosed", block: "cookiesBlocked" },
  location: { "": "locationAsks", block: "locationBlocked" },
};

/**
 * Asks the browser for the permission if it is missing. The browser asks the person only
 * right after a click, so nothing may be waited for before.
 */
function askPermission() {
  if (allowed) return Promise.resolve(true);
  return api.permissions.request({ permissions: ["contentSettings"] }).then(
    (yes) => (allowed = yes),
    () => false,
  );
}

/** The settings of the site on its card, each switched by a click. */
function siteChips(site) {
  const chips = element("div", "chips");
  for (const kind of Object.keys(A.SETTINGS)) {
    const now = A.settingFor(store, host, kind);
    const chip = element("button", "chip", t(CHIP_TEXTS[kind][now ? now.value : ""]));
    chip.type = "button";
    chip.setAttribute("aria-pressed", String(Boolean(now)));
    chip.insertAdjacentHTML("afterbegin", ICONS[kind]);
    if (now && now.site.domain !== site.domain) {
      // Set by a wider rule: changing this one would not lift it.
      chip.disabled = true;
      chip.title = t("byRuleFor", [now.site.domain]);
    } else {
      chip.title = now ? (kind === "cookies" ? t("cookiesKept") : "") : t("asInBrowser");
      chip.addEventListener("click", () => flip(site, kind, now ? null : "block"));
    }
    chips.append(chip);
  }
  return chips;
}

async function flip(site, kind, value) {
  const before = store.settings;
  const asked = value ? askPermission() : Promise.resolve(true);
  // The browser may close the popup while it asks, so the wish is written down at once.
  // It has no effect without the permission.
  const own = { ...((before || {})[site.domain] || {}), [kind]: value };
  await save({ settings: A.withSettings(before, site.domain, own) });
  if (!(await asked)) await save({ settings: before || {} });
}

/** The settings as the form says them. */
function chosenSettings() {
  return CAN_SET ? Object.fromEntries(Object.keys(A.SETTINGS).map((kind) => [kind, $(kind).value || null])) : {};
}

function settingsChanged() {
  const own = (form.rule && (store.settings || {})[form.rule.domain]) || {};
  return CAN_SET && Object.entries(chosenSettings()).some(([kind, value]) => value !== (own[kind] || null));
}

/** What Argus is asking about, or null. */
function askedAbout() {
  const edit = store.edit;
  if (!edit || edit.state !== "asking") return null;
  return edit.change.old || (edit.change.new && edit.change.new.domain);
}

function ruleRow(site, enabled) {
  const verdict = A.verdict(store, site);
  const row = element("div", "row");
  const text = opener(site, "row-text row-open");
  text.append(element("span", "row-name" + (verdict === "off_here" ? " off" : ""), site.domain));
  const detail = element("span", "row-detail with-flag numbers");
  const waits = askedAbout() === site.domain;
  if (waits || A.isClosed(verdict)) detail.dataset.tone = "amber";
  else if (verdict === "open") detail.dataset.tone = "green";
  const need = A.firstNeed(site);
  if (need) detail.append(A.flag(need.country));
  const word = { open: "fits", wrong: "closed", checking: "waits", no_argus: "closed", off_here: "offHere" }[verdict];
  detail.append([exitsInShort(site), waits ? t("waitsForArgus") : word && t(word)].filter(Boolean).join(" · "));
  text.append(detail);
  text.insertAdjacentHTML("beforeend", ICONS.pencil);
  row.append(text, switchFor(site, !(store.offHere || {})[site.domain], !enabled));
  return row;
}

// The form of a rule.

/**
 * Opens the form for a rule, or for a new one. `change` and `settings` are an edit made
 * before.
 */
function openForm(rule, change, settings) {
  const agent = store.link && store.link.agent;
  const start = A.formFor(rule, change ? null : host, agent);
  form = { rule: rule || null, exits: start.exits, countries: start.countries };
  let { typed, all } = start;
  const wanted = change && change.new;
  if (wanted) {
    ({ domain: typed, subdomains: all } = wanted);
    for (const exit of form.exits) exit.chosen = false;
    for (const exit of wanted.exits) choose(exit.ip, exit.country);
    for (const country of form.countries) country.chosen = false;
    for (const code of A.countriesOf(wanted)) chooseCountry(code);
  }
  $("main-view").hidden = true;
  $("add-view").hidden = false;
  $("form-title").textContent = t(rule ? "changeRule" : "newRule");
  $("add-submit").textContent = t(rule ? "save" : "add");
  $("site").value = typed;
  document.querySelector(`input[name="scope"][value="${all ? "all" : "one"}"]`).checked = true;
  $("add-error").hidden = true;
  $("add-ip").hidden = true;
  $("delete-box").hidden = !rule;
  $("settings").hidden = !CAN_SET;
  for (const kind of Object.keys(A.SETTINGS)) {
    $(kind).value = (settings ? settings[kind] : rule && A.ownSetting(store, rule, kind)) || "";
  }
  askToDelete(false);
  setWaiting(false);
  renderScope();
  renderExits();
  $("form-body").scrollTop = 0;
  if (rule) $("form-title").focus();
  else $("site").focus();
}

function closeForm() {
  form = null;
  $("add-view").hidden = true;
  $("main-view").hidden = false;
  render();
}

/** Leaves the form. Argus goes on asking, if it asks. */
function leaveForm() {
  leftWaiting = !$("waiting").hidden;
  if (!DEMO && store.edit && store.edit.state === "draft") api.storage.local.remove("edit");
  closeForm();
}

/** While Argus asks, the form shows what it asks about and cannot be changed. */
function setWaiting(waiting) {
  $("waiting").hidden = !waiting;
  if (waiting) $("delete-ask").hidden = true;
  $("actions").hidden = waiting || !$("delete-ask").hidden;
  $("form-body").inert = waiting;
  $("form-body").classList.toggle("dim", waiting);
}

function typedHost() {
  const value = $("site").value.trim().toLowerCase();
  return A.hostOf(value.includes("://") ? value : "https://" + value) || value;
}

/** What the form says now, as common.js takes it. */
function filledIn() {
  const all = document.querySelector('input[name="scope"]:checked').value === "all";
  return { typed: typedHost(), all, exits: form.exits, countries: form.countries };
}

function renderScope() {
  const typed = typedHost() || "example.com";
  const base = A.wideDomain(typed, form.rule);
  $("scope-all").textContent = t("scopeAll", [base]);
  const example = typed !== base ? typed : "app." + base;
  $("scope-all-detail").textContent = t("scopeAllDetail", [example]);
  $("scope-one").textContent = t("scopeOne", [typed]);
  renderChange();
}

function renderExits() {
  const box = $("exits");
  for (const old of box.querySelectorAll(".exit-choice")) old.remove();
  const before = $("add-ip");
  const choice = (item, country, text) => {
    const label = element("label", "choice center exit-choice");
    const box = element("input");
    box.type = "checkbox";
    box.checked = item.chosen;
    box.addEventListener("change", () => {
      item.chosen = box.checked;
      renderChange();
    });
    label.append(box, A.flag(country, 14), element("span", "choice-ip numbers", text));
    return label;
  };
  for (const exit of form.exits) {
    const label = choice(exit, exit.country, exit.ip);
    if (exit.now) label.append(element("span", "badge", t("now")));
    else if (exit.seen) label.append(element("span", "muted small-text", t("wasSeen", [A.ago(exit.seen)])));
    before.before(label);
  }
  for (const country of form.countries) {
    const label = choice(country, country.code, A.countryName(country.code));
    label.append(element("span", "muted small-text", t("anyExit")));
    before.before(label);
  }
  renderChange();
}

/** What depends on every part of the form: whether it changes anything, and doubts. */
function renderChange() {
  const { rule } = form;
  const filled = filledIn();
  $("add-submit").disabled = Boolean(rule) && A.sameSite(rule, A.siteFrom(filled, rule)) && !settingsChanged();
  $("settings-note").hidden = !CAN_SET || $("cookies").value !== "block";
  const agent = store.link && store.link.agent;
  const strange = A.strangeExit(filled, rule, agent);
  $("strange").hidden = !strange;
  if (!strange) return;
  const now = form.exits.find((exit) => exit.now);
  $("strange-text").textContent = t("strangeExit", [strange.ip]);
  const fix = $("strange-fix");
  fix.hidden = !now || now.chosen;
  if (now) fix.textContent = t("useCurrent", [now.ip]);
  fix.onclick = () => {
    strange.chosen = false;
    now.chosen = true;
    renderExits();
  };
}

function choose(ip, country) {
  const known = form.exits.find((exit) => exit.ip === ip);
  if (known) known.chosen = true;
  else form.exits.push({ ip, country: country || null, chosen: true, now: false });
}

function chooseCountry(code) {
  const known = form.countries.find((country) => country.code === code);
  if (known) known.chosen = true;
  else form.countries.push({ code, chosen: true });
}

/** Takes the typed address or country over. Says whether it is one. */
function addTypedExit() {
  const typed = $("new-ip").value.trim();
  if (!typed) return true;
  const country = A.countryNamed(typed);
  if (country) {
    chooseCountry(country);
  } else if (A.isAddress(typed)) {
    choose(typed);
  } else {
    showError(t("notAnAddress", [typed]));
    return false;
  }
  $("new-ip").value = "";
  $("add-ip").hidden = true;
  $("add-error").hidden = true;
  renderExits();
  return true;
}

function showError(text) {
  const error = $("add-error");
  error.textContent = text.charAt(0).toUpperCase() + text.slice(1);
  error.hidden = false;
}

function askToDelete(asking) {
  $("delete-ask").hidden = !asking;
  $("actions").hidden = asking;
  if (asking) {
    $("add-error").hidden = true;
    $("delete-title").textContent = t("deleteTitle", [form.rule.domain]);
    $("delete-no").focus();
  }
}

/** Asks Argus for a change. It asks the user itself if the change opens anything. */
async function change(wanted, settings) {
  $("add-error").hidden = true;
  $("add-submit").disabled = true;
  $("delete-yes").disabled = true;
  leftWaiting = false;
  let error;
  try {
    const reply = await send({ type: "change_site", change: wanted, settings });
    error = reply && reply.error;
  } catch (failure) {
    error = String(failure && failure.message);
  }
  $("delete-yes").disabled = false;
  if (!form) return;
  setWaiting(false);
  if (error) {
    askToDelete(false);
    renderChange();
    showError(error);
  } else {
    closeForm();
  }
}

async function submit(event) {
  event.preventDefault();
  if (!$("add-ip").hidden && !addTypedExit()) return;
  const filled = filledIn();
  if (!filled.typed) {
    showError(t("needsDomain"));
    return;
  }
  const site = A.siteFrom(filled, form.rule);
  if (site.exits.length === 0 && site.countries.length === 0) {
    showError(t("needsExitChoice"));
    return;
  }
  const { rule } = form;
  const settings = chosenSettings();
  // First of all, while the browser still counts it as an answer to the click.
  const asked = Object.values(settings).some(Boolean) ? askPermission() : Promise.resolve(true);
  const wanted = { old: rule ? rule.domain : null, new: site };
  if (!allowed) {
    // The browser may close the popup while it asks. The form comes back then.
    await save({ edit: { change: wanted, settings, state: "draft", error: null } });
    await asked;
    await api.storage.local.remove("edit");
  }
  if (!(await asked)) {
    if (form) showError(t("settingsNotAllowed"));
    return;
  }
  if (rule && A.sameSite(rule, site)) {
    // Argus has nothing to save, only this browser.
    await save({ settings: A.withSettings(store.settings, rule.domain, settings) });
    closeForm();
  } else {
    change(wanted, settings);
  }
}

/** Shows what Argus asks about, or how that ended, also if the popup was closed. */
function followEdit() {
  const { edit } = store;
  if (!edit) {
    if (form && !$("waiting").hidden) closeForm();
    return;
  }
  if (edit.state === "asking" && leftWaiting) return;
  if (!form) {
    const rule = edit.change.old && A.knownSites(store).find((site) => site.domain === edit.change.old);
    openForm(rule || null, edit.change, edit.settings);
  }
  setWaiting(edit.state === "asking");
  if (edit.state === "failed") {
    showError(edit.error);
    if (!DEMO) api.storage.local.remove("edit");
  }
}

// Start.

async function load() {
  if (!DEMO) store = await api.storage.local.get(STORED);
  // The language of Argus, not of the browser; the texts follow when it changes.
  if ((await A.useLanguage(A.pickLanguage(store))) || !translated) {
    translated = true;
    translateStatic();
    $("new-ip").placeholder = t("addressOrCountry", ["203.0.113.7", A.countryName("NL")]);
    $("countries").replaceChildren(...A.countries().map(({ name }) => Object.assign(element("option"), { value: name })));
    if (form) {
      $("form-title").textContent = t(form.rule ? "changeRule" : "newRule");
      $("add-submit").textContent = t(form.rule ? "save" : "add");
      renderScope();
      renderExits();
    }
  }
  render();
  followEdit();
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
  if (CAN_SET && !DEMO) {
    allowed = await api.permissions.contains({ permissions: ["contentSettings"] });
    api.permissions.onAdded.addListener(() => (allowed = true));
    // Wishes that the person then did not allow have never had an effect.
    if (!allowed) await api.storage.local.remove("settings");
  }
  $("power").addEventListener("click", () => save({ enabled: store.enabled === false }));
  $("notices").addEventListener("click", () => save({ notices: store.notices === false }));
  $("open-argus").addEventListener("click", () => send({ type: "open_argus" }));
  $("add-button").addEventListener("click", () => openForm(null));
  $("back").addEventListener("click", leaveForm);
  $("cancel").addEventListener("click", leaveForm);
  $("show-argus").addEventListener("click", () => send({ type: "open_argus" }));
  $("delete").addEventListener("click", () => askToDelete(true));
  $("delete-no").addEventListener("click", () => askToDelete(false));
  $("delete-yes").addEventListener("click", () => change({ old: form.rule.domain, new: null }));
  for (const scope of document.querySelectorAll('input[name="scope"]')) scope.addEventListener("change", renderChange);
  for (const kind of Object.keys(A.SETTINGS)) $(kind).addEventListener("change", renderChange);
  $("site").addEventListener("input", renderScope);
  $("other-ip").addEventListener("click", () => {
    $("add-ip").hidden = false;
    $("add-ip").scrollIntoView({ block: "nearest" });
    $("new-ip").focus();
  });
  $("new-ip-add").addEventListener("click", addTypedExit);
  $("new-ip").addEventListener("keydown", (event) => {
    if (event.key === "Enter") {
      event.preventDefault();
      addTypedExit();
    }
  });
  $("add-form").addEventListener("submit", submit);
  if (!DEMO) {
    api.storage.onChanged.addListener((changes, area) => area === "local" && load());
    send({ type: "connect" }).catch(() => {});
  }
  await load();
  // "2 min ago" gets older.
  setInterval(renderNote, 15000);
  if (DEMO) globalThis.ArgusDemo.show(DEMO, { openForm, askToDelete, sites: () => A.knownSites(store) });
}

start();
