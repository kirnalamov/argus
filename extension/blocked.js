// The page in place of a closed site. Its address ends with "#" and the address of
// the site; once the site may open, the page goes there by itself.
"use strict";

const A = globalThis.Argus;
const api = A.api;
const t = A.message;
const $ = (id) => document.getElementById(id);

const DEMO = !(api && api.storage) ? new URLSearchParams(location.search).get("demo") || "wrong" : null;
const original = DEMO ? "https://figma.com/files" : location.hash.slice(1);
const host = A.hostOf(original);

let store = {};
let translated = false;

function setFlag(box, country) {
  box.replaceChildren(A.flag(country, 20));
}

function render() {
  const site = host && A.ruleFor(A.knownSites(store), host);
  if (!site) {
    renderNoRule();
    return;
  }
  const verdict = A.verdict(store, site);
  if (!A.isClosed(verdict)) {
    if (!DEMO) location.replace(original);
    return;
  }
  $("exits").hidden = false;
  $("wait-line").hidden = false;
  $("buttons").hidden = !$("asking").hidden;
  $("leave").hidden = true;
  const unprotected = A.unprotectedBrowser(store);
  $("unprotected").hidden = !unprotected;
  if (unprotected) $("unprotected").textContent = t("blockedUnprotected", [unprotected]);
  const agent = store.link && store.link.connected ? store.link.agent : null;
  const need = A.firstNeed(site);
  const needAll = A.needs(site);

  document.title = t("closedTitle", [host]);
  $("site-name").textContent = host;
  $("site-pill").hidden = false;
  $("light").dataset.tone = verdict === "no_argus" ? "red" : "";

  if (need) {
    setFlag($("need-flag"), need.country);
    // A country is named in the big line, and the small one says that any exit will do.
    const names = [...site.exits.map((exit) => exit.ip), ...A.countriesOf(site).map(A.countryName)];
    $("need-ip").textContent = names.join(", ");
    $("need-country").textContent = need.whole ? t("anyExit") : A.countryName(need.country);
  } else {
    $("need-flag").replaceChildren();
    $("need-ip").textContent = t("noExits");
    $("need-country").textContent = "";
  }

  if (verdict === "wrong") {
    $("headline").textContent = t("blockedWrong");
    $("explain").textContent = t("blockedWrongText");
    setFlag($("now-flag"), agent.exit.country);
    $("now-ip").textContent = agent.exit.ip;
    $("now-country").textContent = A.countryName(agent.exit.country);
    $("wait").textContent = t("waitWrong", [needAll]);
  } else if (verdict === "checking") {
    const checking = agent && (agent.status === "checking" || agent.status === "starting");
    $("headline").textContent = t(checking ? "blockedChecking" : "blockedHeld");
    $("explain").textContent = checking ? t("blockedCheckingText") : A.holdText(store);
    setFlag($("now-flag"), null);
    $("now-ip").textContent = t(checking ? "nowChecking" : "nowUnknown");
    $("now-country").textContent = checking ? t("nowCheckingNote") : "";
    $("wait").textContent = t("waitChecking", [needAll]);
  } else {
    $("headline").textContent = t("noArgus");
    $("explain").textContent = t("blockedNoArgusText");
    setFlag($("now-flag"), null);
    $("now-ip").textContent = t("nowUnknown");
    $("now-country").textContent = "";
    $("wait").textContent = t("waitNoArgus");
  }
  $("open-argus").textContent = t(verdict === "no_argus" ? "startArgus" : "openArgus");
  $("ask-title").textContent = t("stopCheckingTitle", [site.domain]);
  $("ask-text").textContent = t("stopCheckingText", [site.domain]);
}

/**
 * Any web page may open this one, so it goes by itself only to sites that have a rule.
 * Without a rule (it was removed, or the address is made up) the person decides.
 */
function renderNoRule() {
  document.title = "Argus";
  $("site-name").textContent = host || "";
  $("site-pill").hidden = true;
  $("headline").textContent = t("blockedNoRule");
  $("explain").textContent = t("blockedNoRuleText");
  $("exits").hidden = true;
  $("wait-line").hidden = true;
  $("buttons").hidden = true;
  $("asking").hidden = true;
  $("unprotected").hidden = true;
  const leave = $("leave");
  leave.hidden = !host;
  if (host) {
    leave.textContent = t("openSite", [host]);
    leave.href = original;
  }
}

async function load() {
  if (!DEMO) store = await api.storage.local.get(["enabled", "offHere", "link", "known", "language"]);
  // The language of Argus, not of the browser; the texts follow when it changes.
  if ((await A.useLanguage(A.pickLanguage(store))) || !translated) {
    translated = true;
    for (const node of document.querySelectorAll("[data-i18n]")) node.textContent = t(node.dataset.i18n);
    document.documentElement.lang = t("lang");
  }
  render();
}

async function switchOff() {
  const site = A.ruleFor(A.knownSites(store), host);
  if (!site) return;
  const offHere = { ...(store.offHere || {}), [site.domain]: true };
  if (DEMO) return;
  await api.storage.local.set({ offHere });
}

async function start() {
  if (DEMO) store = globalThis.ArgusDemo(DEMO);
  $("open-argus").addEventListener("click", () => {
    if (!DEMO) api.runtime.sendMessage({ type: "open_argus" });
  });
  $("ask").addEventListener("click", () => {
    $("asking").hidden = false;
    $("buttons").hidden = true;
  });
  $("keep").addEventListener("click", () => {
    $("asking").hidden = true;
    $("buttons").hidden = false;
  });
  $("switch-off").addEventListener("click", switchOff);
  if (!DEMO) api.storage.onChanged.addListener((changes, area) => area === "local" && load());
  await load();
}

start();
