// What the background, the popup and the page in place of a site share. Loaded as a
// plain script everywhere, and by Node in the tests.
"use strict";

(function (root) {
  const api = root.browser ?? root.chrome;

  /** The name under which Argus.exe is registered as the native messaging host. */
  const HOST = "argus.browser";

  /** The order of the flags on images/flags.png, 16 in a row, as in assets/flags.txt. */
  const FLAG_CODES =
    "AC AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW BY BZ CA CC CD CF CG CH CI CK CL CM CN CO CP CQ CR CU CV CW CX CY CZ DE DG DJ DK DM DO DZ EA EC EE EG EH ER ES ET EU FI FJ FK FM FO FR GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU IC ID IE IL IM IN IO IQ IR IS IT JE JM JO JP KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT MU MV MW MX MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS RU RW SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ TA TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ UA UG UM UN US UY UZ VA VC VE VG VI VN VU WF WS XK YE YT ZA ZM ZW".split(
      " ",
    );

  /** Whether a rule covers a host name. */
  function covers(site, host) {
    if (!host) return false;
    host = host.toLowerCase().replace(/\.$/, "");
    return host === site.domain || (site.subdomains && host.endsWith("." + site.domain));
  }

  /** The rule for a host: the most specific one, if several cover it. */
  function ruleFor(sites, host) {
    let found = null;
    for (const site of sites || []) {
      if (covers(site, host) && (!found || site.domain.length > found.domain.length)) {
        found = site;
      }
    }
    return found;
  }

  /** The countries of a rule, which an older Argus does not send. */
  function countriesOf(site) {
    return site.countries || [];
  }

  /** Whether a site may open at an exit that Argus has checked. */
  function allows(site, exit) {
    return (
      site.exits.some((one) => one.ip === exit.ip) || (Boolean(exit.country) && countriesOf(site).includes(exit.country))
    );
  }

  /**
   * Whether Argus could not read its settings: they are damaged, or a newer Argus wrote
   * them. Its list of rules is empty then, which must not open the sites. An Argus that
   * does not say so is taken at its word only while it knows the exit.
   */
  function unread(agent) {
    if (agent.settings_read === undefined) return agent.sites.length === 0 && !agent.exit_known;
    return !agent.settings_read;
  }

  /** The rules as last heard from Argus, also while it cannot be reached. */
  function knownSites(store) {
    const agent = store.link && store.link.agent;
    if (agent && !unread(agent)) return agent.sites;
    return (store.known && store.known.sites) || [];
  }

  /**
   * What happens to a site in this browser:
   * - "free": the extension is switched off here, every site opens;
   * - "off_here": this rule is switched off here;
   * - "open": the exit is one the rule allows;
   * - "wrong": the exit is checked, but another one;
   * - "checking": Argus does not know the exit right now;
   * - "no_argus": Argus cannot be reached.
   */
  function verdict(store, site) {
    if (store.enabled === false) return "free";
    if (store.offHere && store.offHere[site.domain]) return "off_here";
    const link = store.link;
    if (!link || !link.connected || !link.agent) return "no_argus";
    const agent = link.agent;
    if (unread(agent) || !agent.exit_known || !agent.exit) return "checking";
    return allows(site, agent.exit) ? "open" : "wrong";
  }

  /**
   * The browser's executable if Argus does not protect it. Then the exit of Argus is
   * the browser's only if the tunnel covers the whole system.
   */
  function unprotectedBrowser(store) {
    const agent = store.link && store.link.connected ? store.link.agent : null;
    const browser = agent && agent.browser;
    return browser && browser.protected === false ? browser.name : null;
  }

  /**
   * How long to wait before the browser starts the host again. Argus corrects what the
   * browser starts when it refuses a host, so the first new try comes soon; if that does
   * not help, the tries get rare.
   */
  function retryDelay(refusals) {
    return Math.min(5000 * 2 ** Math.max(0, refusals - 1), 60000);
  }

  /**
   * What the form of a rule starts with: the rule itself, or for a new one the site and
   * the current exit. The exits are those Argus offers and those of the rule; countries
   * are listed only once the rule has them.
   */
  function formFor(rule, host, agent) {
    const now = agent && agent.exit_known && agent.exit ? agent.exit.ip : null;
    const offered = [...((agent && agent.exits) || [])];
    for (const exit of (rule && rule.exits) || []) {
      if (!offered.some((known) => known.ip === exit.ip)) offered.push(exit);
    }
    const chosen = (ip) => (rule ? rule.exits.some((exit) => exit.ip === ip) : ip === now);
    return {
      typed: rule ? rule.domain : host || "",
      all: rule ? rule.subdomains : true,
      exits: offered.map((exit) => ({ ...exit, chosen: chosen(exit.ip), now: exit.ip === now })),
      countries: (rule ? countriesOf(rule) : []).map((code) => ({ code, chosen: true })),
    };
  }

  /**
   * The domain a rule "with all subdomains" is for. A rule that is edited keeps its own,
   * also below the name the site is known by.
   */
  function wideDomain(typed, rule) {
    return rule && rule.subdomains && typed === rule.domain ? typed : baseDomain(typed);
  }

  /** The rule a filled in form stands for. */
  function siteFrom(form, rule) {
    return {
      domain: form.all ? wideDomain(form.typed, rule) : form.typed,
      subdomains: form.all,
      exits: form.exits.filter((exit) => exit.chosen).map(({ ip, country }) => ({ ip, country: country || null })),
      countries: form.countries.filter((country) => country.chosen).map(({ code }) => code),
    };
  }

  /** Whether two rules do the same. The order of the exits says nothing. */
  function sameSite(one, other) {
    const exits = (site) => [...site.exits.map((exit) => exit.ip), ...countriesOf(site)].sort().join(" ");
    return one.domain === other.domain && one.subdomains === other.subdomains && exits(one) === exits(other);
  }

  /**
   * A chosen exit that Argus knows from nowhere but this rule: not in use, not seen since
   * it started, and in no other rule. Most likely it was mistyped.
   */
  function strangeExit(form, rule, agent) {
    const others = ((agent && agent.sites) || []).filter((site) => !rule || site.domain !== rule.domain);
    const known = (exit) =>
      exit.now || exit.seen || exit.app || others.some((site) => site.exits.some((other) => other.ip === exit.ip));
    return form.exits.find((exit) => exit.chosen && !known(exit)) || null;
  }

  /**
   * What a rule can also set for its site in this browser, besides the browser's own
   * setting, which is the default. The names are those of `contentSettings`.
   */
  const SETTINGS = { cookies: ["session_only", "block"], location: ["block"] };

  /** Whether the browser lets an extension set this for single sites. Firefox does not. */
  function canSet() {
    return Boolean(api && api.permissions) && !isFirefox();
  }

  function isFirefox() {
    return Boolean(root.browser && root.browser.runtime && root.browser.runtime.getBrowserInfo);
  }

  /** What a rule itself sets, or null for the browser's own setting. */
  function ownSetting(store, site, kind) {
    const own = store.settings && store.settings[site.domain];
    return own && SETTINGS[kind].includes(own[kind]) ? own[kind] : null;
  }

  /** Whether a rule is in force in this browser, whatever the exit. */
  function inForce(store, site) {
    return store.enabled !== false && !(store.offHere && store.offHere[site.domain]);
  }

  /**
   * What is set for a host, and by which rule: `{ value, site }`, or null. The browser
   * lets the most specific rule that sets anything decide.
   */
  function settingFor(store, host, kind) {
    const sites = knownSites(store).filter((site) => inForce(store, site) && ownSetting(store, site, kind));
    const site = ruleFor(sites, host);
    return site ? { value: ownSetting(store, site, kind), site } : null;
  }

  /** Everything the extension wants set in the browser: `[{ primaryPattern, setting }]`. */
  function contentRules(store, kind) {
    const rules = [];
    for (const site of knownSites(store)) {
      const setting = inForce(store, site) && ownSetting(store, site, kind);
      if (!setting) continue;
      const host = (site.subdomains ? "*." : "") + site.domain;
      for (const scheme of ["https", "http"]) rules.push({ primaryPattern: `${scheme}://${host}/*`, setting });
    }
    return rules;
  }

  /**
   * The way from what the extension has set to what it wants. The browser can only clear
   * all that the extension has set at once, so that happens only if something goes.
   * Without a known `before` everything is set anew.
   */
  function contentChange(before, after) {
    const has = (rules, rule) => rules.some((one) => one.primaryPattern === rule.primaryPattern);
    const clear = !before || before.some((rule) => !has(after, rule));
    const same = (rule) =>
      before.some((one) => one.primaryPattern === rule.primaryPattern && one.setting === rule.setting);
    return { clear, set: clear ? after : after.filter((rule) => !same(rule)) };
  }

  /** The stored settings with those of one rule replaced. Defaults are not stored. */
  function withSettings(settings, domain, own) {
    const all = { ...(settings || {}) };
    const kept = Object.entries(own || {}).filter(([kind, value]) => SETTINGS[kind] && SETTINGS[kind].includes(value));
    if (kept.length) all[domain] = Object.fromEntries(kept);
    else delete all[domain];
    return all;
  }

  function isClosed(verdict) {
    return verdict === "wrong" || verdict === "checking" || verdict === "no_argus";
  }

  function escapeRegex(text) {
    return text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  }

  /** The part of a URL from the scheme to the end of the host, for a rule. */
  function hostPattern(site) {
    const sub = site.subdomains ? "([^/?#@]*\\.)?" : "";
    return "://([^/?#]*@)?" + sub + escapeRegex(site.domain) + "(:[0-9]+)?([/?#].*)?$";
  }

  /**
   * The rules of declarativeNetRequest that close these sites: a page is replaced by
   * the page of Argus, which knows the address it stands for; everything else a page
   * loads from the site is blocked. `open` are the sites with rules that may open now:
   * below a closed one they stay open, since the most specific rule decides.
   */
  function blockRules(sites, blockedPage, open = []) {
    const rules = [];
    const add = (site, action, condition) =>
      rules.push({ id: rules.length + 1, priority: site.domain.split(".").length, action, condition });
    for (const site of sites) {
      add(
        site,
        { type: "redirect", redirect: { regexSubstitution: blockedPage + "#\\0" } },
        { regexFilter: "^https?" + hostPattern(site), resourceTypes: ["main_frame"] },
      );
      add(
        site,
        { type: "block" },
        { regexFilter: "^(https?|wss?)" + hostPattern(site), excludedResourceTypes: ["main_frame"] },
      );
    }
    for (const site of open) {
      if (!sites.some((closed) => covers(closed, site.domain))) continue;
      const filter = { regexFilter: "^(https?|wss?)" + hostPattern(site) };
      add(site, { type: "allow" }, { ...filter, resourceTypes: ["main_frame"] });
      add(site, { type: "allow" }, { ...filter, excludedResourceTypes: ["main_frame"] });
    }
    return rules;
  }

  /** The name a domain is usually known by: app.slack.com belongs to slack.com. */
  function baseDomain(host) {
    const labels = host.split(".");
    if (labels.length <= 2 || /^\d+$/.test(labels[labels.length - 1])) return host;
    const second = labels[labels.length - 2];
    const shared = ["co", "com", "net", "org", "gov", "edu", "ac", "or", "ne", "go"];
    const take = labels[labels.length - 1].length === 2 && shared.includes(second) ? 3 : 2;
    return labels.slice(-take).join(".");
  }

  /** A host name from a page address, or null for pages that are not web sites. */
  function hostOf(url) {
    try {
      const parsed = new URL(url);
      if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return null;
      return parsed.hostname.replace(/\.$/, "");
    } catch {
      return null;
    }
  }

  /** Whether a text is an IP address, written the way Argus takes it. */
  function isAddress(text) {
    if (/^\d+(\.\d+){3}$/.test(text)) {
      return text.split(".").every((part) => Number(part) <= 255 && String(Number(part)) === part);
    }
    if (!/^[0-9a-f:.]+$/i.test(text) || !text.includes(":")) return false;
    try {
      return Boolean(new URL(`http://[${text}]/`));
    } catch {
      return false;
    }
  }

  /** The languages that `_locales` has. */
  const LANGUAGES = ["en", "ru"];

  /**
   * The language for the texts: the one Argus shows, else the one it showed last, else
   * null for the browser's own. The browser's language cannot be switched at runtime,
   * so another one is loaded from `_locales` by hand.
   */
  function pickLanguage(store) {
    const given = store && store.link && store.link.connected && store.link.agent && store.link.agent.language;
    const chosen = [given, store && store.language].find((code) => LANGUAGES.includes(code));
    return chosen || null;
  }

  /** A text of `messages.json`, with `$1`, `$2` filled in as the browser does. */
  function fill(table, key, substitutions) {
    const entry = table[key];
    if (!entry) return null;
    const values = substitutions === undefined ? [] : [].concat(substitutions);
    return entry.message.replace(/\$(\$|\d)/g, (_, n) => (n === "$" ? "$" : String(values[n - 1] ?? "")));
  }

  /** Texts loaded by hand: `{ lang, table }`, or null for the browser's own. */
  let loaded = null;
  /** The language asked for last: a slower load of another one is dropped. */
  let wanted = null;

  /**
   * Loads the texts of a language from `_locales`; null goes back to the browser's.
   * Says whether the texts changed. If they cannot be read, the old ones stay.
   */
  async function useLanguage(code) {
    wanted = LANGUAGES.includes(code) ? code : null;
    if (!wanted) {
      const changed = loaded !== null;
      loaded = null;
      return changed;
    }
    if (loaded && loaded.lang === code) return false;
    const path = `_locales/${code}/messages.json`;
    const url = api && api.runtime && api.runtime.getURL ? api.runtime.getURL(path) : path;
    try {
      const table = await (await root.fetch(url)).json();
      if (wanted !== code) return false;
      loaded = { lang: code, table };
      return true;
    } catch {
      return false;
    }
  }

  function message(key, substitutions) {
    const own = loaded ? fill(loaded.table, key, substitutions) : null;
    if (own !== null) return own;
    return (api && api.i18n && api.i18n.getMessage(key, substitutions)) || key;
  }

  function language() {
    if (loaded) return loaded.lang;
    return (api && api.i18n && api.i18n.getUILanguage()) || "en";
  }

  function countryName(code) {
    if (!code) return "";
    try {
      return new Intl.DisplayNames([language()], { type: "region" }).of(code) || code;
    } catch {
      return code;
    }
  }

  /** "2 min ago" for a time in seconds since 1970. */
  function ago(then, now = Date.now() / 1000) {
    const seconds = Math.max(0, now - then);
    if (seconds < 60) return message("justNow");
    const [value, unit] =
      seconds < 3600 ? [seconds / 60, "minute"] : seconds < 86400 ? [seconds / 3600, "hour"] : [seconds / 86400, "day"];
    const words = new Intl.RelativeTimeFormat([language()], { style: "short" });
    return words.format(-Math.floor(value), unit).replace(/\.(?= )/g, "");
  }

  /** "3 sites", in the form the language wants: keys sites_one, sites_few and so on. */
  function counted(key, number) {
    const form = new Intl.PluralRules([language()]).select(number);
    const text = message(`${key}_${form}`, [String(number)]);
    return text === `${key}_${form}` ? message(`${key}_other`, [String(number)]) : text;
  }

  const GLOBE =
    '<svg aria-hidden="true" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.4"><circle cx="8" cy="8" r="6.2"/><path d="M1.8 8h12.4M8 1.8c4 4 4 8.4 0 12.4M8 1.8c-4 4-4 8.4 0 12.4"/></svg>';

  /** Not countries of their own, though they have a flag. */
  const NO_COUNTRIES = ["AC", "CP", "CQ", "DG", "EA", "EU", "IC", "TA", "UN"];

  /** Codes and names of all countries, sorted by name. */
  function countries() {
    const list = FLAG_CODES.filter((code) => !NO_COUNTRIES.includes(code)).map((code) => ({
      code,
      name: countryName(code),
    }));
    return list.sort((one, other) => one.name.localeCompare(other.name, language()));
  }

  /** The code of a country typed by its name or code, or null. */
  function countryNamed(text) {
    const typed = text.trim().toLowerCase();
    const found = countries().find(({ code, name }) => name.toLowerCase() === typed || code.toLowerCase() === typed);
    return found ? found.code : null;
  }

  /** The exits a rule allows, in words: "203.0.113.7 or in Germany". */
  function needs(site) {
    const places = countriesOf(site).map((code) => message("inCountry", [countryName(code)]));
    const all = [...site.exits.map((exit) => exit.ip), ...places];
    if (all.length < 2) return all.join("");
    // Addresses alone stay a plain list.
    if (!places.length) return all.join(", ");
    return all.slice(0, -1).join(", ") + " " + message("or") + " " + all[all.length - 1];
  }

  /** The first thing a rule allows, for one line: `{ text, country, more }`, or null. */
  function firstNeed(site) {
    const countries = countriesOf(site);
    const more = site.exits.length + countries.length - 1;
    if (site.exits.length) return { text: site.exits[0].ip, country: site.exits[0].country, more };
    if (countries.length) return { text: countryName(countries[0]), country: countries[0], whole: true, more };
    return null;
  }

  // Notices. They compare how things stood when the user last heard of them with how they
  // stand now, so that a tunnel that comes back to the same exit is not worth a word.

  /**
   * How the sites with rules stand, or null if the extension closes none: `state` is
   * "known", "checking" or "no_argus".
   */
  function standing(store) {
    const sites = knownSites(store).filter((site) => inForce(store, site));
    if (!sites.length) return null;
    const agent = store.link && store.link.connected && store.link.agent;
    if (!agent) return { state: "no_argus" };
    if (unread(agent) || !agent.exit_known || !agent.exit) return { state: "checking" };
    const { ip, country } = agent.exit;
    const entries = sites.map((site) => {
      const rule = JSON.stringify([site.subdomains, site.exits.map((exit) => exit.ip), countriesOf(site)]);
      return [site.domain, { open: allows(site, agent.exit), rule }];
    });
    return { state: "known", exit: { ip, country }, sites: Object.fromEntries(entries) };
  }

  /** What the user has heard of once `now` has lasted. Being checked is only a passage. */
  function heardOf(told, now) {
    if (!now) return null;
    if (now.state === "checking") return told;
    if (now.state === "no_argus") return told && { ...told, state: "no_argus" };
    return now;
  }

  /**
   * What is worth a notice: `{ kind, sites, exit, closed }`, or null. Nothing is while
   * nobody knows how things stood before, as after a start of the browser. A rule that
   * the user has changed meanwhile says nothing about the exit.
   */
  function noticeFor(told, now) {
    if (!told || !now || now.state === "checking") return null;
    if (now.state === "no_argus") return told.state === "known" ? { kind: "no_argus", sites: [] } : null;
    const both = Object.keys(now.sites).filter((domain) => told.sites[domain] && told.sites[domain].rule === now.sites[domain].rule);
    const was = (domain) => told.state === "known" && told.sites[domain].open;
    const closed = both.filter((domain) => was(domain) && !now.sites[domain].open);
    if (closed.length) return { kind: "closed", sites: closed, exit: now.exit };
    const opened = both.filter((domain) => !was(domain) && now.sites[domain].open);
    if (opened.length) return { kind: "opened", sites: opened, exit: now.exit };
    if (told.exit.ip === now.exit.ip) return null;
    return { kind: "exit", sites: Object.keys(now.sites).filter((domain) => !now.sites[domain].open), exit: now.exit };
  }

  /**
   * How long a state has to last before it is told. Losing Argus for a moment is common;
   * and with every recent notice it takes twice as long, so that a tunnel that flaps
   * does not fill the screen.
   */
  function settleTime(now, recent) {
    return Math.min((now.state === "no_argus" ? 10000 : 3000) * 2 ** recent, 60000);
  }

  function scopeText(site) {
    return site.subdomains ? message("noticeScope", [site.domain]) : site.domain;
  }

  /** The words of a notice of the browser itself, which no page can read. */
  function noticeText(notice, sites) {
    const { kind, sites: domains, exit, rule } = notice;
    if (kind === "no_argus") return { title: message("noArgus"), line: message("noticeAllClosed") };
    if (kind === "added") {
      return { title: message("noticeAdded"), line: [scopeText(rule), needs(rule)].filter(Boolean).join(" · ") };
    }
    const one = domains.length === 1 ? domains[0] : null;
    const list = domains.join(", ");
    if (kind === "closed") {
      const site = one && sites.find((site) => site.domain === one);
      if (site) return { title: message("noticeClosed", [one]), line: message("needsExit", [needs(site)]) };
      return { title: message("noticeClosedMany", [counted("sites", domains.length)]), line: list };
    }
    if (kind === "opened") {
      if (one) return { title: message("noticeOpened", [one]), line: exit.ip + " · " + message("noticeFits") };
      return { title: message("noticeOpenedMany", [counted("sites", domains.length)]), line: exit.ip + " · " + list };
    }
    if (!domains.length) return { title: message("noticeExit"), line: exit.ip + " · " + message("noticeAllOpen") };
    return { title: message("noticeExitOnly"), line: exit.ip + " · " + message("noticeStillClosed", [list]) };
  }

  /**
   * The words of a notice in the page of `host`, or null if they would tell the page more
   * than about its own site.
   */
  function pageNotice(notice, sites, host) {
    const { kind, sites: domains, rule } = notice;
    if (!host) return null;
    if (kind === "added" && covers(rule, host)) {
      return { title: message("noticeAdded"), line: scopeText(rule) };
    }
    if (kind !== "opened" || domains.length !== 1) return null;
    const site = ruleFor(sites, host);
    if (!site || site.domain !== domains[0]) return null;
    return { title: message("noticeOpened", [site.domain]), line: message("noticeFitsAlone") };
  }

  /** A flag from the sheet, or a globe for an unknown country. */
  function flag(code, height = 12) {
    const element = document.createElement("span");
    element.className = "flag";
    const width = Math.round((height * 72) / 52);
    element.style.width = width + "px";
    element.style.height = height + "px";
    const index = FLAG_CODES.indexOf(code || "");
    if (index >= 0) {
      element.setAttribute("role", "img");
      element.setAttribute("aria-label", countryName(code));
      element.style.backgroundImage = "url(images/flags.png)";
      element.style.backgroundSize = 16 * width + "px auto";
      const column = index % 16;
      const row = Math.floor(index / 16);
      const cellHeight = (52 * width) / 72;
      element.style.backgroundPosition = `-${column * width}px -${row * cellHeight}px`;
    } else {
      element.classList.add("unknown");
      element.innerHTML = GLOBE;
    }
    return element;
  }

  /** The words for a route: "tunnel wg0" or "proxy socks5://127.0.0.1:1080". */
  function routeText(route) {
    if (!route) return "";
    return message(route.kind === "proxy" ? "routeProxy" : "routeTunnel", [route.name]);
  }

  /** Why the exit is not known right now, in a few words. */
  function holdText(store) {
    const link = store.link;
    if (!link || !link.connected || !link.agent) return message("holdNoArgus");
    if (link.agent.settings_read === false) return message("holdUnread");
    const status = link.agent.status;
    const known = {
      starting: "holdStarting",
      checking: "holdChecking",
      blocked: "holdBlocked",
      path_down: "holdPathDown",
      paused: "holdPaused",
      failed: "holdFailed",
      stopped: "holdStopped",
    };
    return message(known[status] || "holdChecking");
  }

  /** The browser, for the journal of Argus. */
  async function browserName() {
    if (isFirefox()) {
      const info = await root.browser.runtime.getBrowserInfo();
      return info.name;
    }
    const brands = (root.navigator && root.navigator.userAgentData && root.navigator.userAgentData.brands) || [];
    const own = brands.find((b) => !/Chromium|Not.?A.?Brand/i.test(b.brand));
    return own ? own.brand : "Chromium";
  }

  root.Argus = {
    api,
    HOST,
    FLAG_CODES,
    covers,
    ruleFor,
    knownSites,
    countriesOf,
    allows,
    unread,
    verdict,
    unprotectedBrowser,
    retryDelay,
    formFor,
    wideDomain,
    siteFrom,
    sameSite,
    strangeExit,
    SETTINGS,
    canSet,
    isFirefox,
    ownSetting,
    settingFor,
    contentRules,
    contentChange,
    withSettings,
    standing,
    heardOf,
    noticeFor,
    settleTime,
    noticeText,
    pageNotice,
    isClosed,
    blockRules,
    baseDomain,
    hostOf,
    isAddress,
    LANGUAGES,
    pickLanguage,
    fill,
    useLanguage,
    message,
    language,
    countryName,
    countries,
    countryNamed,
    needs,
    firstNeed,
    ago,
    counted,
    flag,
    routeText,
    holdText,
    browserName,
  };
})(globalThis);
