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

  /** The rules as last heard from Argus, also while it cannot be reached. */
  function knownSites(store) {
    const agent = store.link && store.link.agent;
    if (agent) return agent.sites;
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
    if (!agent.exit_known || !agent.exit) return "checking";
    return site.exits.some((exit) => exit.ip === agent.exit.ip) ? "open" : "wrong";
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
   * loads from the site is blocked.
   */
  function blockRules(sites, blockedPage) {
    const rules = [];
    sites.forEach((site, index) => {
      rules.push({
        id: index * 2 + 1,
        priority: 1,
        action: { type: "redirect", redirect: { regexSubstitution: blockedPage + "#\\0" } },
        condition: { regexFilter: "^https?" + hostPattern(site), resourceTypes: ["main_frame"] },
      });
      rules.push({
        id: index * 2 + 2,
        priority: 1,
        action: { type: "block" },
        condition: {
          regexFilter: "^(https?|wss?)" + hostPattern(site),
          excludedResourceTypes: ["main_frame"],
        },
      });
    });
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

  /** A flag from the sheet, or an empty frame for an unknown country. */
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
      element.setAttribute("aria-hidden", "true");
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
    if (root.browser && root.browser.runtime && root.browser.runtime.getBrowserInfo) {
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
    verdict,
    unprotectedBrowser,
    retryDelay,
    isClosed,
    blockRules,
    baseDomain,
    hostOf,
    LANGUAGES,
    pickLanguage,
    fill,
    useLanguage,
    message,
    language,
    countryName,
    flag,
    routeText,
    holdText,
    browserName,
  };
})(globalThis);
