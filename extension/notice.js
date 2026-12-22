// The notice in the corner of a page. The background runs `showArgusNotice` in the page
// only when there is something to show, in the world of the extension.
//
// The page is a stranger. It sees that an element is there, and could find out text even
// in a closed shadow root: it can search the page, and its fonts load by letter. So a
// notice here only ever names the page's own site, never an exit or another site; see
// `pageNotice` in common.js. The page cannot reach what is inside, and events that it
// makes up are ignored.
"use strict";

/** Has to be complete in itself: the browser hands only its source to the page. */
globalThis.showArgusNotice = function ({ title, line, close }) {
  const SHOWN_MS = 7000;
  const previous = globalThis.argusNotice;
  if (previous) previous.remove();

  // Styles are set one by one: a page may forbid style sheets, and its own must not win.
  const make = (tag, styles, parent) => {
    const node = document.createElement(tag);
    for (const [name, value] of Object.entries(styles)) node.style.setProperty(name, value, "important");
    if (parent) parent.append(node);
    return node;
  };
  const draw = (tag, attributes, parent) => {
    const node = document.createElementNS("http://www.w3.org/2000/svg", tag);
    for (const [name, value] of Object.entries(attributes)) node.setAttribute(name, value);
    parent.append(node);
    return node;
  };

  const host = make("div", {
    all: "initial",
    display: "block",
    position: "fixed",
    inset: "20px 20px auto auto",
    width: "420px",
    "max-width": "calc(100vw - 40px)",
    margin: "0",
    padding: "0",
    border: "0",
    background: "transparent",
    overflow: "visible",
    opacity: "1",
    transform: "none",
    "z-index": "2147483647",
  });
  const root = host.attachShadow({ mode: "closed" });
  const box = make(
    "div",
    {
      "box-sizing": "border-box",
      display: "flex",
      "align-items": "center",
      gap: "14px",
      padding: "14px 10px 14px 14px",
      "border-radius": "20px",
      background: "#0f1211",
      border: "1px solid rgba(70, 207, 149, 0.45)",
      "box-shadow": "0 18px 40px rgba(0, 0, 0, 0.28)",
      color: "#ece8de",
      font: '400 13px/20px "Segoe UI", system-ui, sans-serif',
    },
    root,
  );
  const picture = make(
    "span",
    {
      flex: "none",
      display: "flex",
      "align-items": "center",
      "justify-content": "center",
      width: "56px",
      height: "56px",
      "box-sizing": "border-box",
      "border-radius": "14px",
      background: "#0c0e0d",
      border: "1px solid #232524",
    },
    box,
  );
  const eye = draw("svg", { width: 44, height: 44, viewBox: "0 0 44 44", fill: "none", "aria-hidden": "true" }, picture);
  draw("path", { d: "M3 22C9 12.5 15 9 22 9s13 3.5 19 13c-6 9.5-12 13-19 13S9 31.5 3 22z", fill: "#ece8de" }, eye);
  draw("circle", { cx: 22, cy: 22, r: 10, fill: "#0c0e0d" }, eye);
  draw("circle", { cx: 22, cy: 22, r: 7.5, fill: "#46cf95" }, eye);
  draw("circle", { cx: 22, cy: 22, r: 3.5, fill: "#0c0e0d" }, eye);

  const text = make("span", { flex: "1", display: "flex", "flex-direction": "column", gap: "4px", "min-width": "0" }, box);
  text.setAttribute("role", "status");
  const button = make(
    "button",
    {
      flex: "none",
      display: "flex",
      "align-items": "center",
      "justify-content": "center",
      width: "44px",
      height: "44px",
      padding: "0",
      border: "0",
      "border-radius": "12px",
      background: "transparent",
      color: "#aaa69b",
      cursor: "pointer",
    },
    box,
  );
  button.type = "button";
  button.setAttribute("aria-label", close);
  const cross = draw("svg", { width: 14, height: 14, viewBox: "0 0 14 14", fill: "none", "aria-hidden": "true" }, button);
  draw("path", { d: "m3 3 8 8M11 3l-8 8", stroke: "currentColor", "stroke-width": 1.6, "stroke-linecap": "round" }, cross);

  document.documentElement.append(host);
  // Above everything the page has, whatever its z-index.
  try {
    host.popover = "manual";
    host.showPopover();
  } catch {
    // An older browser: the z-index has to do.
  }
  // Screen readers announce what changes in a region that is already there.
  setTimeout(() => {
    make("span", { font: "inherit", "font-size": "15px", "font-weight": "600", "overflow-wrap": "anywhere" }, text).textContent = title;
    make("span", { font: "inherit", color: "#c9c5ba", "overflow-wrap": "anywhere" }, text).textContent = line;
  }, 50);

  const still = matchMedia("(prefers-reduced-motion: reduce)").matches;
  const moved = { opacity: 0, transform: "translateX(24px)" };
  const there = { opacity: 1, transform: "none" };
  if (!still) box.animate([moved, there], { duration: 350, easing: "ease-out" });

  let timer = null;
  const remove = () => {
    clearTimeout(timer);
    host.remove();
    if (globalThis.argusNotice && globalThis.argusNotice.host === host) globalThis.argusNotice = null;
  };
  const leave = () => {
    if (still) return remove();
    box.animate([there, moved], { duration: 200, easing: "ease-in", fill: "forwards" }).onfinish = remove;
  };
  const wait = () => {
    clearTimeout(timer);
    timer = setTimeout(leave, SHOWN_MS);
  };
  const real = (act) => (event) => event.isTrusted && act();
  const hold = real(() => clearTimeout(timer));
  box.addEventListener("pointerenter", hold);
  box.addEventListener("pointerleave", real(wait));
  button.addEventListener("focus", hold);
  button.addEventListener("blur", real(wait));
  button.addEventListener("click", real(remove));
  globalThis.argusNotice = { host, remove };
  wait();
};
