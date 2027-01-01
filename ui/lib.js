// Small helpers. Text always goes in as text nodes, never as HTML.

const { invoke } = window.__TAURI__.core;
export const on = window.__TAURI__.event.listen;
export const call = (cmd, args) => invoke(cmd, args);

/** h("button.primary", { onclick }, "Save") */
export function h(spec, props = {}, ...children) {
  if (props === null || typeof props !== "object" || props instanceof Node || Array.isArray(props)) {
    children.unshift(props);
    props = {};
  }
  const [tag, ...classes] = spec.split(".");
  const el = document.createElement(tag || "div");
  if (classes.length) el.className = classes.join(" ");
  for (const [k, v] of Object.entries(props)) {
    if (v === undefined || v === null || v === false) continue;
    if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (k === "value" || k === "checked" || k === "disabled") el[k] = v;
    else el.setAttribute(k, v === true ? "" : v);
  }
  el.append(...children.flat(Infinity).filter((c) => c !== null && c !== undefined && c !== false));
  return el;
}

const PATHS = {
  search: "M10.5 17a6.5 6.5 0 1 0 0-13 6.5 6.5 0 0 0 0 13ZM15.5 15.5 20 20",
  plus: "M12 5v14M5 12h14",
  copy: "M9 9h10v11H9zM5 15V4h10",
  eye: "M2.5 12S6 5.5 12 5.5 21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12ZM12 15a3 3 0 1 0 0-6 3 3 0 0 0 0 6Z",
  hide: "M4 4l16 16M9.5 5.9A9 9 0 0 1 12 5.5c6 0 9.5 6.5 9.5 6.5a17 17 0 0 1-2.6 3.3M6 7.6A17 17 0 0 0 2.5 12S6 18.5 12 18.5a9 9 0 0 0 4-.9",
  lock: "M6 11h12v9H6zM8.5 11V8a3.5 3.5 0 0 1 7 0v3",
  gear: "M4 7h9M17 7h3M4 17h3M11 17h9M15 9.500a2.500 2.500 0 1 0 0-5 2.500 2.500 0 0 0 0 5ZM9 19.500a2.500 2.500 0 1 0 0-5 2.500 2.500 0 0 0 0 5Z",
  trash: "M5 7h14M10 7V4.500h4V7M7 7l1 13h8l1-13",
  close: "M6 6l12 12M18 6 6 18",
  up: "M12 19V6M6 11l6-6 6 6",
};

export function icon(name) {
  const NS = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(NS, "svg");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("aria-hidden", "true");
  svg.classList.add("icon");
  const path = document.createElementNS(NS, "path");
  path.setAttribute("d", PATHS[name]);
  svg.append(path);
  return svg;
}

export const iconButton = (name, label, onclick, extra = {}) =>
  h("button.icon-button", { type: "button", title: label, "aria-label": label, onclick, ...extra }, icon(name));

/** Whether the vault is locked. What was still on its way then must not open over the lock screen. */
export let locked = false;
export function setLocked(now) {
  if (now && !locked) document.getElementById("toasts").replaceChildren();
  locked = now;
  if (locked) closeDialogs();
}

let toastTimer;
/** On the lock screen only what went wrong is said, such as a change that wasn't saved. */
export function toast(text, bad = false) {
  if (locked && !bad) return;
  const box = document.getElementById("toasts");
  const said = h(bad ? "div.toast.bad" : "div.toast", text);
  box.replaceChildren(said);
  // Open it again each time so that it is above any dialog.
  if (box.matches(":popover-open")) box.hidePopover();
  box.showPopover();
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => box.replaceChildren(), bad || text.length > 60 ? Math.max(6000, text.length * 60) : 1800);
  return said;
}

/** What to say about an error. If it locked meanwhile, no names of what is in the vault. */
const failure = (e, before) => (locked && !before ? "Your last change wasn't saved." : (e?.message ?? String(e)));

/** Run something the person asked for; show the error if it fails. Returns undefined on error. */
export async function attempt(fn) {
  const before = locked;
  try {
    return await fn();
  } catch (e) {
    if (e?.code !== "cancelled" && e?.code !== "locked") toast(failure(e, before), true);
    return undefined;
  }
}

/**
 * Show a dialog. `build(close)` returns its content; the promise resolves with what is passed to
 * close(), or undefined if it is dismissed, or not shown because the vault was locked.
 */
export function dialog(title, build, className = "") {
  if (locked) return Promise.resolve();
  return new Promise((resolve) => {
    let result;
    const close = (r) => {
      result = r;
      d.close();
    };
    const d = h(`dialog${className}`, { "aria-label": title }, h("h2", title), build(close));
    d.addEventListener("close", () => {
      d.remove();
      resolve(result);
    });
    document.body.append(d);
    d.showModal();
  });
}

export const closeDialogs = () => document.querySelectorAll("dialog").forEach((d) => d.close());

export const date = (t, timeStyle = "short") => (t ? new Date(`${t}Z`).toLocaleString(undefined, { dateStyle: "medium", timeStyle }) : "");

export const confirmDialog = (title, text, action, danger = false) =>
  dialog(title, (close) => [
    h("p", text),
    h(
      "div.actions",
      h("button", { type: "button", onclick: () => close(false) }, "Cancel"),
      h(danger ? "button.danger" : "button.primary", { type: "button", onclick: () => close(true) }, action),
    ),
  ]);

/** A form that shows its own errors and can't be submitted twice. */
export function form(props, submit, ...children) {
  const error = h("p.error", { role: "alert" });
  const f = h("form", { autocomplete: "off", novalidate: true, ...props }, ...children);
  (f.querySelector(".actions") ?? f).before?.(error);
  if (!error.parentNode) f.append(error);
  f.addEventListener("submit", async (e) => {
    e.preventDefault();
    if (f.dataset.busy) return;
    f.dataset.busy = "1";
    error.textContent = "";
    const before = locked;
    const buttons = [...f.querySelectorAll("button")];
    buttons.forEach((b) => (b.disabled = true));
    try {
      await submit(f);
    } catch (e) {
      if (e?.code !== "cancelled") {
        const text = failure(e, before);
        if (f.isConnected) error.textContent = text;
        else toast(text, true); // it was closed, or the vault locked, in the meantime
      }
      f.dispatchEvent(new CustomEvent("failed", { detail: e }));
    } finally {
      delete f.dataset.busy;
      buttons.forEach((b) => (b.disabled = false));
    }
  });
  return f;
}

let ids = 0;
export function labelled(label, input, hint) {
  input.id = `f${++ids}`;
  return h("div.labelled", h("label", { for: input.id }, label), input, hint && h("p.hint", hint));
}

export const passwordInput = (props = {}) =>
  h("input", { type: "password", autocomplete: "off", spellcheck: "false", ...props });
