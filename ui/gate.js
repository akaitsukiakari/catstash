// Everything before the vault is open: first run, unlocking and recovery.

import { attempt, call, dialog, form, h, labelled, locked, passwordInput, setLocked, toast } from "./lib.js";

const MIN = 8;
const root = () => document.getElementById("app");
const fileName = (p) => p.split(/[\\/]/).pop();

function checkNew(a, b) {
  if ([...a].length < MIN) throw { message: `Use at least ${MIN} characters.` };
  if (a !== b) throw { message: "The two passwords don't match." };
}

const screen = (...children) => root().replaceChildren(h("main.gate", h("div.gate-box", ...children)));

/** Open the vault. Dialogs can be shown from then on. */
async function open(cmd, args) {
  await call(cmd, args);
  setLocked(false);
}

export function setup(status, done) {
  const start = async (cmd, next) => {
    const path = await attempt(() => call(cmd));
    if (path) next(status, path, done);
  };
  screen(
    h("h1", status.name),
    h("p", "Your entries are kept in one encrypted file. Put it in your Google Drive folder and every computer that syncs the folder can use it."),
    h(
      "div.stack",
      h("button.primary", { type: "button", onclick: () => start("choose_new_vault", create) }, "Create a new vault"),
      h("button", { type: "button", onclick: () => start("choose_existing_vault", openExisting) }, "Open an existing vault"),
      status.vault_path && h("button.link", { type: "button", onclick: done }, "Back"),
    ),
  );
}

const helloChoice = (status) =>
  status.hello_available
    ? h("input", { type: "checkbox", checked: true })
    : null;

const helloRow = (box) =>
  box && h("label.check", box, h("span", "Use Windows Hello to unlock after the first time"));

async function maybeHello(box, password) {
  if (!box?.checked) return;
  await attempt(() => call("enable_hello", { password }));
}

function create(status, path, done) {
  const a = passwordInput({ autofocus: true });
  const b = passwordInput();
  const hello = helloChoice(status);
  screen(
    h("h1", "Choose a master password"),
    h("p.path", path),
    form(
      {},
      async () => {
        const password = a.value;
        checkNew(password, b.value);
        await open("create_vault", { path, password });
        dispatchEvent(new Event("other-vault"));
        await maybeHello(hello, password);
        await offerRecoveryKey(password);
        done();
      },
      labelled("Master password", a, `At least ${MIN} characters. A few unrelated words work well.`),
      labelled("Type it again", b),
      helloRow(hello),
      h(
        "div.actions",
        h("button", { type: "button", onclick: () => setup(status, done) }, "Back"),
        h("button.primary", { type: "submit" }, "Create vault"),
      ),
    ),
  );
  a.focus();
}

function openExisting(status, path, done) {
  const p = passwordInput();
  const hello = helloChoice(status);
  screen(
    h("h1", "Open vault"),
    h("p.path", path),
    form(
      {},
      async () => {
        await open("open_vault", { path, password: p.value });
        dispatchEvent(new Event("other-vault"));
        await maybeHello(hello, p.value);
        done();
      },
      labelled("Master password", p),
      helloRow(hello),
      h(
        "div.actions",
        h("button", { type: "button", onclick: () => setup(status, done) }, "Back"),
        h("button.primary", { type: "submit" }, "Open"),
      ),
    ),
  );
  p.focus();
}

const WHY_RECOVERY = "If you forget the master password, a printed recovery key is the only other way into the vault. Without either one, the contents are gone for good.";

/** For a vault that was just created with `password`, so that it isn't asked for again. */
async function offerRecoveryKey(password) {
  const yes = await dialog("Make a recovery key?", (close) => [
    h("p", WHY_RECOVERY),
    h(
      "div.actions",
      h("button", { type: "button", onclick: () => close(false) }, "Skip"),
      h("button.primary", { type: "button", onclick: () => close(true) }, "Make a recovery key"),
    ),
  ]);
  if (!yes) return;
  const key = await attempt(() => call("new_recovery_key", { password }));
  if (key) await showRecoveryKey(key);
}

/** Ask for the master password, then make and show a recovery key. */
export async function newRecoveryKey(replace) {
  let made;
  const make = (password) => (made = call("new_recovery_key", { password }));
  if (replace) await askPassword("Replace recovery key", "The recovery key you have now will stop working.", "Replace", make);
  else await askPassword("Make a recovery key", WHY_RECOVERY, "Make a recovery key", make);
  // Not what the dialog returns: if it was closed with Esc meanwhile, there still is a new key.
  const key = await made?.catch(() => {});
  if (key) await showRecoveryKey(key, replace);
}

async function showRecoveryKey(key, replaced = false) {
  await dialog(
    "Your recovery key",
    (close) => [
      h("p.not-printed", "Print it or write it down, and keep it away from this computer. It won't be shown again."),
      // Focused, or the button that copies it would be, and a second Enter would press that.
      h("p.recovery-key", { "data-secret": true, tabindex: "-1", autofocus: true }, key),
      replaced && h("p.not-printed", "If someone may have seen the old key, change the master password now too."),
      h("p.hint", "To use it, choose “Forgot your password?” on the unlock screen. It needs the vault file as well."),
      h("p.hint.not-printed", "It keeps working if you change your master password."),
      h(
        "div.actions",
        h(
          "button",
          { type: "button", onclick: () => attempt(() => call("copy_text", { text: key })).then(() => toast("Copied")) },
          "Copy",
        ),
        h("button", { type: "button", onclick: () => window.print() }, "Print"),
        h("button.primary", { type: "button", onclick: () => close() }, "Done"),
      ),
    ],
    ".printable",
  );
  // It wasn't shown, or was taken away.
  if (locked) sayWhenLocked("New recovery key", `A new recovery key was made just before the vault locked. If you didn't keep it, make another one in Settings.${replaced ? " The one from before no longer works." : ""}`);
}

const PASSWORD_CHANGED = "The master password was changed. Use the new one.";
let prompting = false;
let prompted = -Infinity; // when Windows Hello last answered
/** Windows Hello takes the focus, and gives it back when it is done. */
export const helloHasFocus = () => prompting || performance.now() - prompted < 1000;

let front = null; // the unlock screen, if Windows Hello can be used there
/**
 * Ask for Windows Hello without a click, if the unlock screen is there and nothing was typed. Returns whether it did.
 * After an error, only if the window was `opened`, and not each time it comes to the front.
 */
export function askHello(opened) {
  if (!front?.el.isConnected || front.p.value || (front.failed && !opened)) return false;
  front.hello();
  return true;
}

/** Shown on the lock screen until the next unlock: it locked before this could be said. */
let note = null;
export function sayWhenLocked(title, text) {
  note = { title, text };
  document.querySelector(".gate-note")?.replaceChildren(text);
}

const GO_BACK = "Go back to an earlier version in Google Drive, or put the newest file from the backups folder in its place, with the same name.";
const HINTS = {
  missing: ["If Google Drive hasn't started yet, wait for it and try again.", "If the file is gone, put the newest file from the backups folder in its place, with the same name."],
  damaged: "If Google Drive is still syncing, wait a moment and try again. Otherwise, restore the last good copy.",
  password_changed: ["If you changed it on this computer, another one may have saved an older copy: enter the previous password.", `If you changed nothing, the file may have been replaced. ${GO_BACK}`],
  key_changed: `If you didn't, the file may have been replaced. ${GO_BACK}`,
  key_outdated: `That happens if the password was changed in another app, such as KeePassXC. If you didn't do that, the file may have been replaced. ${GO_BACK}`,
  other_vault: "If that wasn't you, restore the last good copy; the file that is there now goes to the backups folder. If it was you, choose “Use another vault”.",
};

/** What to do after a failed unlock, if there is more to say than the error does. */
const help = (e, restore) =>
  HINTS[e?.code]
    ? [
        ...[HINTS[e.code]].flat().map((t) => h("p.hint", t)),
        ...(canRestore(e) ? [h("button", { type: "button", onclick: () => attempt(restore) }, "Restore the last good copy")] : []),
        h("div", h("button.link", { type: "button", onclick: () => attempt(() => call("open_backups")) }, "Open backups folder")),
      ]
    : [];
const canRestore = (e) => e?.code === "damaged" || e?.code === "other_vault";

export function unlock(status, refresh) {
  const done = async (seen = true) => {
    await refresh();
    if (document.querySelector(".gate")) return;
    const missed = !seen && note;
    note = null;
    if (missed) await tell(missed.title, missed.text);
  };
  const p = passwordInput();
  const extra = h("div.stack");
  const hello = async () => {
    if (prompting) return;
    prompting = true;
    here.failed = false;
    try {
      await open("unlock_with_hello");
      done(false); // Windows asks at once, and then nobody reads this screen
    } catch (e) {
      here.failed = e?.code !== "cancelled";
      if (HINTS[e?.code]) {
        // Restoring needs the master password.
        f.querySelector(".error").textContent = e.message;
        extra.replaceChildren(...(canRestore(e) ? [h("p.hint", "Enter your master password to see what you can do.")] : help(e)));
      } else if (e?.code !== "cancelled") toast(e?.message ?? String(e), true);
      p.focus();
    } finally {
      prompting = false;
      prompted = performance.now();
    }
  };
  const f = form(
    {},
    async () => {
      // Without waiting for the answer, so that the password can still be typed instead.
      if (!p.value && status.hello_ready) return void hello();
      await open("unlock", { password: p.value });
      done();
    },
    labelled("Master password", p),
    h(
      "div.actions",
      status.hello_ready && h("button", { type: "button", onclick: hello }, "Windows Hello"),
      h("button.primary", { type: "submit" }, "Unlock"),
    ),
  );
  f.addEventListener("failed", ({ detail: e }) => {
    p.select();
    p.focus();
    extra.replaceChildren(...help(e, async () => (await open("repair", { password: p.value }), done())));
  });
  const here = { el: f, p, hello, failed: false };
  front = status.hello_ready ? here : null;
  screen(
    h("h1", status.name),
    h("p.path", { title: status.vault_path }, fileName(status.vault_path)),
    h("p.gate-note", { role: "status" }, note?.text ?? ""),
    f,
    extra,
    h(
      "div.gate-links",
      h("button.link", { type: "button", onclick: () => recover(status, done) }, "Forgot your password?"),
      h("button.link", { type: "button", onclick: () => setup(status, done) }, "Use another vault"),
    ),
  );
  p.focus();
}

function recover(status, done) {
  const key = h("textarea.mono", { "data-secret": true, rows: 2, spellcheck: "false", autocomplete: "off" });
  const a = passwordInput();
  const b = passwordInput();
  const extra = h("div.stack");
  const run = async (restore) => {
    checkNew(a.value, b.value);
    try {
      await open("unlock_with_recovery_key", { key: key.value, newPassword: a.value, restore });
    } catch (e) {
      if (e?.code !== "password_set") throw e;
      return sayWhenLocked("Master password changed", PASSWORD_CHANGED);
    }
    toast("Master password changed");
    done();
  };
  const f = form(
    {},
    () => run(false),
    labelled("Recovery key", key, "Capitals and dashes don't matter."),
    labelled("New master password", a, `At least ${MIN} characters.`),
    labelled("Type it again", b),
    h(
      "div.actions",
      h("button", { type: "button", onclick: () => unlock(status, done) }, "Back"),
      h("button.primary", { type: "submit" }, "Unlock"),
    ),
  );
  f.addEventListener("failed", ({ detail: e }) => extra.replaceChildren(...help(e, () => run(true))));
  screen(h("h1", "Use your recovery key"), f, extra);
  key.focus();
}

export function changePassword(hasRecoveryKey) {
  const old = passwordInput();
  const a = passwordInput();
  const b = passwordInput();
  return dialog("Change master password", (close) =>
    form(
      {},
      async (f) => {
        checkNew(a.value, b.value);
        await call("change_password", { current: old.value, new: a.value });
        toast("Master password changed");
        if (!f.isConnected && (await call("status")).state !== "open") sayWhenLocked("Master password changed", PASSWORD_CHANGED);
        close();
      },
      labelled("Current master password", old),
      labelled("New master password", a, `At least ${MIN} characters. Your other computers will ask for it.`),
      labelled("Type it again", b),
      hasRecoveryKey && h("p.hint", "Your recovery key keeps working. If someone may know the current password, replace the key too."),
      h(
        "div.actions",
        h("button", { type: "button", onclick: () => close() }, "Cancel"),
        h("button.primary", { type: "submit" }, "Change"),
      ),
    ),
  );
}

export const tell = (title, text) =>
  dialog(title, (close) => [
    h("p", text),
    h("div.actions", h("button.primary", { type: "button", onclick: () => close() }, "Close")),
  ]);

/** Ask for the master password and pass it on. Resolves true once `use` succeeds. `text` can be a list of paragraphs. */
export function askPassword(title, text, action, use, label = "Master password") {
  const p = passwordInput();
  const failed = () => {
    p.select();
    p.focus();
  };
  return dialog(title, (close) =>
    form(
      { onfailed: failed },
      async () => {
        await use(p.value);
        close(true);
      },
      [text].flat().map((t) => h("p", t)),
      labelled(label, p),
      h(
        "div.actions",
        h("button", { type: "button", onclick: () => close(false) }, "Cancel"),
        h("button.primary", { type: "submit" }, action),
      ),
    ),
  );
}
