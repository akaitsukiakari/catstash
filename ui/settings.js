import { attempt, call, closeDialogs, date, dialog, form, h, labelled, toast } from "./lib.js";
import { askPassword, changePassword, newRecoveryKey } from "./gate.js";
import { typeList } from "./types.js";

const LOCK = [[1, "1 minute"], [5, "5 minutes"], [15, "15 minutes"], [30, "30 minutes"], [60, "1 hour"], [240, "4 hours"], [0, "Never"]];
const MASTER = [["unlock", "Every time I unlock"], ["launch", "Once each time the app starts"], ["1", "Once a day"], ["7", "Once a week"], ["30", "Once a month"]];
const CLEAR = [[15, "After 15 seconds"], [30, "After 30 seconds"], [60, "After 1 minute"], [300, "After 5 minutes"], [0, "Never"]];

const select = (options, value, onchange) => {
  const s = h("select", options.map(([v, text]) => h("option", { value: String(v) }, text)));
  if (!options.some(([v]) => String(v) === String(value))) s.append(h("option", { value: String(value) }, String(value)));
  s.value = String(value);
  s.addEventListener("change", () => onchange(s.value));
  return s;
};

/** Settings apply as soon as they are changed. `refresh` returns the new status. */
export function openSettings(status, refresh, entries) {
  const types = typeList(entries);
  const body = h("div.settings");
  const draw = () => {
    const s = status.settings;
    const set = (change) =>
      attempt(() => call("set_settings", { settings: { ...s, ...change } }))
        .then(refresh)
        .then((n) => ((status = n), draw()));
    const check = (text, key) => {
      const box = h("input", { type: "checkbox", checked: s[key], onchange: () => set({ [key]: box.checked }) });
      return h("label.check", box, h("span", text));
    };
    const master = typeof s.master_every === "object" ? s.master_every.days : s.master_every;

    body.replaceChildren(
      h("h3", "Locking"),
      labelled("Lock when I haven't used the app for", select(LOCK, s.lock_after_min, (v) => set({ lock_after_min: Number(v) }))),
      check("Lock when Windows locks or sleeps", "lock_with_windows"),
      hello(),
      status.hello_enabled &&
        labelled(
          "Ask for the master password",
          select(MASTER, master, (v) => set({ master_every: /^\d+$/.test(v) ? { days: Number(v) } : v })),
          "Windows Hello unlocks the vault the rest of the time.",
        ),
      h("h3", "Copying"),
      labelled("Clear a copied secret from the clipboard", select(CLEAR, s.clear_clipboard_sec, (v) => set({ clear_clipboard_sec: Number(v) })), "Also when the vault locks and when you quit. With “Never”, it stays."),
      check("Hide the window after copying", "hide_after_copy"),
      h("h3", "Opening the app"),
      check("Start with Windows, in the tray", "autostart"),
      check("Check for a new version once a day", "check_updates"),
      h("p.hint", "Asks GitHub for the version number, and adds a line above “Saved” if it is newer. Nothing is downloaded."),
      labelled("Hotkey", hotkey(s.hotkey, (k) => set({ hotkey: k }))),
      h("h3", "Types of entry"),
      types,
      h("h3", "Vault"),
      h("p.path", status.vault_path),
      h(
        "div.button-row",
        h("button", { type: "button", onclick: () => changePassword(status.recovery_enabled) }, "Change master password"),
        h("button", { type: "button", onclick: newKey }, status.recovery_enabled ? "Replace recovery key" : "Make a recovery key"),
        h("button", { type: "button", onclick: chooseBackup }, "Restore a backup"),
        h("button", { type: "button", onclick: () => attempt(() => call("open_backups")) }, "Open backups folder"),
      ),
      h("p.hint", `${status.name} ${status.version}`),
    );
    [...body.childNodes].forEach((n) => n.nodeType === Node.TEXT_NODE && n.remove());
  };

  const hello = () => {
    if (!status.hello_available) return h("p.hint", "Windows Hello isn't set up on this computer, so unlocking always needs the master password.");
    const box = h("input", {
      type: "checkbox",
      checked: status.hello_enabled,
      onchange: async () => {
        if (box.checked)
          await askPassword("Turn on Windows Hello", "Windows will ask you to confirm it's you.", "Continue", (password) =>
            call("enable_hello", { password }),
          );
        else await attempt(() => call("disable_hello"));
        status = await refresh();
        draw();
      },
    });
    return h("label.check", box, h("span", "Unlock with Windows Hello"));
  };

  const newKey = async ({ currentTarget: button }) => {
    button.disabled = true;
    status = await refresh(); // another computer may have made one meanwhile
    if (status.state !== "open") return;
    await newRecoveryKey(status.recovery_enabled);
    status = await refresh();
    draw();
  };

  draw();
  return dialog("Settings", (close) => [body, h("div.actions", h("button.primary", { type: "button", onclick: () => close() }, "Done"))], ".wide");
}

async function chooseBackup() {
  const all = await attempt(() => call("backups"));
  if (!all) return;
  const row = (b) =>
    h(
      "button.nav-item",
      { type: "button", onclick: () => restoreBackup(b) },
      date(b.time, "medium"),
    );
  dialog("Restore a backup", (close) => [
    h("p", all.length ? "Which one? Each is a copy of the vault from before that time." : "This computer has no backups yet."),
    all.length > 0 && h("div.type-list.backups", all.map(row)),
    h("div.actions", h("button", { type: "button", onclick: () => close() }, "Cancel")),
  ]);
}

async function restoreBackup({ name, time }) {
  const restore = (password) => call("restore_backup", { name, password });
  let done = await dialog(`Go back to ${date(time, "medium")}?`, (close) =>
    form(
      {},
      async () => close(await restore()),
      h("p", "All entries become what they were then, on all your computers. What you changed since stays in their earlier versions, and what you added goes to the trash."),
      h("p", "Your master password and recovery key stay the same. The vault as it is now becomes a backup too."),
      h(
        "div.actions",
        h("button", { type: "button", onclick: () => close() }, "Cancel"),
        h("button.primary", { type: "submit" }, "Restore"),
      ),
    ),
  );
  if (done === false)
    done = await askPassword("Password of this backup", "This backup has another master password. Your current one stays.", "Restore", restore, "Master password you had then");
  if (!done) return;
  closeDialogs();
  toast("Backup restored");
}

/** Records a key combination in the form the hotkey library expects, such as "Ctrl+Alt+KeyP". */
function hotkey(current, set) {
  const pretty = (k) => (k ? k.replace(/Key|Digit/, "").replace("Super", "Win") : "None");
  const input = h("input", { type: "text", readonly: true, value: pretty(current), placeholder: "Press a key combination" });
  input.addEventListener("focus", () => (input.value = ""));
  input.addEventListener("blur", () => (input.value = pretty(current)));
  input.addEventListener("keydown", (e) => {
    if (e.key === "Tab") return;
    e.preventDefault();
    e.stopPropagation();
    if (e.key === "Escape") return input.blur();
    if (["Control", "Alt", "Shift", "Meta"].includes(e.key)) return;
    const mods = [e.ctrlKey && "Ctrl", e.altKey && "Alt", e.shiftKey && "Shift", e.metaKey && "Super"].filter(Boolean);
    if (!mods.some((m) => m !== "Shift") && !/^F\d+$/.test(e.code)) {
      toast("Include Ctrl, Alt or the Windows key.", true);
      return;
    }
    set([...mods, e.code].join("+"));
  });
  return h("div.hotkey", input, current && h("button", { type: "button", onclick: () => set(null) }, "Turn off"));
}
