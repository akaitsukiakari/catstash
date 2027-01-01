import { attempt, call, confirmDialog, date, dialog, h, icon, iconButton, locked, on, setLocked, toast } from "./lib.js";
import * as gate from "./gate.js";
import { editor } from "./editor.js";
import { openSettings } from "./settings.js";
import { prepare, search } from "./search.js";
import { coverSecrets, DOTS } from "./secret.js";

const ROW = 54;

const state = {
  status: null,
  templates: [],
  entries: [],
  shown: [],
  /** { type: "all" | "kind" | "tag" | "trash", value } */
  filter: { type: "all" },
  query: "",
  selected: null,
  /** the open editor, if any */
  editing: null,
};
let ui = null; // the main screen's elements, while unlocked
/** The editor with unsaved changes that was open when the vault locked, and its entry. It is back after unlocking. */
let draft = null;
let helloWasOffered = false; // since the window came to the front

const kindName = (kind) => state.templates.find((t) => t.kind === kind)?.name ?? "Other";

// ---- screens ----

/** Leave nothing of the vault on the screen, and in here only what the person hasn't saved yet. */
function clear() {
  if (state.editing?.changed()) {
    coverSecrets();
    draft = { editing: state.editing, id: state.selected };
  }
  ui = null;
  drawn++;
  Object.assign(state, { status: null, entries: [], shown: [], selected: null, editing: null, query: "", filter: { type: "all" } });
  document.getElementById("app").replaceChildren();
}

let refreshes = 0;
async function refresh() {
  const mine = ++refreshes;
  const status = await call("status");
  if (mine !== refreshes) return; // it was locked or unlocked meanwhile
  setLocked(status.state === "locked");
  state.status = status;
  document.title = state.status.name;
  if (state.status.state === "open") {
    helloWasOffered = false;
    if (!ui) await showMain(); // Windows Hello can still answer after the password was typed
    return;
  }
  clear();
  state.status = status;
  if (state.status.state === "setup") gate.setup(state.status, refresh);
  else gate.unlock(state.status, refresh);
}

/** Before anything else can be opened */
function takeUpDraft() {
  if (!draft) return;
  state.editing = draft.editing;
  state.selected = draft.id;
  draft = null;
  ui.detail.replaceChildren(state.editing.el);
}

// Another vault was opened.
addEventListener("other-vault", () => (draft = null));

/** Ask for something to show. Undefined if that fails, or if it was locked meanwhile. */
async function ask(cmd, args) {
  const mine = ui;
  const answer = await attempt(() => call(cmd, args));
  return ui === mine ? answer : undefined;
}

/** Offer Windows Hello once each time the window comes to the front. */
function offerHello(opened = false) {
  if (!helloWasOffered) helloWasOffered = gate.askHello(opened);
}

/** Not at once: it may only be passed on the way to another window, or be about to lock. */
const offerHelloSoon = () => setTimeout(() => document.hasFocus() && offerHello(), 200);
addEventListener("focus", offerHelloSoon);
addEventListener("blur", () => (helloWasOffered = gate.helloHasFocus()));
// It locked by itself while it was in front, and the person is back.
addEventListener("pointermove", (e) => {
  if (locked && !helloWasOffered && (e.movementX || e.movementY)) offerHelloSoon();
});

async function showMain() {
  const input = h("input", {
    type: "search",
    placeholder: "Search",
    "aria-label": "Search entries",
    autocomplete: "off",
    spellcheck: "false",
    oninput: () => {
      state.query = input.value;
      update({ first: true });
    },
    onkeydown: searchKeys,
  });
  const spacer = h("div.rows");
  const list = h("div.list", { role: "listbox", "aria-label": "Entries", onscroll: drawRows }, spacer);
  ui = {
    input,
    list,
    spacer,
    nav: h("nav.nav", { "aria-label": "Filter" }),
    detail: h("section.detail", { "aria-label": "Entry" }),
    sync: h("button.sync", { type: "button", onclick: syncDetails }),
    update: h("button.sync", { type: "button", hidden: true, title: "Open its page in the browser", onclick: () => attempt(() => call("open_update")) }),
    notice: h("div.notice", { role: "status" }),
    twice: h("div.notice", { role: "status" }),
  };
  document.getElementById("app").replaceChildren(
    h(
      "div.main",
      h(
        "header",
        h("div.searchbox", icon("search"), input),
        h("button.primary.new", { type: "button", title: "Ctrl+N", onclick: () => startNew() }, icon("plus"), "New"),
      ),
      h(
        "aside",
        ui.nav,
        h(
          "div.nav-foot",
          ui.update,
          ui.sync,
          h("div.nav-buttons",
            iconButton("gear", "Settings", settings),
            iconButton("lock", "Lock (Ctrl+L)", () => call("lock"))),
        ),
      ),
      h("div.notices", ui.notice, ui.twice),
      list,
      ui.detail,
    ),
  );
  new ResizeObserver(drawRows).observe(list);
  takeUpDraft();
  const { editing } = state;
  if (editing) toast("Your unsaved changes are still here");
  await reload();
  // Also if something is being edited: whoever unlocks to look something up starts typing at once.
  input.focus();
  if (ui && editing) scrollToSelected();
  checkHello();
}

let checking = false;
/** Whether Windows Hello was set up by the owner isn't known after an update, or if its settings were changed. */
async function checkHello() {
  if (checking || !state.status?.hello_unchecked) return;
  checking = true;
  const mine = ui;
  const said = toast("Windows asks once more to confirm it's you, so that Windows Hello keeps working.");
  const kept = await ask("check_hello");
  said?.remove();
  checking = false;
  if (ui && ui !== mine) return checkHello(); // locked and unlocked again meanwhile
  if (kept !== false) return;
  await attempt(reload);
  await gate.tell("Windows Hello is off now", "It wasn't confirmed, so it was turned off to be safe. Your master password works as always. To use Windows Hello again, turn it on in Settings.");
}

async function settings() {
  if (!(await leaveEditor())) return;
  await openSettings(state.status, async () => (state.status = await call("status")), state.entries);
  if (ui) {
    await attempt(reload); // types may have changed
    ui.input.focus();
    checkHello();
  }
}

function drawSync() {
  const { problem, unsynced, vault_path, update } = state.status;
  ui.sync.textContent = syncTitle();
  ui.sync.classList.toggle("bad", !!(problem || unsynced));
  ui.sync.title = problem?.message ?? unsynced ?? vault_path;
  ui.update.hidden = !update;
  ui.update.textContent = update ? `Version ${update} is out` : "";
}

const syncTitle = () => {
  const { problem, unsynced } = state.status;
  return problem ? "Sync problem" : unsynced ? "Not saved to the vault file yet" : "Saved";
};

function syncTexts({ problem, unsynced }) {
  if (problem)
    return [
      problem.message,
      "Everything you saved is safe on this computer.",
      problem.code === "damaged" && "Until this is over, changes can't be saved. That may only take a moment. If not, lock and unlock the vault to restore the last good copy.",
    ];
  if (unsynced)
    return ["Your changes are safe on this computer, and will be saved to the vault file as soon as it can be written.", unsynced];
  return ["Everything is in the vault file. Google Drive copies it to your other computers."];
}

const syncDetails = () =>
  dialog(syncTitle(), (close) => [
    h("p.path", state.status.vault_path),
    syncTexts(state.status).map((t) => t && h("p", t)),
    h("div.actions", h("button.primary", { type: "button", onclick: () => close() }, "Close")),
  ]);

// ---- what needs another master password ----

function waitingTexts(waiting) {
  if (waiting === "changes")
    return {
      notice: "This computer may have changes saved under your previous master password.",
      enter: "Enter that password",
      title: "Bring in your changes",
      text: "Your changes are added to the vault. Your current password stays.",
      label: "Previous master password",
      leave: "Leave these changes out?",
      out: "Leave out",
      kept: "They go to the backups folder.",
    };
  if (waiting === "new_password")
    return {
      notice: "You unlocked with an earlier master password. Unless you changed it back yourself, enter the latest one.",
      enter: "Enter the latest password",
      title: "Go back to your latest password",
      text: "The vault goes back to it, and what you saved with it is added.",
      label: "Latest master password",
      leave: "Stay with the password you have now?",
      out: "Stay",
      kept: "What you saved with the latest one goes to the backups folder.",
    };
  const { copies } = waiting;
  const one = copies.length === 1;
  return {
    notice: `${copies.map((c) => `“${c}”`).join(", ")} next to your vault ${one ? "opens" : "open"} with another master password.`,
    enter: "Enter that password",
    title: one ? "Bring in its changes" : "Bring in their changes",
    text: "Enter that password to add its changes to the vault. If it was set later than the one you use here, it becomes the vault's master password. Don't enter a password that someone else may know.",
    label: "Password of the copy",
    leave: one ? "Leave it out?" : "Leave them out?",
    out: "Leave out",
    kept: `The ${one ? "file stays" : "files stay"} where ${one ? "it is" : "they are"}, and you won't be asked about ${one ? "it" : "them"} again on this computer.`,
  };
}

const KEY_CHANGED = "Your earlier recovery key may no longer work. If you're not sure which one does, make a new one in Settings.";
const recoveryKeyChanged = () => gate.tell("Your recovery key changed", KEY_CHANGED);

/** The button that was used may be gone, and the keyboard with it. */
function leaveNotice() {
  if (ui && document.activeElement === document.body) ui.input.focus();
}

function drawNotice() {
  const { waiting } = state.status;
  const now = JSON.stringify(waiting);
  if (ui.notice.dataset.now === now) return;
  ui.notice.dataset.now = now;
  if (!waiting) return ui.notice.replaceChildren();
  const t = waitingTexts(waiting);
  const enter = async () => {
    let answer;
    await gate.askPassword(t.title, t.text, "Continue", (password) => (answer = call("bring_in", { password })), t.label);
    // Not what the dialog returns: if it was closed meanwhile, with Esc or by a lock, this is done all the same.
    const result = await answer?.catch(() => {});
    if (result?.adopted) {
      const { problem, other_key } = result;
      const said = waiting === "new_password" ? "Your latest master password is back" : "The vault now has the master password you entered";
      if (locked) gate.sayWhenLocked("Master password changed", [`${said}.`, other_key && KEY_CHANGED].filter(Boolean).join(" "));
      else toast(problem ? `${said}. ${problem}` : said, !!problem);
    } else if (result) toast("Changes added. Your current password stays.");
    if (ui) await attempt(reload);
    if (result?.other_key) await recoveryKeyChanged();
    leaveNotice();
  };
  const leave = async () => {
    if (!(await confirmDialog(t.leave, t.kept, t.out))) return;
    await attempt(() => call("leave_out"));
    if (ui) await attempt(reload);
    leaveNotice();
  };
  ui.notice.replaceChildren(
    h("p", t.notice),
    h("button", { type: "button", onclick: enter }, t.enter),
    h("button.link", { type: "button", onclick: leave }, "Not needed"),
  );
}

/** Which entries were edited on two computers. Only one of the versions is the current one. */
function drawTwice() {
  const all = state.status.edited_twice;
  const now = JSON.stringify(all);
  if (ui.twice.dataset.now === now) return;
  ui.twice.dataset.now = now;
  if (!all.length) return ui.twice.replaceChildren();
  const short = (t) => ([...t].length > 40 ? `${[...t].slice(0, 39).join("")}…` : t);
  const named = all.slice(0, 3);
  const names = named.map(([, title]) => (title ? `“${short(title)}”` : "(no name)"));
  if (all.length > 3) names.push(`${all.length - 3} more`);
  const list = names.length > 1 ? `${names.slice(0, -1).join(", ")} and ${names.at(-1)}` : names[0];
  const dismiss = async () => {
    await call("dismiss_edited_twice", { ids: named.map(([id]) => id) });
    if (ui) await attempt(reload);
    leaveNotice();
  };
  ui.twice.replaceChildren(
    h("p", all.length > 1
      ? `${list} were edited on two computers. The other versions are under their earlier versions.`
      : `${list} was edited on two computers. The other version is under its earlier versions.`),
    h("button", { type: "button", onclick: dismiss }, "OK"),
  );
}

// ---- list ----

async function reload() {
  const mine = ui;
  const [entries, status, templates] = await Promise.all([call("list"), call("status"), call("templates")]);
  if (!ui || ui !== mine) return;
  state.templates = templates;
  state.status = status;
  state.entries = entries.map((e) => prepare(e, kindName(e.kind)));
  drawSync();
  drawNotice();
  drawTwice();
  drawNav();
  update();
}

const inFilter = (e) => {
  const f = state.filter;
  if (f.type === "trash") return e.deleted;
  if (e.deleted) return false;
  if (f.type === "kind") return e.kindName === f.value;
  if (f.type === "tag") return e.tags.includes(f.value);
  return true;
};

/** Recompute the visible entries. `first` selects the best match, as when typing a search. */
function update({ first = false } = {}) {
  state.shown = search(state.entries.filter(inFilter), state.query);
  if (!state.editing) {
    const still = state.shown.some((e) => e.id === state.selected);
    if ((first && state.query) || !still) state.selected = state.query ? (state.shown[0]?.id ?? null) : null;
    drawDetail();
  }
  ui.spacer.style.height = `${state.shown.length * ROW}px`;
  if (first) ui.list.scrollTop = 0;
  drawRows();
}

/** Only the rows on screen exist, so the length of the list doesn't matter. */
function drawRows() {
  if (!ui) return;
  if (!state.shown.length) {
    const text = state.query
      ? "Nothing matches."
      : state.filter.type === "trash"
        ? "The trash is empty."
        : state.entries.some((e) => !e.deleted)
          ? "Nothing here."
          : "No entries yet.";
    ui.spacer.replaceChildren(h("p.empty", text));
    return;
  }
  const from = Math.max(0, Math.floor(ui.list.scrollTop / ROW) - 4);
  const to = Math.min(state.shown.length, Math.ceil((ui.list.scrollTop + ui.list.clientHeight) / ROW) + 4);
  ui.spacer.replaceChildren(
    ...state.shown.slice(from, to).map((e, i) => {
      const row = h(
        "div.row",
        {
          role: "option",
          "aria-selected": String(e.id === state.selected),
          onclick: () => select(e.id),
        },
        h("span.row-title", e.title || "(no name)"),
        h("span.row-kind", e.kindName),
        h("span.row-sub", e.subtitle),
      );
      row.style.top = `${(from + i) * ROW}px`;
      return row;
    }),
  );
}

async function select(id) {
  if (!(await leaveEditor())) return;
  state.selected = id;
  scrollToSelected();
  drawRows();
  await drawDetail();
}

function scrollToSelected() {
  const i = state.shown.findIndex((e) => e.id === state.selected);
  if (i < 0) return;
  const { scrollTop, clientHeight } = ui.list;
  if (i * ROW < scrollTop) ui.list.scrollTop = i * ROW;
  else if ((i + 1) * ROW > scrollTop + clientHeight) ui.list.scrollTop = (i + 1) * ROW - clientHeight;
}

function searchKeys(e) {
  const i = state.shown.findIndex((x) => x.id === state.selected);
  const step = { ArrowDown: 1, ArrowUp: -1 }[e.key];
  if (step) {
    e.preventDefault();
    const next = state.shown[Math.min(state.shown.length - 1, Math.max(0, i + step))];
    if (next) select(next.id);
  } else if (e.key === "Enter") {
    e.preventDefault();
    if (i < 0 && state.shown[0]) select(state.shown[0].id).then(focusCopy);
    else focusCopy();
  } else if (e.key === "Escape") {
    e.preventDefault();
    e.stopPropagation();
    if (ui.input.value) {
      ui.input.value = state.query = "";
      update();
    } else call("hide");
  }
}

/** Put the focus on the copy button that is most likely wanted, so Enter again copies. */
function focusCopy() {
  (ui.detail.querySelector(".field.secret .copy") ?? ui.detail.querySelector(".copy"))?.focus();
}

function drawNav() {
  const live = state.entries.filter((e) => !e.deleted);
  const count = (get) => {
    const m = new Map();
    live.forEach((e) => get(e).forEach((k) => m.set(k, (m.get(k) ?? 0) + 1)));
    return m;
  };
  const kinds = count((e) => [e.kindName]);
  const tags = count((e) => e.tags);
  const trash = state.entries.length - live.length;
  // The last entry with this type or tag may just have gone.
  const f = state.filter;
  if ((f.type === "kind" && !kinds.has(f.value)) || (f.type === "tag" && !tags.has(f.value))) state.filter = { type: "all" };

  const item = (label, n, filter) => {
    const current = filter.type === state.filter.type && filter.value === state.filter.value;
    return h(
      "button.nav-item",
      {
        type: "button",
        "aria-current": current ? "true" : null,
        onclick: async () => {
          if (!(await leaveEditor())) return;
          state.filter = filter;
          drawNav();
          update();
        },
      },
      h("span", label),
      h("span.count", String(n)),
    );
  };
  const order = [...state.templates.map((t) => t.name), "Other"];
  ui.nav.replaceChildren(
    item("All", live.length, { type: "all" }),
    ...order.filter((k) => kinds.has(k)).map((k) => item(k, kinds.get(k), { type: "kind", value: k })),
    ...(tags.size ? [h("h3", "Tags")] : []),
    ...[...tags.keys()].sort((a, b) => a.localeCompare(b)).map((t) => item(t, tags.get(t), { type: "tag", value: t })),
    ...(trash ? [h("hr"), item("Trash", trash, { type: "trash" })] : []),
  );
}

// ---- detail ----

let drawn = 0;
async function drawDetail() {
  const mine = ++drawn;
  const id = state.selected;
  if (!id) {
    ui.detail.replaceChildren(
      ...(state.entries.length ? [] : [h("div.welcome", h("p", "Add your first entry."), templatePicker())]),
    );
    return;
  }
  const d = await ask("detail", { id, withSecrets: false });
  if (!d || mine !== drawn || state.editing) return;
  ui.detail.replaceChildren(...detailView(d));
  ui.detail.scrollTop = 0;
}

function fieldView(id, f, version = null) {
  const value = h(f.secret && !f.empty ? "div.value.masked" : "div.value", { "data-secret": f.secret && !f.empty });
  if (f.secret) value.classList.add("mono");
  if (f.template !== null) value.classList.add("mono");
  if (f.missing.length) value.classList.add("missing");
  value.textContent = f.missing.length ? `Needs ${f.missing.join(" and ")}` : f.empty ? "" : f.secret ? DOTS : f.value;
  let open = false;
  let turn = 0; // the window may be hidden before the answer comes
  const show = (text) => {
    turn++;
    open = text !== null;
    value.textContent = open ? text : DOTS;
    value.classList.toggle("masked", !open);
    eye.replaceChildren(icon(open ? "hide" : "eye"));
    eye.title = `${open ? "Hide" : "Show"} ${f.label}`;
    eye.setAttribute("aria-label", eye.title);
  };
  const eye = iconButton("eye", `Show ${f.label}`, async () => {
    if (open) return show(null);
    const mine = ++turn;
    const text = await ask("reveal", { id, key: f.key, version });
    if (text !== undefined && mine === turn) show(text);
  });
  if (f.secret && !f.empty) value.cover = () => show(null);
  const copy = h(
    "button.copy",
    {
      type: "button",
      "aria-label": `Copy ${f.label}`,
      onclick: async () => {
        await attempt(async () => {
          await call("copy", { id, key: f.key, version });
          toast(`Copied ${f.label}`);
        });
      },
    },
    icon("copy"),
    "Copy",
  );
  return h(
    f.secret ? "div.field.secret" : "div.field",
    h("div.field-label", f.label),
    value,
    h("div.field-buttons", !f.empty && f.secret && eye, !f.empty && copy),
  );
}

function detailView(d) {
  const act = (cmd, text) => async () => {
    await attempt(async () => {
      await call(cmd, { id: d.id });
      toast(text);
      await reload();
    });
  };
  const purge = async () => {
    if (await confirmDialog("Delete for good?", `“${d.title}” and its earlier versions will be removed from the vault.`, "Delete for good", true))
      await act("purge_entry", "Deleted")();
  };
  return [
    h(
      "div.detail-head",
      h("div", h("h1", d.title || "(no name)"), h("div.tags", h("span.kind", kindName(d.kind)), d.tags.map((t) => h("span.tag", t)))),
      h(
        "div.head-buttons",
        d.deleted
          ? [
              h("button", { type: "button", onclick: act("undelete_entry", "Restored") }, "Restore"),
              h("button.danger", { type: "button", onclick: purge }, "Delete for good"),
            ]
          : [
              iconButton("trash", "Move to trash", act("delete_entry", "Moved to trash")),
              h("button", { type: "button", title: "Ctrl+E", onclick: () => startEdit(d.id) }, "Edit"),
            ],
      ),
    ),
    d.fields.length ? h("div.fields", d.fields.map((f) => fieldView(d.id, f))) : h("p.empty", "No details yet."),
    h(
      "p.meta",
      `Changed ${date(d.modified)}`,
      d.history > 0 &&
        h("button.link", { type: "button", onclick: () => showHistory(d) }, `${d.history} earlier version${d.history > 1 ? "s" : ""}`),
    ),
  ];
}

async function showHistory(d) {
  const versions = await ask("history", { id: d.id });
  if (!versions) return;
  await dialog(
    `Earlier versions of ${d.title}`,
    (close) => [
      h(
        "div.versions",
        versions.map((v, n) =>
          h(
            "details",
            n === 0 ? { open: true } : {},
            h("summary", date(v.modified), v.title !== d.title && ` (${v.title})`),
            h("div.fields", v.fields.map((f) => fieldView(d.id, f, v.version))),
            !d.deleted &&
              h(
                "button",
                {
                  type: "button",
                  onclick: () =>
                    attempt(async () => {
                      await call("restore_version", { id: d.id, version: v.version });
                      toast("Restored");
                      close();
                      await reload();
                    }),
                },
                "Go back to this version",
              ),
          ),
        ),
      ),
      h("div.actions", h("button.primary", { type: "button", onclick: () => close() }, "Close")),
    ],
    ".wide",
  );
}

// ---- editing ----

const templatePicker = (done = () => {}) =>
  h(
    "div.templates",
    state.templates.map((t) =>
      h(
        "button.template",
        { type: "button", onclick: () => (done(), openEditor(t.kind)) },
        h("strong", t.name),
        h("span", t.fields.filter((f) => f.label !== "Notes" && !f.computed).map((f) => f.label).join(", ")),
      ),
    ),
  );

async function startNew() {
  if (!(await leaveEditor())) return;
  await dialog("New entry", (close) => [
    templatePicker(close),
    h("div.actions", h("button", { type: "button", onclick: () => close() }, "Cancel")),
  ]);
}

async function startEdit(id) {
  const d = await ask("detail", { id, withSecrets: true });
  if (d) openEditor(d.kind, d);
}

function openEditor(kind, entry = null) {
  drawn++; // a detail view that is still loading must not replace the editor
  const known = [...new Set(state.entries.flatMap((e) => e.tags))].sort((a, b) => a.localeCompare(b));
  const mine = editor({
    templates: state.templates,
    kind,
    entry,
    knownTags: known,
    save: async (input) => {
      const id = await call("save_entry", { id: entry?.id ?? null, input, seen: entry?.modified ?? null });
      if (draft?.editing === mine) draft = null; // it locked meanwhile
      if (state.editing !== mine) return;
      state.editing = null;
      state.selected = id;
      if (!entry) {
        // Make sure the new entry is in view.
        ui.input.value = state.query = "";
        state.filter = { type: "all" };
      }
      toast("Saved");
      await attempt(reload);
      if (!ui) return;
      scrollToSelected();
      drawRows();
      ui.input.focus();
    },
    cancel: async () => {
      if (await leaveEditor()) drawDetail();
    },
  });
  state.editing = mine;
  ui.detail.replaceChildren(mine.el);
  ui.detail.scrollTop = 0;
  mine.focus();
}

/** Returns false if there are unsaved changes and the person wants to keep editing. */
async function leaveEditor() {
  if (!state.editing) return true;
  if (state.editing.changed()) {
    const leave = await confirmDialog("Discard your changes?", "The changes to this entry haven't been saved.", "Discard", true);
    if (!leave) return false;
  }
  state.editing = null;
  return true;
}

// ---- events ----

on("shown", () => {
  if (ui && !state.editing && !document.querySelector("dialog")) {
    ui.input.focus();
    ui.input.select();
  }
  helloWasOffered = false;
  offerHello(true);
});
on("hidden", () => {
  coverSecrets();
  // Once that is on the screen
  requestAnimationFrame(() => requestAnimationFrame(() => call("covered")));
});
on("locked", ({ payload: byHand }) => {
  setLocked(true);
  helloWasOffered = byHand; // who locks it doesn't want to be asked right away
  if (ui) clear(); // at once: the next status can take a moment
  refresh();
});
on("changed", () => ui && attempt(reload));

let asking = false;
on("sync-error", async ({ payload: e }) => {
  if (!ui) return;
  if (e.code !== "password_changed") {
    state.status.problem = e;
    return drawSync();
  }
  if (asking) return;
  asking = true;
  const mine = ui;
  let result;
  const ok = await gate.askPassword(
    "Was your master password changed?",
    [
      "The vault file no longer opens with the one you used here.",
      "If you changed it on another computer, enter the new one.",
      "If you changed it here, another computer may have saved an older copy. Enter the previous one: its changes are added and your newer password stays.",
      "If you didn't change it, choose Cancel to lock the vault: the file may have been replaced.",
    ],
    "Continue",
    async (password) => (result = await call("adopt_password", { password })),
  );
  asking = false;
  if (ui !== mine) return; // it was locked meanwhile
  if (!ok) return call("lock");
  await attempt(reload);
  if (result.adopted) toast("The vault now has the master password you entered");
  else toast("Your newer master password was kept. If you changed it back on another computer, change it here too, in Settings.");
  if (result.other_key) await recoveryKeyChanged();
});

let touched = -Infinity;
for (const type of ["pointerdown", "pointermove", "keydown", "wheel"]) {
  addEventListener(
    type,
    () => {
      // Not the clock: that can be set back, and then nothing would count as use until it has caught up.
      if (ui && performance.now() - touched > 10_000) {
        touched = performance.now();
        call("touch");
      }
    },
    { passive: true, capture: true },
  );
}

addEventListener("keydown", async (e) => {
  const key = e.key.toLowerCase();
  const ctrl = e.ctrlKey && !e.altKey && !e.shiftKey;
  // Browser shortcuts that make no sense here
  if (key === "f5" || key === "f3" || (e.ctrlKey && ["r", "p", "g", "j", "u"].includes(key))) e.preventDefault();
  if (ctrl && key === "f") e.preventDefault();
  if (!ui || document.querySelector("dialog")) return;
  if (ctrl && key === "f") {
    ui.input.focus();
    ui.input.select();
  } else if (ctrl && key === "n") {
    e.preventDefault();
    startNew();
  } else if (ctrl && key === "l") {
    e.preventDefault();
    call("lock");
  } else if (ctrl && key === "e" && (state.editing || state.selected)) {
    e.preventDefault();
    if (state.editing) {
      if (!ui.detail.contains(document.activeElement)) state.editing.focus();
    } else if (!state.entries.find((x) => x.id === state.selected)?.deleted) startEdit(state.selected);
  } else if (key === "escape") {
    e.preventDefault(); // or the same key press closes the question it opens
    if (state.editing) {
      if (await leaveEditor()) drawDetail();
    }
    ui?.input.focus();
  }
});
addEventListener("contextmenu", (e) => {
  if (!e.target.closest("input, textarea, .value")) e.preventDefault();
});

await refresh();
if (document.hasFocus()) offerHello();
