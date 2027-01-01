// The form for adding and editing an entry.

import { form, h, iconButton, labelled } from "./lib.js";

export const BLANK = { key: "", label: "", value: "", secret: false, multiline: false, in_list: false, computed: false };

export function editor({ templates, kind, entry, knownTags, save, cancel }) {
  const title = h("input", { type: "text", value: entry?.title ?? "", autocomplete: "off", spellcheck: "false" });
  const tags = h("input", { type: "text", value: entry?.tags.join(", ") ?? "", autocomplete: "off", spellcheck: "false" });
  const type = h(
    "select",
    templates.map((t) => h("option", { value: t.kind }, t.name)),
    !templates.some((t) => t.kind === kind) && h("option", { value: kind }, "Other"),
  );
  type.value = kind;

  const rows = h("div.edit-fields");
  watchCombined(rows);
  const addRow = (f) => {
    const r = fieldRow(f, rows);
    rows.append(r.el);
    return r;
  };

  const fromTemplate = (k) =>
    (templates.find((t) => t.kind === k)?.fields ?? []).map((f) => ({ ...f, value: f.computed ? f.value : "" }));
  // A combined field is edited as the text it is made from, not as its current value.
  const existing = (f) => (f.template === null ? f : { ...f, computed: true, value: f.template });
  (entry ? entry.fields.map(existing) : fromTemplate(kind)).forEach(addRow);

  // Changing the type of a new entry swaps in that type's fields, keeping whatever was filled in.
  type.addEventListener("change", () => {
    if (entry) return;
    const filled = [...rows.children]
      .filter((el) => el.read().value && el.read().value !== el.original)
      .map((el) => el.read());
    rows.replaceChildren();
    for (const f of fromTemplate(type.value)) {
      const i = filled.findIndex((x) => x.computed === f.computed && ((f.key && x.key === f.key) || x.label === f.label));
      addRow(i < 0 ? f : { ...f, value: filled.splice(i, 1)[0].value });
    }
    filled.forEach((f) => addRow(f));
  });

  const read = () => ({
    kind: type.value,
    title: title.value,
    tags: tags.value.split(",").map((t) => t.trim()).filter(Boolean),
    fields: [...rows.children].map((el) => el.read()),
  });

  const suggestions = h("div.tag-suggestions");
  const drawSuggestions = () => {
    const have = new Set(read().tags.map((t) => t.toLowerCase()));
    suggestions.replaceChildren(
      ...knownTags
        .filter((t) => !have.has(t.toLowerCase()))
        .slice(0, 12)
        .map((t) =>
          h(
            "button.tag",
            {
              type: "button",
              onclick: () => {
                tags.value = [...read().tags, t].join(", ");
                drawSuggestions();
              },
            },
            `+ ${t}`,
          ),
        ),
    );
  };
  tags.addEventListener("input", drawSuggestions);
  drawSuggestions();

  const add = (more) => () => addRow({ ...BLANK, ...more }).focusLabel();
  const el = form(
    { class: "editor" },
    async () => {
      await save(read());
    },
    h("div.edit-top", labelled("Name", title), labelled("Type", type)),
    rows,
    h(
      "div.add-buttons",
      h("button", { type: "button", onclick: add({}) }, "Add field"),
      h("button", { type: "button", onclick: add({ secret: true }) }, "Add secret field"),
      h("button", { type: "button", title: "Text made from other fields, such as a command", onclick: add({ computed: true }) }, "Add combined field"),
    ),
    labelled("Tags", tags, "Separate tags with commas."),
    suggestions,
    h(
      "div.actions",
      h("button", { type: "button", onclick: cancel }, "Cancel"),
      h("button.primary", { type: "submit", title: "Ctrl+S" }, "Save"),
    ),
  );
  el.addEventListener("keydown", (e) => {
    if (e.ctrlKey && e.key.toLowerCase() === "s") {
      e.preventDefault();
      el.requestSubmit();
    }
  });

  const before = JSON.stringify(read());
  return { el, changed: () => JSON.stringify(read()) !== before, focus: () => (entry ? rows.querySelector(".edit-value") ?? title : title).focus() };
}

/**
 * Combined fields show what they come out as while the form is being filled in. The real value is
 * worked out by the app (`combine` in core/src/model.rs); this follows the same rules.
 */
export function watchCombined(rows) {
  const refresh = () => {
    const all = [...rows.children];
    const fields = all.map((el) => el.read()).filter((f) => !f.computed && f.label.trim());
    all.forEach((el) => el.preview?.(fields));
  };
  rows.addEventListener("input", refresh);
  rows.addEventListener("change", (e) => {
    // Renaming a field renames it in the combined fields that use it.
    const el = e.target.closest(".edit-field");
    if (e.target.classList.contains("edit-label") && !el.preview) {
      const to = e.target.value.trim();
      if (to) {
        if (el.oldLabel) [...rows.children].forEach((x) => x.rename?.(el.oldLabel, to));
        el.oldLabel = to;
      }
    }
    refresh();
  });
  new MutationObserver(refresh).observe(rows, { childList: true });
}

const MAX_FILLED_IN = 64_000; // as in core/src/model.rs

const sameName = (a, b) => a.trim().toLowerCase() === b.trim().toLowerCase();

function combine(template, fields) {
  const out = { text: "", secret: false, missing: [], unknown: [], room: MAX_FILLED_IN };
  let rest = template;
  for (let open; (open = rest.indexOf("{")) >= 0; ) {
    out.text += rest.slice(0, open);
    rest = rest.slice(open);
    const brace = rest.slice(1).search(/[{}]/) + 1;
    const close = rest[brace] === "}" ? brace : 0;
    const name = close ? rest.slice(1, close) : "";
    const f = close && fields.find((f) => sameName(f.label, name));
    if (f) {
      if (!f.value && !out.missing.includes(f.label)) out.missing.push(f.label);
      out.secret ||= f.secret;
      out.room -= f.value.length;
      if (out.room >= 0) out.text += f.secret ? "••••" : f.value;
      rest = rest.slice(close + 1);
    } else {
      if (/^[\p{L}\p{N}][^{}]*$/u.test(name)) out.unknown.push(name);
      out.text += "{";
      rest = rest.slice(1);
    }
  }
  out.text += rest;
  return out;
}

/** One field in the form. Without `withValue` it only describes a field, for defining a type. */
export function fieldRow(f, rows, withValue = true) {
  let { secret, multiline } = f;
  const computed = !!f.computed;
  const hasInput = withValue || computed;
  // Remembered while the field is secret, in case that was ticked by mistake.
  let inList = f.in_list ?? false;
  let shown = false;
  let input;
  const label = h("input.edit-label", {
    type: "text",
    value: f.label,
    placeholder: "Field name",
    "aria-label": "Field name",
    autocomplete: "off",
    spellcheck: "false",
  });
  const slot = h("div.edit-input");

  const draw = (value) => {
    if (!hasInput) return;
    const hidden = secret && !computed && !shown;
    const props = { autocomplete: "off", spellcheck: "false", placeholder: computed ? "Text with {Field name} in it" : "", "aria-label": `Value of ${label.value || "new field"}`, "data-secret": secret && !computed };
    input = multiline
      ? h("textarea.edit-value", { ...props, rows: 4, value })
      : h("input.edit-value", { ...props, type: hidden ? "password" : "text", value });
    if (secret || computed) input.classList.add("mono");
    if (hidden && multiline) input.classList.add("covered");
    input.cover = () => shown && show(false);
    slot.replaceChildren(input, ...(secret && !computed ? [eye()] : []));
  };
  const show = (now) => {
    const focused = document.activeElement === input;
    const caret = [input.selectionStart, input.selectionEnd];
    shown = now;
    draw(input.value);
    input.setSelectionRange(...caret);
    if (focused) input.focus();
  };
  const eye = () =>
    iconButton(shown ? "hide" : "eye", shown ? "Hide" : "Show", () => {
      show(!shown);
      input.focus();
    });

  const toggle = (text, value, set, hint) => {
    const box = h("input", { type: "checkbox", checked: value, onchange: () => set(box.checked) });
    return h("label.check.small", { title: hint }, box, h("span", text));
  };
  const redraw = () => draw(input?.value ?? "");
  const listed = toggle("Show in list", inList && !secret, (v) => (inList = v), "Show this under the entry's name in the list");
  const listedBox = listed.querySelector("input");
  const drawListed = () => {
    listedBox.checked = inList && !secret;
    listedBox.disabled = secret;
    listed.classList.toggle("off", secret);
    listed.title = secret ? "Secret fields are never shown in the list" : "Show this under the entry's name in the list";
  };
  drawListed();
  draw(f.value ?? "");

  const names = h("div.insert");
  let offered = null;
  const result = h("p.hint.result");
  const insert = (name) => {
    input.setRangeText(`{${name}}`, input.selectionStart, input.selectionEnd, "end");
    input.focus();
    input.dispatchEvent(new Event("input", { bubbles: true }));
  };

  const el = h(
    hasInput ? "div.edit-field" : "div.edit-field.plain",
    h(
      "div.edit-row",
      label,
      hasInput && slot,
      iconButton("up", "Move up", () => {
        if (el.previousElementSibling) rows.insertBefore(el, el.previousElementSibling);
      }),
      iconButton("close", "Remove field", () => el.remove()),
    ),
    computed && h("div.combined", names, result),
    h(
      "div.edit-options",
      !computed && toggle("Secret", secret, (v) => ((secret = v), drawListed(), redraw())),
      toggle("Several lines", multiline, (v) => ((multiline = v), redraw())),
      listed,
    ),
  );
  el.read = () => ({ key: f.key ?? "", label: label.value, value: input?.value ?? "", secret: secret && !computed, multiline, in_list: inList && !secret, computed });
  el.oldLabel = (f.label ?? "").trim();
  if (computed) {
    el.original = f.value;
    el.rename = (from, to) => {
      input.value = input.value.replace(/\{([^{}]*)\}/g, (all, name) => (sameName(name, from) ? `{${to}}` : all));
    };
    el.preview = (fields) => {
      // Only if they changed: a click on one of these first makes the box that was being edited report its change,
      // and if the button is replaced then, the click is lost.
      const now = fields.map(({ label }) => label.trim());
      if (now.join("\n") !== offered) {
        offered = now.join("\n");
        names.replaceChildren(...now.map((l) => h("button.tag", { type: "button", title: `Insert {${l}}`, onclick: () => insert(l) }, `+ ${l}`)));
      }
      const c = combine(input.value, fields);
      const notes = [];
      if (c.unknown.length) notes.push(`No field is named ${c.unknown.map((n) => `“${n}”`).join(" or ")}, so that stays as it is.`);
      if (withValue && c.missing.length) notes.push(`Appears once ${c.missing.join(" and ")} ${c.missing.length > 1 ? "are" : "is"} filled in.`);
      const tooLong = c.room < 0;
      if (tooLong) notes.push("Too long, so this will stay empty.");
      if (c.secret) notes.push("Uses a secret, so it will be hidden like one.");
      const finished = withValue && input.value.trim() && !c.missing.length && !tooLong;
      result.replaceChildren(...(finished ? [h("span.mono", c.text), " "] : []), notes.join(" "));
      if (c.secret !== secret) {
        secret = c.secret;
        drawListed();
      }
    };
  }
  return { el, focusLabel: () => label.focus() };
}
