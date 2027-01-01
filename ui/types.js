// Defining your own types of entry, in Settings.

import { attempt, call, confirmDialog, dialog, form, h, labelled, toast } from "./lib.js";
import { BLANK, fieldRow, watchCombined } from "./editor.js";

const describe = (t) => t.fields.map((f) => f.label).join(", ");

export function typeList(entries) {
  const box = h("div.stack");
  const draw = async () => {
    const templates = await attempt(() => call("templates"));
    if (!templates) return;
    const custom = templates.filter((t) => t.custom);
    const builtIn = templates.filter((t) => !t.custom).map((t) => t.name);
    box.replaceChildren(
      h("p.hint", `${builtIn.slice(0, -1).join(", ")} and ${builtIn.at(-1)} are built in. Add your own for anything else.`),
      ...(custom.length
        ? [
            h(
              "div.type-list",
              custom.map((t) =>
                h(
                  "div.type-row",
                  h("div.type-text", h("strong", t.name), h("span.hint", describe(t))),
                  h("button", { type: "button", "aria-label": `Edit ${t.name}`, onclick: () => edit(t) }, "Edit"),
                  h("button.danger", { type: "button", "aria-label": `Delete ${t.name}`, onclick: () => remove(t) }, "Delete"),
                ),
              ),
            ),
          ]
        : []),
      h("div.button-row", h("button", { type: "button", onclick: () => edit(null) }, "New type")),
    );
  };

  const edit = async (type) => {
    if (await typeDialog(type)) await draw();
  };

  const remove = async (t) => {
    const n = entries.filter((e) => e.kind === t.kind).length;
    const text = n
      ? `${n === 1 ? "1 entry uses" : `${n} entries use`} this type. ${n === 1 ? "It keeps its" : "They keep their"} fields and will be listed under “Other”.`
      : "No entries use this type.";
    if (!(await confirmDialog(`Delete the type “${t.name}”?`, text, "Delete", true))) return;
    await attempt(async () => {
      await call("delete_type", { kind: t.kind });
      toast("Deleted");
    });
    await draw();
  };

  draw();
  return box;
}

function typeDialog(type) {
  const name = h("input", { type: "text", value: type?.name ?? "", autocomplete: "off", spellcheck: "false" });
  const rows = h("div.edit-fields");
  watchCombined(rows);
  const add = (f) => {
    const r = fieldRow(f, rows, false);
    rows.append(r.el);
    return r;
  };
  (type?.fields ?? [{ ...BLANK, in_list: true }]).forEach(add);

  return dialog(
    type ? `Edit ${type.name}` : "New type",
    (close) =>
      form(
        {},
        async () => {
          const fields = [...rows.children]
            .map((el) => el.read())
            .map(({ key, ...f }) => f);
          await call("save_type", { kind: type?.kind ?? null, input: { name: name.value, fields } });
          toast("Saved");
          close(true);
        },
        labelled("Name", name),
        h("div.group", h("h3", "Fields"), rows),
        h(
          "div.add-buttons",
          h("button", { type: "button", onclick: () => add(BLANK).focusLabel() }, "Add field"),
          h("button", { type: "button", onclick: () => add({ ...BLANK, secret: true }).focusLabel() }, "Add secret field"),
          h(
            "button",
            { type: "button", title: "Text made from other fields, such as a command", onclick: () => add({ ...BLANK, computed: true }).focusLabel() },
            "Add combined field",
          ),
        ),
        type && h("p.hint", "Changes apply to new entries. Existing entries keep the fields they have."),
        h(
          "div.actions",
          h("button", { type: "button", onclick: () => close() }, "Cancel"),
          h("button.primary", { type: "submit" }, "Save"),
        ),
      ),
    ".wide",
  );
}
