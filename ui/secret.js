// What has `data-secret`: the value of a secret field, shown or covered, and the recovery key.

import { attempt, call, toast } from "./lib.js";

/** Shown instead of a secret. A secret can have "•" in it too. */
export const DOTS = "••••••••••";

const isCovered = (el) => el.type === "password" || el.matches(".covered, .masked");

/** Cover what was revealed. What was typed stays. */
export const coverSecrets = () => document.querySelectorAll("[data-secret]").forEach((el) => el.cover?.());

/** The selected text if any of it is a secret, without what is covered. */
function selectedSecret() {
  const selection = getSelection();
  if (!selection.isCollapsed) {
    const secrets = [...document.querySelectorAll("[data-secret]")].filter((el) => selection.containsNode(el, true));
    const text = selection.toString().replaceAll(DOTS, "");
    if (secrets.some((el) => !isCovered(el))) return text;
    if (secrets.length && !text.replaceAll("•", "").trim()) return ""; // or a few of the dots
  }
  // What is selected in a box isn't part of that.
  const box = document.activeElement;
  if (!box?.matches("input, textarea")) return undefined;
  if (isCovered(box)) return "";
  return box.matches("[data-secret]") ? box.value.slice(box.selectionStart, box.selectionEnd) : undefined;
}

// The page itself would put it on the clipboard like any text: in its history, and never cleared. Dragging
// can't be kept out of other programs, so that copies too.
for (const type of ["copy", "cut", "dragstart"]) {
  addEventListener(
    type,
    (e) => {
      const text = selectedSecret();
      if (text === undefined) return;
      e.preventDefault();
      if (!text.trim()) return;
      attempt(async () => {
        await call("copy_text", { text });
        toast("Copied");
        if (type === "cut" && selectedSecret() === text) document.execCommand("delete"); // can be undone
      });
    },
    true,
  );
}
