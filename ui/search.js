// Searching the list. The list never contains secret values, so neither can the results.

const norm = (s) => s.normalize("NFKD").replace(/\p{M}/gu, "").toLowerCase();

export function prepare(entry, kindName) {
  return {
    ...entry,
    kindName,
    _title: norm(entry.title),
    _rest: norm([entry.subtitle, kindName, ...entry.tags, ...entry.text].join("\n")),
  };
}

/** Every word has to match somewhere; matches in the name come first. */
export function search(entries, query) {
  const words = norm(query).split(/\s+/).filter(Boolean);
  if (!words.length) return entries;
  const scored = [];
  for (const e of entries) {
    let score = 0;
    for (const w of words) {
      const at = e._title.indexOf(w);
      if (at === 0) score += 4;
      else if (at > 0) score += /[^\p{L}\p{N}]/u.test(e._title[at - 1]) ? 3 : 2;
      else if (e._rest.includes(w)) score += 1;
      else {
        score = -1;
        break;
      }
    }
    if (score > 0) scored.push([score, e]);
  }
  // The sort is stable, so entries with the same score stay in alphabetical order.
  return scored.sort((a, b) => b[0] - a[0]).map(([, e]) => e);
}
