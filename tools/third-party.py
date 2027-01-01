"""Writes THIRD-PARTY.txt: the licenses of the libraries that are in the Windows app. Run it after changing one:
python3 tools/third-party.py"""
import json, re, subprocess
from pathlib import Path

root = Path(__file__).resolve().parent.parent
cargo = lambda *a: subprocess.run(["cargo", *a], cwd=root, check=True, capture_output=True, text=True).stdout
TARGET = "x86_64-pc-windows-msvc"
tree = cargo("tree", "--locked", "-p", "catstash", "--target", TARGET, "-e", "normal", "--prefix", "none", "-f", "{p}")
used = {tuple(m.groups()) for m in re.finditer(r"^(\S+) v(\S+)", tree, re.M)}
packages = json.loads(cargo("metadata", "--locked", "--format-version", "1"))["packages"]
packages = sorted((p for p in packages if p["source"] and (p["name"], p["version"]) in used), key=lambda p: (p["name"], p["version"]))

texts, without = {}, []
loader = (root / "tools/webview2-loader-license.txt").read_text("utf-8").replace("\r\n", "\n").strip()
texts[loader] = ["WebView2Loader.dll, from Microsoft's WebView2 SDK"]
for p in packages:
    folder = Path(p["manifest_path"]).parent
    files = [f for f in sorted(folder.iterdir()) if f.is_file() and re.match(r"(licen[cs]e|copying|notice|copyright|unlicense)", f.name, re.I)]
    for f in files:
        texts.setdefault(f.read_text("utf-8", "replace").replace("\r\n", "\n").strip(), []).append(f"{p['name']} {p['version']}")
    if not files:
        without.append(p)

line = "=" * 80
out = ["CatStash itself is under the GNU General Public License, version 3. It contains these libraries, each under its", "own license. Their texts follow.", ""]
out += [f"{p['name']} {p['version']}: {p['license']}  {p['repository'] or ''}".rstrip() for p in packages]
if without:
    out += ["", "These come without a license text of their own. The standard text of the named license applies:", ""]
    out += [f"{p['name']} {p['version']}: {p['license']}, by {', '.join(re.sub(' *<[^>]*>', '', a) for a in p['authors']) or 'its authors'}" for p in without]
for text, names in texts.items():
    out += ["", line, "For " + ", ".join(dict.fromkeys(names)), line, "", text]
(root / "THIRD-PARTY.txt").write_text("\n".join(out) + "\n", "utf-8", newline="\n")
print(len(packages), "libraries,", len(texts), "texts,", len(without), "without one")
