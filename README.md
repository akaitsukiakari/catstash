# CatStash

![CatStash: API keys, server logins and notes, in your Windows tray](docs/banner.svg)

A Windows tray app for the credentials a browser doesn't handle: API keys, SFTP and SSH logins,
and secure notes. Everything is in one encrypted KeePass (KDBX 4) file, which you keep in a synced
folder such as Google Drive.

It makes one kind of connection: once a day it asks GitHub whether there is a newer version. You can turn that off.

It has not had an independent security audit. [SECURITY.md](SECURITY.md) says what it protects against and what it doesn't.

## Installing

Run the installer. It isn't signed, so Windows may warn about it. To check that it is the right file, compare what
`Get-FileHash` says in PowerShell with `SHA256SUMS`, which comes with it. The installer downloads nothing. If Microsoft
Edge WebView2 is missing, which normally comes with Windows, the app says where to get it.

On the first computer, choose “Create a new vault” and put the file in your synced folder. On the next ones, wait until
it is there and choose “Open an existing vault”.

To upgrade, quit the app (tray icon) and run the newer installer. Choose “Do not uninstall”: your settings, shortcuts
and backups stay. If you uninstall, don't tick “Delete the application data”: that also deletes this computer's backups.
Upgrade every computer, and don't use version 0.1.0 beside newer ones.

## Daily use

Open the window from the tray, or with a hotkey that you choose in Settings, and type to search.
Enter selects the first entry, and Enter again copies its secret.
Ctrl+N makes a new entry, Ctrl+E edits the selected one, and Ctrl+L locks the vault.
When the locked window comes to the front, Windows Hello asks by itself, if it is on. Just after you lock it yourself, it doesn't.

When there is a newer version, a line above “Saved” says so, and clicking it opens its page in the browser. There is no
pop-up, and nothing is downloaded. Settings has a switch for it.

## Layout

| Path | What it is |
| --- | --- |
| `core/` | The vault: entries, saving, merging, backups, recovery key. No UI or Windows code. |
| `src-tauri/` | The Windows app: tray, hotkey, clipboard, Windows Hello, locking. |
| `ui/` | The window: plain HTML, CSS and JavaScript, no build step. |

## Building

Needs Rust, and Node for the Tauri command line tool. The installer ends up in `target/release/bundle/nsis`.

```
cargo test --workspace
npm ci
npx tauri build
```

After changing a library, run `python3 tools/third-party.py`, which writes the licenses that come with the installer.

The tests against KeePassXC only run if `keepassxc-cli` is installed. Pushing a tag such as `v0.1.0` makes GitHub
build a draft release. It also checks the dependencies for known problems, at each push and once a week.

## How it protects the vault

- **File:** AES-256 with a key derived by Argon2id (64 MiB, 6 passes). Changing the master password raises weaker
  settings from another app to that. Each save is decrypted and compared before it replaces anything.
- **Secrets in the window:** a secret reaches the window only when you show or edit it, never for the list or search.
  Hiding the window covers it. In entries from other KeePass apps, a field named like a secret (key, secret,
  token, pass or PIN) is treated as one.
- **Copying:** a secret stays out of Windows' clipboard history. It is cleared after a minute, or the time in
  Settings, and when the vault locks or you quit.
- **Locking:** after 15 minutes without use, and when Windows locks, another user is chosen or the computer goes to
  sleep. Both can be changed. Unsaved text stays in the window's memory and is back after unlocking.
- **Windows Hello:** the master password is encrypted to a key that only a Windows Hello signature can produce. That
  is kept in memory, and on disk only if you choose to be asked for the master password once a day or less. The
  settings for it carry a code (HMAC-SHA256) made with a random id from inside the vault. If the code is wrong,
  Windows Hello has to confirm the key after you type the master password, or it is turned off. So a program that
  can write the app's files can't put its own key there, unless it also has an old copy of the vault and its password.
- **Recovery key:** 160 random bits, never stored. The master password is encrypted to it inside the vault file.
  It only works for a file with the matching public key.
- **Previous master password:** someone who has it and the synced folder can change entries, but not bring it back, add
  a recovery key or delete anything for good. If you unlock with it, the app says so. A computer that never had that
  password, or replaced it before version 0.4.0 or long ago, can't recognise it. There, only enter it if you changed
  it back yourself.
- **Network:** only the daily question to `api.github.com`, which Windows encrypts. It says nothing about you or your
  vault, but GitHub sees your IP address, as when you visit a page. Only a version number is taken from the answer.
- **Bad files:** if the vault file is now a different vault, the app says so and offers to go back. One that would need
  more than 2 GB of memory or about a minute to open is refused.
- **Not covered:** malware running as you on an unlocked PC.

## Syncing

Changes from several computers are merged per entry. If an entry was edited on two of them, the newest version wins,
the other becomes an earlier version, and the app tells you. Conflict copies such as `Vault (1).kdbx` are merged too.

Of two master passwords or recovery keys, the one set last stays. The app asks for another password if something was
saved under it.

Each computer keeps the last 20 versions of the file, plus one a day for 30 days. “Restore a backup” in Settings goes
back to the entries of one. Don't just put an old file back: it would be merged with what the computers still have.
A save that was cut off is finished by itself; for other damage, the app offers the last good copy.

## Names from before

The app was called Password Vault up to 0.4.1. The installer replaces that one and keeps “Start with Windows”. Two old
names stay on purpose: `identifier` in `src-tauri/tauri.conf.json`, which is the folder for settings and backups, and
the name of the key in `src-tauri/src/hello.rs`. With other ones, they would be lost and Windows Hello turned off.

## License

[GPL-3.0](LICENSE). You can use, change and share it; if you share a changed version, its source has to be open under
the same license. The libraries in it have their own licenses, see [THIRD-PARTY.txt](THIRD-PARTY.txt).

Copyright (C) 2026-2027 akaitsukiakari
