# What this app protects against, and what it doesn't

CatStash keeps logins in one encrypted KeePass file (KDBX 4) that you sync yourself. It is meant to be a good
deal safer than a text file and comfortable for one person. It is not meant to resist someone who controls your
computer. An AI model wrote it, and AI reviewers checked it in several rounds. No independent person has audited it.

## Reporting a problem

Please report a security problem privately, not as a public issue: on GitHub, open this repository's **Security** tab and
choose **Report a vulnerability**. Only the maintainer sees it. Say which version you use and how to repeat the problem,
with a made-up vault. Never send your own vault, master password or recovery key.

One person looks after this in their spare time, so an answer can take a while. Fixes go into the newest version only.

## Protected

| Situation | What happens |
| --- | --- |
| Someone gets a copy of the vault file, from cloud storage or a lost disk | They have to guess the master password. Each guess costs an Argon2id derivation (64 MiB, 6 passes); the contents are encrypted with AES-256. |
| Someone can change files in your synced folder | They can't read the vault. Damaged and foreign files don't open silently: the app says so and offers this computer's last good copy. |
| Someone knows an earlier master password and can change the synced folder | They can add or change entries, but the earlier versions are kept, and the app doesn't quietly go back to that password or take over their recovery key. See the limits below. |
| Someone sits down at your PC after you locked Windows, or it slept | The vault is locked too. It also locks after 15 minutes without use. |
| Someone uses your unlocked vault for a moment | They can read and change entries, but can't change the master password or make a recovery key without typing the master password. |
| A copied password stays on the clipboard | It is cleared after a minute, at Lock and at Quit, and kept out of Windows' clipboard history and cloud clipboard. |
| An entry contains HTML or script | It is shown as text. The window can't load or open other pages. |
| Another program changes the app's settings to put its own Windows Hello key there | The key isn't used until Windows Hello confirms that it is yours. |
| Two computers save at once, a save is cut off, a file is damaged | Changes are merged per entry, the version that lost stays under earlier versions, and each computer keeps its own backups. |

## Not protected

- **Malware running under your Windows account.** It can record what you type, read the app's memory while the vault is
  open, or replace the app. No password manager on the same PC can prevent that.
- **Memory after locking.** Locking closes the vault, but the master password and what was shown can stay in the
  window's memory until you quit the app. Text you hadn't saved is kept there on purpose, so it can come back. Quit
  the app if that matters. Turn on BitLocker or device encryption, since Windows can write memory to the disk.
- **Screenshots and screen recording,** including Windows Recall.
- **A weak master password.** The app only asks for 8 characters. The file is only as strong as the password: use
  several random words.
- **Old copies.** Cloud storage keeps earlier versions, and the app keeps backups. They still open with the master
  password or recovery key they had. If one of those leaked, change the logins in the vault too.
- **An earlier master password on a computer that can't recognise it,** because it never had that password, or replaced
  it before version 0.4.0 or long ago. If the app asks for another password there, only enter an earlier one if you
  changed it back yourself.
- **What the file shows without a password:** its size, when it changed, that it is a KeePass file, whether it has a
  recovery key, and if so how long the master password is.
- **That you use the app.** Once a day it asks GitHub for the newest version number, so GitHub and your network provider
  can see that. Nothing about the vault is sent. You can turn it off in Settings.
- **The recovery key itself.** Whoever has it and the vault file can open the vault. Keep it on paper, away from the PC.
- **Windows Hello** is as strong as your Windows PIN. If you choose to type the master password once a day or less, it
  is stored on the PC, encrypted so that only your Windows Hello can open it.
- **Other KeePass apps and older versions of this one** follow their own rules for clipboard, locking and merging.
  Update the app on every computer.
- **The installer isn't signed.** Windows may warn, and can't confirm who made it.
