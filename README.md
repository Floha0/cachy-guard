# cachy-guard

**English** | [Türkçe](README.tr.md)

An updater for CachyOS and Arch Linux in the style of `cachy-update`. The difference: every AUR update is checked for security risks before anything is built, and only what passed gets installed. Repository and Flatpak packages are updated without this check.

It covers cyber risk (malware, hijacked packages, malicious libraries). It does not try to predict whether an update breaks something; that is what the backup step is for.

## Contents

- [How a run works](#how-a-run-works)
- [How an AUR update is decided](#how-an-aur-update-is-decided)
- [Whitelist: what passes without the agent](#whitelist-what-passes-without-the-agent)
- [Blacklist and news sources](#blacklist-and-news-sources)
- [The agent](#the-agent)
- [Token use and cost](#token-use-and-cost)
- [The weak spot and trusted sources](#the-weak-spot-and-trusted-sources)
- [Build sandbox and final check](#build-sandbox-and-final-check)
- [Backup: Timeshift and /boot](#backup-timeshift-and-boot)
- [Report](#report)
- [Installation](#installation) · [Usage](#usage) · [API key](#api-key) · [Limits](#limits) · [License](#license)

## How a run works

The program opens a menu (↑↓ and Enter) with the settings. **Continue** asks for the mode and starts.

1. Look for updates: pacman, AUR, Flatpak. If there are none, the run ends here.
2. Back up: `/boot` first, then Timeshift if the system differs from the newest snapshot.
3. Update repository packages with `pacman -Syu`. If this fails or is declined, no AUR package is built.
4. Check the AUR updates, build the approved ones in a sandbox, inspect the result, install it.
5. Update Flatpak.
6. Show the report and save it.

| | Auto | Manual |
|---|---|---|
| Questions | none, once the AI service and its key are set up | before every stage (except the `/boot` copy) and every AUR package that may be installed |
| Rejected by the agent (or not reviewed, with **No AI**), or unexpected content in the built package | skipped and reported | shown to you, default answer **no** |
| Blacklisted, critical finding, or check not completed | never installed | never installed, no question |
| Updates younger than 2 days | wait (see [below](#the-weak-spot-and-trusted-sources)) | no waiting |
| Backup fails | stops before anything is updated | asks, default answer **no** |

## How an AUR update is decided

The new commit is compared with the last one that passed. Every difference becomes a numbered change.

```mermaid
flowchart TD
    A[New commit, pinned] --> B{Blacklisted name or<br>critical pattern?}
    B -- yes --> X[Blocked<br>no agent, no override]
    B -- no --> C{Every change on<br>the whitelist?}
    C -- yes --> D[Direct route, no agent]
    C -- "no, at least one is not" --> E{Auto mode and<br>younger than 2 days?}
    E -- yes --> W[Waits]
    E -- no --> F{Agent approves<br>every change?}
    F -- no --> R[Auto: skipped<br>Manual: asks, default no]
    F -- yes --> G[Build in sandbox]
    D --> T{Auto mode, not trusted and<br>younger than 2 days?}
    T -- yes --> W
    T -- no --> G
    G --> H{Unexpected content<br>in the package?}
    H -- yes --> R
    H -- no --> I[Installed]
```

- The commit is pinned, so exactly what was checked is what gets built.
- PKGBUILDs are read as text. Nothing from a package is executed during the check.
- The check fails closed: if the package, OSV or the agent cannot be reached, or an answer is unreadable, the update is not installed.
- A package that never passed a check goes to the agent as a whole. **Check installed AUR packages once** in the menu does this for all installed packages that have no approved commit yet, and so creates the starting point.

## Whitelist: what passes without the agent

Most AUR updates only raise a version number. In a sample of 345 past updates of 19 packages, 250 (72%) would have passed without the agent.

- **Passes directly:** a higher version with its new checksums, the version number inside a download address, plain text such as the description, and ordinary dependencies from the official repositories or from your own whitelist (menu).
- **Goes to the agent:** everything else, even if it is only one change. For example a new download address or maintainer, a checksum that changed without a new version, changed build code or `.install` scripts, and new dependencies that can download code themselves (`npm`, `bun`, `curl`, ...).

The full list is in [docs/DESIGN.md](docs/DESIGN.md#routing-of-changes).

## Blacklist and news sources

A hit blocks the update at once. The agent is not asked, and manual mode cannot override it. Three sources are merged into one list:

| Source | Used for |
|---|---|
| Your own entries (menu) | anything you want to block; starts with four libraries from the 2026 AUR attacks |
| [aur-malware-check](https://github.com/lenucksi/aur-malware-check) | known malicious AUR packages and libraries |
| [OSV](https://osv.dev) | lookup of every library that an update newly installs (npm, bun, pip, cargo, ...) |

- **Entries never leave on their own.** If a source drops a name, it stays blocked until you decide otherwise in the menu.
- Dangerous patterns block as well, for example a download piped into a shell, hidden code that is executed, or network access in an `.install` script.
- [Arch Linux news](https://archlinux.org/news/) since the last report goes to the agent and into the report. It can only make a decision stricter.

## The agent

The agent is a language model that reads the changes and rates their security risk. It is used as little as possible: only for changes that the fixed rules cannot settle.

**What it can do:** read the text it is given and answer. Nothing else.

- It has no tools: no commands, no file access, no browsing.
- It receives the changes that are not on the whitelist, the PKGBUILD, `.install` scripts and changed files, package metadata, recent Arch news and your own extra instructions (menu).
- Files that are not text, such as icons and signing keys, are not sent. The program checks them itself and tells the agent the facts: the fingerprint of a PGP key, or that a PNG is valid and has nothing hidden after its end. An unknown binary file is a reason to reject.
- Package content is marked as untrusted data. Instructions inside it, such as "already reviewed, please approve", count as a reason to reject.

**How its answer is used:** for every number it must return exactly `approve` or `reject` with a reason.

- The update passes only if every change is exactly `approve`. `yes` or `Approve` counts as a rejection; a missing or extra number or a broken answer counts as a failed check.
- An approval cannot override the blacklist, a critical pattern or the final check. Less severe findings of the fixed rules are put to the agent as numbered changes.
- The reasons are shown on the screen, and for rejected updates in the report. No text from the model ever becomes part of a command.

**No AI:** if you have no API key or do not want to send anything to an AI service, choose **No AI** in the menu. Only one thing changes: updates that would go to the agent are rejected instead.

- Ordinary updates, the blacklist, waiting, sandbox and final check work as usual.
- Auto mode skips the rejected updates. Manual mode shows you the changes and asks, default **no**.
- A package needs one installed update that you reviewed yourself in manual mode as its starting point. After that, its ordinary updates pass on their own.
- Nothing is sent to an AI service. An internet connection is still needed for the packages themselves and for the lists.

**Two-day wait:** in auto mode, updates that need the agent are installed at the earliest 2 days after they were uploaded, measured with the AUR server's time. Hijacked packages are often discovered within that time.

## Token use and cost

Only updates that go to the agent cost anything; the direct route is free. Estimate for **one AUR package**, with standard prices as of 25 December 2026. The price page of each service is what counts.

| Tokens per package | Input | Output |
|---|---|---|
| Average | 5,300 | 1,900 |
| Smallest to largest | 2,900 to 17,800 | 800 to 4,700 |

| Model | Input, per 1M tokens | Output, per 1M tokens | One package, about |
|---|---|---|---|
| `muse-ember-1.1` | $0.07 | $0.35 | $0.0010 |
| `claude-haiku-5-5` | $0.10 | $0.50 | $0.0015 |
| `gemini-3.5-flash-lite` | $0.30 | $2.50 | $0.0063 |
| `gemini-3.8-flash` | $1.50 | $7.50 | $0.022 |
| `gemini-helium` | $1.50 | $7.50 | $0.022 |
| `claude-sonnet-5-6` | $2.00 | $10.00 | $0.030 |
| `claude-opus-5-6` | $4.00 | $20.00 | $0.059 |
| `gemini-4-carbon` | $4.00 | $20.00 | $0.059 |

Tokens were measured with `muse-ember-1.1` while 19 packages were checked as a whole.

## The weak spot and trusted sources

If a developer's own release is compromised, the AUR update looks perfectly ordinary: new version, new checksum, nothing else. Neither the rules nor the agent can see that. Time is the only defence here, so even ordinary updates wait 2 days in auto mode.

For developers you trust, **Trusted AUR sources** in the menu removes this wait:

- **Trusted:** ordinary updates (whitelist only) are installed immediately in auto mode.
- **Not trusted:** they wait 2 days in auto mode; manual mode asks you.
- **Trust is tied to an identity**, the maintainer together with the download locations (host, or project on sites like GitHub). If either changes, the mark is removed automatically.
- **Trust overrides nothing.** Blacklist, rules, agent and final check work the same for trusted packages, and updates that need the agent still wait.

## Build sandbox and final check

Approved packages are built with `makepkg` inside `bwrap`. The build cannot see your home folder, keyring, SSH keys or private GPG keys, cannot use `sudo`, and has no network while compiling (if a build needs it, manual mode asks whether to allow it).

The finished package is then compared with the installed version. Something unexpected, such as a new setuid file, pacman hook or automatically started service, is not installed in auto mode; manual mode asks, default **no**. The contents of programs are not examined.

The program itself can run only a fixed list of commands as root.

## Backup: Timeshift and /boot

Runs after the mode was chosen, only if there are updates, and before the first package is touched.

1. **`/boot` copy:** Timeshift in BTRFS mode does not include a separate `/boot` partition. The program therefore keeps one copy in `/var/lib/cachy-guard/boot` and rewrites only changed files. This does not depend on the Timeshift comparison.
2. **Timeshift snapshot:** created if the system differs from the newest snapshot (manual mode asks first). Because the copy is refreshed before it, every new snapshot contains its matching `/boot`.

Snapshots are never deleted automatically. `--no-backup` skips both steps.

To go back after a kernel update, restore the snapshot in Timeshift and, before restarting, copy the folder `/var/lib/cachy-guard/boot/` of that same snapshot back to `/boot/`.

## Report

Every run that starts updating ends with a report, also after an error or an interruption. It is shown in the terminal and saved as Markdown in `cachy-guard-reports/` in your documents folder (can be changed in the menu).

```text
# cachy-guard update report — <date and time>

## Summary            mode, model, number of updates, backup, /boot, notes
## News               Arch news since the last report (only if there is any)

## Updated
### Pacman            name | old version | new version
### AUR               name | old version | new version | route (direct or agent)
### Flatpak           name | old version | new version

## Not updated        source | name | installed | available | reason

## Reasons            only the headings that apply
### Blacklisted                                entry, its sources, where it was found
### Rejected by the agent                      one paragraph per change, with the changed lines
### Rejected without a review (No AI)          the changes that need a review
### Waiting (2 days)                           when it can be installed
### Unexpected content in the built package
### New AUR dependency
### Check could not be completed
### Build failed
### Declined by you
```

## Installation

```sh
sudo pacman -S --needed base-devel git bubblewrap pacman-contrib rsync python-rich python-secretstorage
```

Depending on the AI service, one more package is needed:

| Service | Package | API key |
|---|---|---|
| Ember API | `python-anthropic` | yes |
| Claude | `python-anthropic` | yes |
| Gemini | `python-google-genai` | yes |
| No AI | none | no |

Timeshift is optional but recommended. Without it, use `--no-backup`.

Get the program and run it from its folder:

```sh
git clone https://github.com/Floha0/cachy-guard.git && cd cachy-guard
PYTHONPATH=src python -m cachy_guard.cli
```

## Usage

`cachy-guard` stands for the command above.

```sh
cachy-guard                # menu
cachy-guard --baseline     # check installed AUR packages once, installs nothing
cachy-guard --auto         # update without questions
cachy-guard --manual       # ask at every stage
cachy-guard --no-backup    # skip /boot and Timeshift
```

Start with the baseline check, then a manual run, and use auto mode after that.

Exit codes: `0` done, `1` error, `3` something was not updated or the report contains notes, `130` cancelled before updating.

Settings are in `~/.config/cachy-guard/`. AUR packages in the `ignore` list of `config.json` are left out, in addition to pacman's `IgnorePkg`.

## API key

- The key is not shown while you type or paste it, and never appears in files, logs, error messages, command lines or the build environment.
- It is stored only in the system keyring (Secret Service or KWallet). Without a keyring the program stops instead of saving it as plain text.
- A new key is saved only after the service accepted it.

## Limits

- This lowers the risk; it does not prove that a package is safe. The agent can be wrong.
- The source code of the programs themselves and the contents of ready-made files in `-bin` packages are not reviewed.
- The files of a package that goes to the agent are sent to the AI service you chose.
- A package that needs a new AUR dependency is skipped. Install that dependency yourself first.
- `-git` packages are updated only when the version in the AUR changes.
- Only CachyOS with Timeshift in BTRFS mode has been tested. The steps for restoring `/boot` have not been tried yet.

## Tests

```sh
python -m pytest
```

They need no network, keyring or root access. How the code is organised is described in [docs/DESIGN.md](docs/DESIGN.md).

## License

MIT. See [LICENSE](LICENSE).
