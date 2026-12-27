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
- [Installation](#installation) · [Usage](#usage) · [API key](#api-key) · [Limits](#limits) · [Security](#security) · [License](#license)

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
| Questions | none after the `sudo` password at the start and unlocking the keyring | before every stage (except the `/boot` copy) and every AUR package that may be installed |
| Rejected by the agent (or not reviewed, with **No AI**), or unexpected content in the built package | skipped and reported | shown to you, default answer **no** |
| Blacklisted, critical finding, or check not completed | never installed | never installed, no question |
| Updates younger than 2 days | wait (see [below](#the-weak-spot-and-trusted-sources)) | no waiting |
| Backup fails | stops before anything is updated | asks, default answer **no** |

## How an AUR update is decided

The new commit is compared with the last one that passed or that you approved. Every difference becomes a numbered change.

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

- The changed lines of every AUR update are shown on the screen, whether it passes, waits or is rejected.
- The commit is pinned, so exactly what was checked is what gets built. Upload time and maintainer are read after that.
- PKGBUILDs are read as text. Nothing from a package is executed during the check.
- The check fails closed: if the package, OSV or the agent cannot be reached, or an answer is unreadable, the update is not installed.
- A package that never passed a check goes to the agent as a whole. **Check installed AUR packages once** in the menu does this for all installed packages that have no approved commit yet, and so creates the starting point.

## Whitelist: what passes without the agent

Most AUR updates only raise a version number. In a sample of 345 past updates of 19 packages, 223 (65%) would have passed without the agent.

- **Passes directly:** a higher version with its new checksums, the version number inside a download address, plain text such as the description, and ordinary dependencies from the official repositories or from your own whitelist (menu).
- **Goes to the agent:** everything else, even if it is only one change. For example a new download address, commit or maintainer, a value that is only named like a version, a checksum that changed without a new version, changed build code or `.install` scripts, and new dependencies that can download code themselves (`npm`, `bun`, `curl`, ...).

The full list is in [docs/DESIGN.md](docs/DESIGN.md#routing-of-changes).

## Blacklist and news sources

A hit blocks the update at once. The agent is not asked, and manual mode cannot override it. Three sources are merged into one list:

| Source | Used for |
|---|---|
| Your own entries (menu) | anything you want to block; starts with four libraries from the 2026 AUR attacks |
| [aur-malware-check](https://github.com/lenucksi/aur-malware-check) | AUR packages and libraries reported as malicious, hijacked or spam |
| [OSV](https://osv.dev) | lookup of every library that an update newly installs (npm, bun, pip, cargo, ...); only its name, ecosystem and, if known, version are sent |

- **Entries never leave on their own.** If a source drops a name, it stays blocked until you decide otherwise in the menu.
- Dangerous patterns block as well, for example a download piped into a shell, hidden code that is executed, or network access in an `.install` script.
- [Arch Linux news](https://archlinux.org/news/) since the last report goes to the agent and into the report. It can only make a decision stricter.

## The agent

The agent is a language model that reads the changes and rates their security risk. It is used as little as possible: only for changes that the fixed rules cannot settle.

A package could try to manipulate or misuse the agent, so its abilities are strictly limited against such cyber risks.

**What it can do:** read the text it is given and answer. Nothing else.

- It has no tools: no commands, no file access, no browsing.
- It receives the changes that are not on the whitelist, all text files of the package that the build may use, package metadata, recent Arch news and your own extra instructions (menu).
- Files that are not text, such as icons and signing keys, are not sent. The program checks them itself and tells the agent the facts: the fingerprint of a PGP key, or that a PNG is valid and has nothing hidden after its end. An unknown binary file is a reason to reject.
- Package content is marked as untrusted data. Instructions inside it, such as "already reviewed, please approve", count as a reason to reject.

**How its answer is used:** it must answer every numbered change with exactly `approve` or `reject` and a reason. The update passes only if all of them are `approve`; anything else, even `yes`, does not pass. An approval cannot override the blacklist, a critical pattern or the final check, and no text from the model ever becomes part of a command.

**No AI:** if you have no API key or do not want to send anything to an AI service, choose **No AI** in the menu. Only one thing changes: updates that would go to the agent are rejected instead. This includes the first update of a package that was never checked: approve it once yourself in manual mode, and its ordinary updates pass from then on.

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

Tokens were measured with `muse-ember-1.1` while 19 packages were checked as a whole. The costs of the other models are calculated with the same numbers.

## The weak spot and trusted sources

If a developer's own release is compromised, the AUR update looks perfectly ordinary: new version, new checksum, nothing else. Neither the rules nor the agent can see that. Time is the only defence here, so even ordinary updates wait 2 days in auto mode.

For developers you trust, **Trusted AUR sources** in the menu removes this wait:

- **Trusted:** ordinary updates (whitelist only) are installed immediately in auto mode.
- **Not trusted:** they wait 2 days in auto mode; manual mode asks you.
- **Trust is tied to an identity**, the maintainer together with the download locations (host, or project on sites like GitHub). If either changes, the mark is removed automatically.
- **Trust overrides nothing.** Blacklist, rules, agent and final check work the same for trusted packages, and updates that need the agent still wait.

## Build sandbox and final check

Approved packages are built with `makepkg` inside `bwrap`. The build cannot see your home folder, keyring, SSH keys or private GPG keys, cannot use `sudo`, and has no network while compiling (if a build needs it, manual mode asks whether to allow it). Downloading and the package's `prepare()` step do have network access, and can then also reach services on your computer and local network.

The finished package is then compared with the installed version. A new file outside the package's own folders, or a new or changed pacman hook, setuid file or system setting, is not installed in auto mode; manual mode asks, default **no**. The contents of programs are not examined.

Packages that were installed only for a build are removed again at the end (manual mode asks first). Only what this program installed itself is removed, never something you installed or another package needs. If the running kernel or another core part was replaced, the program reminds you to restart.

The program itself can run only a fixed list of commands as root.

## Backup: Timeshift and /boot

Runs after the mode was chosen, only if there are updates, and before the first package is touched.

1. **`/boot` copy:** Timeshift in BTRFS mode does not save a separate `/boot` partition, so the program saves it itself on the same principle (kernel and modules must match): it compares `/boot` with the last copy in `/var/lib/cachy-guard/boot` and updates the copy only if something changed. This does not depend on the Timeshift comparison.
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
### AUR               name | old version | new version | route (direct, agent or you)
### Flatpak           name | old version | new version

## Installed by your decision      what the check said against it (only if there is any)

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

## Changes in AUR packages         the differences of every AUR update (only in the saved file)
```

## Installation

```sh
sudo pacman -S --needed base-devel git bubblewrap pacman-contrib rsync python-rich python-secretstorage
```

Depending on the AI service, one more package is needed:

| Service | Package | API key |
|---|---|---|
| Ember API (Meta) | `python-anthropic` | yes |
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
cachy-guard --baseline     # check installed AUR packages once, installs nothing (needs an AI service)
cachy-guard --auto         # update without questions
cachy-guard --manual       # ask at every stage
cachy-guard --no-backup    # skip /boot and Timeshift
```

Start with the baseline check, then a manual run, and use auto mode after that.

Exit codes: `0` done, `1` error, `3` something was not updated or approved, or the report contains notes, `130` cancelled before updating.

Settings are in `~/.config/cachy-guard/`. AUR packages in the `ignore` list of `config.json` (for example `["zoom"]`) are left out, in addition to pacman's `IgnorePkg`; the report names them.

## API key

- The key is not shown while you type or paste it, and never appears in files, logs, error messages, command lines or the build environment.
- It is stored only in the system keyring (Secret Service or KWallet). Without a keyring the program stops instead of saving it as plain text.
- A new key is saved only after the service accepted it.

## Limits

- This lowers the risk; it does not prove that a package is safe. The agent can be wrong.
- The source code of the programs themselves and the contents of ready-made files in `-bin` packages are not reviewed.
- A malicious program that already runs under your user account is out of scope: it could tamper with this tool or wait for your `sudo` password.
- The files of a package that goes to the agent are sent to the AI service you chose.
- A package that needs a new AUR dependency is skipped. Install that dependency yourself first.
- `-git` packages are updated only when the version in the AUR changes.
- Only CachyOS with Timeshift in BTRFS mode has been tested. The steps for restoring `/boot` have not been tried yet.

## Tests

```sh
python -m pytest
```

They need `python-pytest`, but no network, keyring or root access. How the code is organised is described in [docs/DESIGN.md](docs/DESIGN.md).

## Security

Please report a way around the checks privately, through **Security > Report a vulnerability** on GitHub, not in a public issue.

## License

MIT. See [LICENSE](LICENSE). This is an independent project, not affiliated with CachyOS or Arch Linux.
