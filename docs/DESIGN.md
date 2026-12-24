# Design

What the program does and why is described in the [README](../README.md). This file is for people who change the code: rules that every module must keep, and where things are.

## Invariants

1. **Fail closed.** Any error, timeout, truncation, refusal or unparsable answer while a package is checked ends as `CHECK_FAILED` or another "not installed" status. Only two inputs may be missing, and the report then says so: the refresh of the malware list (the saved list is used) and the Arch news.
2. **The model decides only what the rules leave open.** It is never asked about a blacklist hit or a `CRITICAL` finding. New `MEDIUM` and `HIGH` findings become numbered changes that it has to approve.
3. **What was checked is what is built.** Everything is addressed by one full commit hash.
4. **Checking never executes package content.** No `source`, no `makepkg --printsrcinfo` on the host. Metadata comes from parsing `.SRCINFO` as text; the sandboxed build verifies that its security-relevant fields match the PKGBUILD.
5. **API keys** never appear in arguments, the environment of a child process, files, logs, exceptions or on the screen. There is no plain-text fallback.
6. **Untrusted text** (package, AUR, model, feeds) reaches the terminal only through `ui.clean()`, which removes control and invisible characters.
7. **Subprocesses** use argument lists, never a shell, with `--` before untrusted operands where the program supports it. Package names are validated before they are used in a path or a command.
8. **Root** is used only through `privileged.py`, which accepts exact command shapes. No text from a model is ever part of a command.

## Decisions

| Decision | Reason |
|---|---|
| Unknown changes go to the agent; known harmless ones are listed | A list of dangerous changes would always be incomplete. |
| Known harmless parts of a PKGBUILD become placeholders, dependencies are compared by name, and the rest must be identical | Any trick outside those exact forms shows up as a difference. The placeholder character cannot occur in a text file, so it cannot be forged. |
| Checksums are paired with their source entries | A new version must not hide new content behind an unchanged address. |
| Exact names in the blacklist | Partial names such as "atomic" would block harmless packages. |
| Waiting time uses the AUR server's time (without one, the start of the run) | Dates inside a git commit can be forged. |
| Without AI, the agent route is rejected, not opened | Leaving out the reviewer must not make anything easier to install. |
| One change, one number, one exact answer | A summary answer could hide a change the model did not look at. |
| `/boot` is copied before the snapshot | The snapshot then contains the matching `/boot`. |

## Routing of changes

Direct, without the agent:

- a higher `pkgver` or a new `pkgrel`
- checksums that change together with `pkgver`
- the version number inside a download address
- plain text in the description, licence and comments (nothing that a shell could execute)
- removed dependencies, new ones from the official repositories, and optional ones, which are never installed automatically
- files such as `.gitignore` or `LICENSE`, if the PKGBUILD does not mention them
- new dependencies on your own whitelist (menu)

To the agent, if at least one change is not in the list above. In particular:

- a checksum that changed although the version did not, or a file with the same address but new content
- a checksum set to `SKIP`, a lower version, an `epoch`
- a new download address, or a new maintainer (also when an orphaned package was adopted)
- new dependencies that can download code themselves (`npm`, `bun`, `python-pip`, `curl`, `cargo`, ...), even from the official repositories, unless they are on your whitelist
- any change in the build code, a patch or an `.install` script
- changed signing keys, package names or `replaces` entries
- anything new that the fixed rules find suspicious, for example access to secrets or text that addresses an AI

## Private AI services

A file `src/cachy_guard/providers/local_<name>.py` adds an AI service of your own. Git ignores these files. The file defines `INFO`, a `ProviderInfo` whose `factory` returns an object with `complete()` and `check()`; see `providers/__init__.py`.

## Modules

| Module | Task |
|---|---|
| `cli.py` | options, lock, order of an update run, first check of installed packages |
| `menu.py`, `tui.py`, `ui.py` | screens, key handling, output |
| `pipeline.py` | decides the way of one AUR update |
| `aur.py` | pending updates, git access, `.SRCINFO` parser |
| `changes.py` | numbers the changes and marks the ordinary ones |
| `binaries.py` | verified facts about files that are not text |
| `rules.py` | fixed text rules for PKGBUILD, `.install` and other files |
| `lists.py` | library names in shell code, blacklist, whitelist |
| `feeds.py` | Arch news, aur-malware-check, OSV |
| `ai.py`, `providers/` | prompt, strict validation of the answer, AI services |
| `build.py` | sandboxed build, inspection of the result, installation |
| `privileged.py` | allowlist for root commands |
| `backup.py`, `boot.py` | Timeshift comparison and snapshot, `/boot` copy |
| `flatpak.py`, `report.py` | Flatpak updates, Markdown report |
| `state.py`, `secrets.py` | settings, approvals, trust, last run, agent notes; keyring |
| `models.py` | shared types |
