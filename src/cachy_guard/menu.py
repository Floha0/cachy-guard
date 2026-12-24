"""The main screen and its settings screens."""

from __future__ import annotations

import os
import shlex
import subprocess
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path

from . import aur, changes, lists, providers, secrets, state, tui, ui
from .models import AurPackage, GuardError


# In the order of the items below: start, AI service, what is let through, what is blocked, options, leave.
MAIN_COLORS = (
    tui.GO, tui.SERVICE, tui.SERVICE, tui.ALLOW, tui.ALLOW, tui.BLOCK, tui.OPTION, tui.OPTION, tui.OPTION, tui.LEAVE)


def main_menu() -> str:
    """Returns "auto", "manual", "baseline" or "quit"."""
    current = 0
    while True:
        settings = state.Settings.load()
        blacklist = lists.Blacklist.load()
        info = providers.PROVIDERS.get(settings.provider)
        waiting = len(blacklist.dropped_entries())
        items = [
            "Continue",
            "AI and model: " + (" · ".join(filter(None, (info.label, settings.model))) if info else "not chosen"),
            "API key",
            "Trusted AUR sources" + f" ({len(state.Trust().names())})",
            "Whitelist (dependencies)" + f" ({len(lists.Whitelist.load().names())})",
            "Blacklist" + (f" ({waiting} need your decision)" if waiting else ""),
            "Extra instructions for the agent",
            "Report folder: " + str(settings.reports()),
            "Check installed AUR packages once",
            "Quit",
        ]
        choice = tui.select("cachy-guard", items, current, back=False, colors=MAIN_COLORS)
        if choice is None or choice == len(items) - 1:
            return "quit"
        current = choice
        try:
            if choice == 0:
                mode = tui.select("Mode", [
                    "Auto - do not ask; skip and report what is not safe",
                    "Manual - ask me at each stage",
                ])
                if mode is not None:
                    return ("auto", "manual")[mode]
            elif choice == 1:
                choose_provider(settings)
            elif choice == 2:
                key_menu()
            elif choice == 3:
                trust_menu(settings)
            elif choice == 4:
                whitelist_menu()
            elif choice == 5:
                blacklist_menu(blacklist)
            elif choice == 6:
                edit_notes()
            elif choice == 7:
                report_folder(settings)
            elif choice == 8:
                return "baseline"
        except GuardError as exc:
            ui.error(str(exc))


# --- AI and key ---------------------------------------------------------------------------------

def choose_provider(settings: state.Settings) -> state.Settings:
    ids = list(providers.PROVIDERS)
    labels = []
    for info in providers.PROVIDERS.values():
        reason = info.available()
        labels.append(info.label + (f"  ({reason})" if reason else ""))
    chosen = tui.select(
        "Which AI should review packages?", labels,
        ids.index(settings.provider) if settings.provider in ids else 0)
    if chosen is None:
        if settings.provider in ids:
            return settings
        raise GuardError("no AI chosen")
    info = providers.PROVIDERS[ids[chosen]]
    if reason := info.available():
        raise GuardError(reason)
    model: int | None = 0
    if len(info.models) > 1:
        known = info.models.index(settings.model) if settings.model in info.models else 0
        model = tui.select("Model", list(info.models), known)
        if model is None:
            return settings if settings.provider in ids else choose_provider(settings)
    settings = replace(settings, provider=info.id, model=info.models[model])
    settings.save()
    if info.needs_key and secrets.load(info.id) is None:
        connect(info.id, settings.model)
    return settings


def connect(
    provider_id: str, model: str, replace_key: bool = False, ask: bool = True,
) -> providers.Provider | None:
    """None means that the user works without AI. Load or ask for the key. A new key is stored only after the service accepted it."""
    if provider_id == providers.NO_AI:
        return None
    if provider_id not in providers.PROVIDERS:
        raise GuardError("no AI service was chosen, choose one in the menu")
    info = providers.PROVIDERS[provider_id]
    if reason := info.available():
        raise GuardError(reason)
    if not info.needs_key:
        provider = providers.create(provider_id, model, None)
        provider.check()
        return provider
    key = None if replace_key else secrets.load(provider_id)
    for _ in range(3):
        entered = key is None
        if entered and not ask:
            raise GuardError("there is no valid API key, enter one in the menu")
        if key is None:
            ui.say("The key is not shown while you type or paste it. Enter without a key goes back.", "dim")
            key = secrets.prompt(f"{info.label} API key: ")
        provider = providers.create(provider_id, model, key)
        try:
            provider.check()
        except providers.AuthError:
            ui.error("The service rejected this key. It must be pasted as one line.")
            key = None
            continue
        if entered:
            secrets.store(provider_id, key)
            ui.say("Key saved in the system keyring.", "green")
        return provider
    raise GuardError("No valid API key")


def key_menu() -> None:
    infos = [i for i in providers.PROVIDERS.values() if i.needs_key]
    while True:
        saved = [secrets.load(i.id) is not None for i in infos]
        labels = [f"{i.label}: " + ("saved" if s else "none") for i, s in zip(infos, saved)]
        chosen = tui.select("API keys (never shown)", labels, colors=[tui.GO if s else "" for s in saved])
        if chosen is None:
            return
        info = infos[chosen]
        actions = ["Enter a new key"] + (["Delete the key"] if saved[chosen] else [])
        action = tui.select(info.label, actions, colors=(tui.GO, tui.BLOCK))
        if action == 0:
            connect(info.id, info.models[0], replace_key=True)
        elif action == 1:
            secrets.delete(info.id)


# --- trusted sources ----------------------------------------------------------------------------

def trust_menu(settings: state.Settings) -> None:
    with ui.console.status("Reading installed AUR packages..."):
        packages = aur.installed_packages(settings.ignore)

        def sources(package: AurPackage) -> frozenset[str] | None:
            try:
                return changes.source_identities(aur.newest_srcinfo(package.pkgbase, state.cache_dir() / "git"))
            except GuardError:
                return None
        with ThreadPoolExecutor(4) as pool:
            found = list(pool.map(sources, packages))
    trust = state.Trust()
    rows = [(p, s) for p, s in zip(packages, found) if s is not None and p.maintainer]
    labels = [f"{p.pkgbase}  ·  {p.maintainer}  ·  {f'{len(s)} sources: ' if len(s) > 1 else ''}{', '.join(sorted(s)) or 'local files'}" for p, s in rows]
    before = {i for i, (p, s) in enumerate(rows) if trust.holds(p.pkgbase, p.maintainer, s)}
    after = tui.checklist(
        "Trusted sources: version and checksum updates install without the 2-day wait",
        labels, before, footer="orphaned packages are not listed")
    for i in after - before:
        trust.add(rows[i][0].pkgbase, rows[i][0].maintainer, rows[i][1])
    for i in before - after:
        trust.remove(rows[i][0].pkgbase)


# --- lists --------------------------------------------------------------------------------------

def _add_name(title: str, add: Callable[[str], None]) -> None:
    """Ask until the name is valid or the user goes back."""
    while name := tui.text_input(title, "> "):
        try:
            add(name)
        except GuardError as exc:
            ui.error(f"{exc}: {name}")
        else:
            ui.say(f"Added: {name}", "green")
            return


def blacklist_menu(blacklist: lists.Blacklist) -> None:
    kinds = {"library": "library", "package": "AUR package"}
    while True:
        dropped = blacklist.dropped_entries()
        chosen = tui.select("Blacklist", [
            f"Dropped by their source, your decision ({len(dropped)})",
            "Libraries and my entries",
            "Search",
            "Add a library",
            "Add an AUR package",
        ], colors=(tui.OPTION, tui.BLOCK, tui.SERVICE, tui.GO, tui.GO))
        if chosen is None:
            return
        if chosen == 0:
            shown = dropped
        elif chosen == 1:
            shown = [e for e in blacklist.entries() if e["kind"] == "library" or "manual" in e["sources"]]
        elif chosen == 2:
            word = tui.text_input("Search the blacklist", "> ")
            shown = [e for e in blacklist.entries() if word and word.lower() in e["name"].lower()]
        else:
            kind = "library" if chosen == 3 else "package"
            _add_name("Library to block" if chosen == 3 else "AUR package to block",
                      lambda name: blacklist.add_manual(name, kind))
            blacklist.save()
            continue
        if not shown:
            ui.say("Nothing to show.", "dim")
            continue
        labels = [f"{e['name']}  ·  {kinds[e['kind']]}  ·  {', '.join(e['sources'])}" for e in shown]
        before = {i for i, e in enumerate(shown) if e["active"]}
        after = tui.checklist("Ticked = blocked", labels, before, color=tui.BLOCK)
        for i in before ^ after:
            blacklist.set_active(shown[i]["name"], shown[i]["kind"], i in after)
        if chosen == 0:
            for i in after:   # the user decided to keep it, so do not ask again
                blacklist.add_manual(shown[i]["name"], shown[i]["kind"])
        blacklist.save()


def whitelist_menu() -> None:
    while True:
        whitelist = lists.Whitelist.load()
        names = sorted(whitelist.names())
        chosen = tui.select(
            "Dependencies that need no agent",
            ["Add a dependency", *names],
            colors=(tui.GO, *[tui.ALLOW] * len(names)),
            footer="choosing a name removes it · official repositories are allowed anyway")
        if chosen is None:
            return
        if chosen == 0:
            _add_name("Dependency to allow", whitelist.add)
        else:
            whitelist.remove(names[chosen - 1])
        whitelist.save()


# --- other settings -----------------------------------------------------------------------------

def edit_notes() -> None:
    editor = shlex.split(os.environ.get("VISUAL") or os.environ.get("EDITOR") or "nano")
    try:
        subprocess.run([*editor, str(state.notes_path())], check=False)
    except OSError:
        raise GuardError("cannot start the editor; edit this file: " + str(state.notes_path())) from None


def report_folder(settings: state.Settings) -> None:
    answer = tui.text_input(
        "Folder for reports",
        f"[{settings.reports()}] > ", str(settings.reports()))
    if not answer or answer == str(settings.reports()):
        return
    path = Path(answer).expanduser()
    if not path.is_absolute():
        raise GuardError("please give a full path")
    try:
        path.mkdir(parents=True, exist_ok=True)
    except OSError:
        raise GuardError("cannot create this folder") from None
    if not os.access(path, os.W_OK):
        raise GuardError("cannot write to this folder")
    replace(settings, report_dir=str(path)).save()
