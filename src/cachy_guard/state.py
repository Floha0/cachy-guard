"""Settings and approval records. Neither ever contains an API key."""

from __future__ import annotations

import json
import os
import subprocess
import tempfile
from collections.abc import Iterable
from dataclasses import asdict, dataclass
from pathlib import Path

from .models import GuardError

def _dir(variable: str, fallback: str) -> Path:
    base = os.environ.get(variable, "")
    root = Path(base) if base.startswith("/") else Path.home() / fallback
    return root / "cachy-guard"


def config_dir() -> Path:
    return _dir("XDG_CONFIG_HOME", ".config")


def state_dir() -> Path:
    return _dir("XDG_STATE_HOME", ".local/state")


def cache_dir() -> Path:
    return _dir("XDG_CACHE_HOME", ".cache")


def _read(path: Path) -> dict:
    try:
        data = json.loads(path.read_text("utf-8"))
    except FileNotFoundError:
        return {}
    except (OSError, ValueError):
        raise GuardError(f"cannot read {path}") from None
    if not isinstance(data, dict):
        raise GuardError(f"cannot read {path}")
    return data


def _write(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, name = tempfile.mkstemp(dir=path.parent, prefix=path.name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(data, handle, indent=2, sort_keys=True)
            handle.flush()
            os.fsync(handle.fileno())   # a power cut must not leave an empty or an older list
        os.replace(name, path)
        folder = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(folder)
        finally:
            os.close(folder)
    except BaseException:
        Path(name).unlink(missing_ok=True)
        raise


@dataclass(frozen=True)
class Settings:
    provider: str = ""
    model: str = ""
    ignore: tuple[str, ...] = ()
    report_dir: str = ""

    @classmethod
    def load(cls) -> Settings:
        data = _read(config_dir() / "config.json")
        ignore = data.get("ignore", [])
        if not isinstance(ignore, list) or not all(isinstance(n, str) for n in ignore):
            raise GuardError(f'"ignore" in {config_dir() / "config.json"} must be a list of names, like ["zoom"]')
        return cls(
            provider=str(data.get("provider", "")),
            model=str(data.get("model", "")),
            ignore=tuple(ignore),
            report_dir=str(data.get("report_dir", "")),
        )

    def save(self) -> None:
        _write(config_dir() / "config.json", asdict(self))

    def reports(self) -> Path:
        return Path(self.report_dir).expanduser() if self.report_dir else documents_dir() / "cachy-guard-reports"


def documents_dir() -> Path:
    try:
        done = subprocess.run(
            ["/usr/bin/xdg-user-dir", "DOCUMENTS"], capture_output=True, text=True, timeout=5, check=False)
        path = Path(done.stdout.strip())
        if done.returncode == 0 and path.is_absolute() and path != Path.home():
            return path
    except (OSError, subprocess.TimeoutExpired):
        pass
    return Path.home() / "Documents"


NOTES_TEMPLATE = """# Extra instructions for the reviewing agent
# Save and close the editor to return to the menu.
#
# Lines that start with "#" are not sent. Write one instruction per line, for example:
#
# Pay extra attention to newly added npm or pip libraries.
"""


def notes_path() -> Path:
    path = config_dir() / "agent-notes.md"
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        path.write_text(NOTES_TEMPLATE, "utf-8")
    return path


def agent_notes() -> str:
    try:
        lines = notes_path().read_text("utf-8").splitlines()
    except (OSError, UnicodeDecodeError):
        raise GuardError("cannot read the agent notes") from None
    return "\n".join(line for line in lines if line.strip() and not line.lstrip().startswith("#"))


@dataclass(frozen=True)
class Approval:
    commit: str
    maintainer: str | None


class Approvals:
    """The last commit of each pkgbase that passed every check, and who maintained it."""

    def __init__(self) -> None:
        self._path = state_dir() / "approved.json"
        self._data = _read(self._path)

    def get(self, pkgbase: str) -> Approval | None:
        row = self._data.get(pkgbase)
        if not isinstance(row, dict) or not isinstance(row.get("commit"), str):
            return None
        return Approval(row["commit"], row.get("maintainer"))

    def record(self, pkgbase: str, commit: str, maintainer: str | None) -> None:
        self._data[pkgbase] = {"commit": commit, "maintainer": maintainer}
        _write(self._path, self._data)


class Trust:
    """Packages whose developer the user trusts. This removes the waiting period and nothing else."""

    def __init__(self) -> None:
        self._path = config_dir() / "trusted.json"
        self._data = _read(self._path)

    def names(self) -> frozenset[str]:
        return frozenset(self._data)

    def add(self, pkgbase: str, maintainer: str | None, sources: Iterable[str]) -> None:
        self._data[pkgbase] = {"maintainer": maintainer, "sources": sorted(sources)}
        _write(self._path, self._data)

    def remove(self, pkgbase: str) -> None:
        if self._data.pop(pkgbase, None) is not None:
            _write(self._path, self._data)

    def holds(self, pkgbase: str, maintainer: str | None, sources: Iterable[str]) -> bool:
        """Only for the same maintainer and the same download locations."""
        row = self._data.get(pkgbase)
        if not isinstance(row, dict):
            return False
        return maintainer is not None and row.get("maintainer") == maintainer and row.get("sources") == sorted(sources)


def build_tools() -> set[str]:
    """Packages this program installed only for a build and has not removed yet. They are written down
    at once, so that they are not forgotten after a crash."""
    names = _read(state_dir() / "build-tools.json").get("names", [])
    if not isinstance(names, list) or not all(isinstance(n, str) for n in names):
        raise GuardError(f"cannot read {state_dir() / 'build-tools.json'}")
    return set(names)


def add_build_tools(names: Iterable[str]) -> None:
    _write(state_dir() / "build-tools.json", {"names": sorted(build_tools() | set(names))})


def forget_build_tools(names: Iterable[str]) -> None:
    _write(state_dir() / "build-tools.json", {"names": sorted(build_tools() - set(names))})


def news_seen() -> int:
    """Time of the newest Arch news item that was in a report, 0 if there is none."""
    data = _read(state_dir() / "last-run.json")
    value = data.get("news", data.get("started", 0))   # earlier versions saved only the start of the run
    return value if isinstance(value, int) and not isinstance(value, bool) else 0


def record_news(published: int) -> None:
    _write(state_dir() / "last-run.json", {"news": published})
