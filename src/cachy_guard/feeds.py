"""Fixed-host network feeds: Arch news, malware name lists, OSV."""

from __future__ import annotations

import json
import re
import time
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from datetime import timezone
from email.utils import parsedate_to_datetime
from html.parser import HTMLParser

from .lists import NAME, Library
from .models import GuardError, NewsItem
from .ui import clean

TIMEOUT = 20
_MAX_BYTES = 2 * 1024 * 1024
_NEWS_URL = "https://archlinux.org/feeds/news/"
_MALWARE_BASE = "https://raw.githubusercontent.com/lenucksi/aur-malware-check/HEAD/data/campaigns"
_OSV_URL = "https://api.osv.dev/v1/query"
_ECOSYSTEMS = {
    "npm": "npm",
    "pypi": "PyPI",
    "cargo": "crates.io",
    "go": "Go",
    "gem": "RubyGems",
}


class _SameHostRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        parsed = urllib.parse.urlparse(newurl)
        original = urllib.parse.urlparse(req.full_url)
        if parsed.scheme != "https" or parsed.hostname != original.hostname:
            return None
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _fetch(url: str, limit: int = _MAX_BYTES, data: bytes | None = None) -> bytes:
    if not url.startswith("https://"):
        raise GuardError("network request failed")
    headers = {"User-Agent": "cachy-guard"}
    if data is not None:
        headers["Content-Type"] = "application/json"
        headers["Accept"] = "application/json"
    request = urllib.request.Request(url, data=data, headers=headers)
    try:
        opener = urllib.request.build_opener(_SameHostRedirectHandler())
        with opener.open(request, timeout=TIMEOUT) as response:
            payload = response.read(limit + 1)
            missing = getattr(response, "length", 0)   # what the server announced and did not send
    except GuardError:
        raise
    except Exception:
        raise GuardError("network request failed") from None
    if isinstance(payload, str):
        payload = payload.encode("utf-8")
    if not isinstance(payload, (bytes, bytearray)):
        raise GuardError("network request failed")
    if len(payload) > limit:
        raise GuardError("response too large")
    if isinstance(missing, int) and missing > 0:
        raise GuardError("the answer is not complete")
    return bytes(payload)


def _clean_text(text: str) -> str:
    return re.sub(r"\s+", " ", clean(text)).strip()


class _HTMLText(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self._skip = 0

    def handle_starttag(self, tag: str, attrs: list) -> None:
        if tag in {"script", "style"}:
            self._skip += 1
        if tag in {"br", "p", "div", "li", "tr"}:
            self.parts.append("\n")

    def handle_endtag(self, tag: str) -> None:
        if tag in {"script", "style"} and self._skip:
            self._skip -= 1
        if tag in {"p", "div", "li", "tr"}:
            self.parts.append("\n")

    def handle_data(self, data: str) -> None:
        if not self._skip:
            self.parts.append(data)


def _html_text(html: str) -> str:
    parser = _HTMLText()
    try:
        parser.feed(html)
        parser.close()
    except Exception:
        return ""
    return re.sub(r"\s+", " ", clean("".join(parser.parts), multiline=True)).strip()[:2000]


def arch_news(since: int) -> list[NewsItem]:
    data = _fetch(_NEWS_URL, _MAX_BYTES)
    lowered = data.lower()
    if b"<!doctype" in lowered or b"<!entity" in lowered:
        raise GuardError("invalid news feed")
    try:
        root = ET.fromstring(data)
    except ET.ParseError:
        raise GuardError("invalid news feed") from None
    items: list[NewsItem] = []
    for node in root.iter("item"):
        try:
            published_at = parsedate_to_datetime((node.findtext("pubDate") or "").strip())
        except (TypeError, ValueError):
            continue
        if published_at is None:
            continue
        if published_at.tzinfo is None:
            published_at = published_at.replace(tzinfo=timezone.utc)
        published = int(published_at.timestamp())
        if published <= since or published > time.time() + 24 * 3600:   # a wrong date would hide later news
            continue
        link = clean((node.findtext("link") or "").strip())
        if not link.startswith("https://archlinux.org/"):
            link = ""
        items.append(NewsItem(
            _clean_text(node.findtext("title") or ""),
            link,
            published,
            _html_text(node.findtext("description") or ""),
        ))
    items.sort(key=lambda item: item.published)
    return items[:20][::-1]   # the oldest unread ones; the next run shows the rest


def _listed_names(data: bytes) -> set[str]:
    names: set[str] = set()
    for line in data.decode("utf-8", "replace").splitlines():
        name = line.split("#", 1)[0].strip()
        if name and len(name) <= 214 and NAME.fullmatch(name):
            names.add(name)
    return names


def malware_lists() -> tuple[set[str], set[str]]:
    libraries = _listed_names(_fetch(f"{_MALWARE_BASE}/aur-infected/npm-packages.txt", _MAX_BYTES))
    campaigns = [_listed_names(_fetch(f"{_MALWARE_BASE}/{campaign}/packages.txt", _MAX_BYTES))
                 for campaign in ("aur-infected", "chaos-rat", "russian-spam")]
    if not libraries or not all(campaigns):
        raise GuardError("malware lists are empty")
    return libraries, set().union(*campaigns)


def _affects_without_version(vuln: dict, name: str, ecosystem: str) -> bool:
    affected = vuln.get("affected")
    if not isinstance(affected, list):
        return False
    for entry in affected:
        if not isinstance(entry, dict):
            continue
        package = entry.get("package")
        if isinstance(package, dict):
            if package.get("name") not in (None, name):
                continue
            package_ecosystem = package.get("ecosystem")
            if package_ecosystem is not None and str(package_ecosystem).lower() != ecosystem.lower():
                continue
        if not entry.get("versions"):
            return True
        ranges = entry.get("ranges")
        if not isinstance(ranges, list):
            continue
        for rng in ranges:
            if not isinstance(rng, dict):
                continue
            events = rng.get("events")
            if not isinstance(events, list):
                continue
            introduced_zero = False
            has_end = False
            for event in events:
                if not isinstance(event, dict):
                    continue
                if event.get("introduced") == "0":
                    introduced_zero = True
                if "fixed" in event or "last_affected" in event:
                    has_end = True
            if introduced_zero and not has_end:
                return True
    return False


def osv(library: Library) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Reports that condemn this library, and reports about some versions of it only.

    The second kind matters when the update names no version: the bad one could be installed,
    but a popular library with one hijacked release looks the same, so that is for the agent.
    """
    ecosystem = _ECOSYSTEMS.get(library.ecosystem) if isinstance(library.ecosystem, str) else None
    if ecosystem is None or not isinstance(library.name, str) or not library.name:
        raise GuardError("invalid library")
    query: dict = {"package": {"name": library.name, "ecosystem": ecosystem}}
    if library.version:
        query["version"] = library.version
    try:
        payload = json.loads(_fetch(_OSV_URL, _MAX_BYTES, data=json.dumps(query).encode("utf-8")).decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise GuardError("invalid OSV response") from None
    if not isinstance(payload, dict):
        raise GuardError("invalid OSV response")
    vulns = payload.get("vulns", [])
    if not isinstance(vulns, list):
        raise GuardError("invalid OSV response")
    result: list[str] = []
    partial: list[str] = []
    seen: set[str] = set()
    for vuln in vulns:
        if not isinstance(vuln, dict):
            continue
        vid = vuln.get("id")
        if not isinstance(vid, str) or not vid.startswith("MAL-") or vid in seen or vuln.get("withdrawn"):
            continue
        if library.version or _affects_without_version(vuln, library.name, ecosystem):
            seen.add(vid)
            result.append(vid)
        else:
            partial.append(clean(vid)[:40])
    return tuple(result), tuple(dict.fromkeys(p for p in partial if p not in seen))
