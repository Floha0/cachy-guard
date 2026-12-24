import json
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from email.utils import format_datetime

import pytest

from cachy_guard import feeds
from cachy_guard.lists import Library
from cachy_guard.models import GuardError

NEWS = feeds._NEWS_URL
BASE = feeds._MALWARE_BASE


class FakeResponse:
    def __init__(self, data: bytes):
        self._data = data
        self._pos = 0

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def read(self, n=-1):
        if n is None or n < 0:
            chunk = self._data[self._pos:]
        else:
            chunk = self._data[self._pos:self._pos + n]
        self._pos += len(chunk)
        return chunk


class FakeOpener:
    def __init__(self, routes):
        self.routes = routes
        self.requests = []

    def open(self, request, timeout=None):
        self.requests.append((request, timeout))
        value = self.routes[request.full_url]
        if callable(value):
            value = value(request)
        if isinstance(value, BaseException):
            raise value
        return FakeResponse(value)


@pytest.fixture
def fake(monkeypatch):
    opener = FakeOpener({})
    monkeypatch.setattr(feeds.urllib.request, "build_opener", lambda handler=None: opener)
    return opener


def rss(items: str) -> bytes:
    body = f'<?xml version="1.0"?><rss version="2.0"><channel>{items}</channel></rss>'
    return body.encode()


def item(title, link, when: datetime, description=""):
    return (
        f"<item><title>{title}</title><link>{link}</link>"
        f"<pubDate>{format_datetime(when)}</pubDate>"
        f"<description>{description}</description></item>"
    )


def test_arch_news_filters_sorts_and_strips_html(fake):
    since = int(datetime(2024, 1, 1, tzinfo=timezone.utc).timestamp())
    fake.routes[NEWS] = rss(
        item("Old", "https://archlinux.org/news/old/", datetime(2023, 1, 1, tzinfo=timezone.utc))
        + item("One", "https://archlinux.org/news/one/", datetime(2025, 1, 3, 10, tzinfo=timezone.utc),
               "&lt;p&gt;Hello &lt;b&gt;world&lt;/b&gt;&lt;/p&gt;")
        + item("Two", "https://evil.example/x", datetime(2025, 1, 10, 10, tzinfo=timezone.utc),
               "&lt;script&gt;evil()&lt;/script&gt;Visible")
    )
    news = feeds.arch_news(since)
    assert [n.title for n in news] == ["Two", "One"]
    assert news[0].link == ""
    assert news[0].text == "Visible"
    assert news[1].link == "https://archlinux.org/news/one/"
    assert news[1].text == "Hello world"
    assert news[1].published == int(datetime(2025, 1, 3, 10, tzinfo=timezone.utc).timestamp())
    request, timeout = fake.requests[0]
    assert timeout == 20
    assert request.get_header("User-agent") == "cachy-guard"


def test_arch_news_oldest_twenty_first_so_that_the_next_run_shows_the_rest(fake):
    base = datetime(2025, 1, 1, tzinfo=timezone.utc)
    fake.routes[NEWS] = rss("".join(
        item(f"N{i}", "https://archlinux.org/news/x/", base + timedelta(days=i))
        for i in range(25)
    ))
    news = feeds.arch_news(0)
    assert len(news) == 20
    assert news[0].title == "N19" and news[-1].title == "N0"
    assert [n.title for n in feeds.arch_news(news[0].published)] == ["N24", "N23", "N22", "N21", "N20"]


def test_news_from_the_future_cannot_hide_later_news(fake):
    now = datetime.now(timezone.utc)
    fake.routes[NEWS] = rss(item("far", "https://archlinux.org/news/x/", now + timedelta(days=900))
                            + item("real", "https://archlinux.org/news/y/", now - timedelta(days=1)))
    assert [n.title for n in feeds.arch_news(0)] == ["real"]


def test_incomplete_answer_is_refused(fake, monkeypatch):
    monkeypatch.setattr(FakeResponse, "length", 990, raising=False)
    fake.routes[NEWS] = rss("")
    with pytest.raises(GuardError, match="not complete"):
        feeds.arch_news(0)


@pytest.mark.parametrize("payload", [
    b'<?xml version="1.0"?><!DOCTYPE rss [<!ENTITY x "y">]><rss><channel></channel></rss>',
    b"<rss><channel><item></rss>",
    b"x" * (2 * 1024 * 1024 + 1),
])
def test_arch_news_rejects_bad_documents(fake, payload):
    fake.routes[NEWS] = payload
    with pytest.raises(GuardError):
        feeds.arch_news(0)


def test_redirect_handler_refuses_other_host():
    handler = feeds._SameHostRedirectHandler()
    req = urllib.request.Request(NEWS)
    assert handler.redirect_request(req, None, 302, "", {}, "https://evil.example/x") is None
    assert handler.redirect_request(req, None, 302, "", {}, "http://archlinux.org/x") is None
    assert handler.redirect_request(req, None, 302, "", {}, "https://archlinux.org/other") is not None


def malware_routes(fake, libraries=b"foo\n@a/b\n", packages=(b"pkg-a\n", b"pkg-b\n", b"pkg-c\n")):
    fake.routes[f"{BASE}/aur-infected/npm-packages.txt"] = libraries
    for campaign, data in zip(("aur-infected", "chaos-rat", "russian-spam"), packages):
        fake.routes[f"{BASE}/{campaign}/packages.txt"] = data


def test_malware_lists_parses_comments_and_skips_invalid(fake):
    malware_routes(
        fake,
        libraries=b"# comment\nfoo\n@scope/bar\nbad name!\nUPPER\nfoo # trailing\n\n",
        packages=(b"pkg-a # note\n", b"pkg-b\n", b"pkg-a\npkg-c\n"),
    )
    libraries, packages = feeds.malware_lists()
    assert libraries == {"foo", "@scope/bar", "UPPER"}
    assert packages == {"pkg-a", "pkg-b", "pkg-c"}
    assert all(timeout == 20 for _, timeout in fake.requests)


def test_malware_lists_empty_result_is_an_error(fake):
    malware_routes(fake, packages=(b"# none\n", b"", b"bad name!\n"))
    with pytest.raises(GuardError):
        feeds.malware_lists()


def test_fetch_errors_hide_details(fake):
    fake.routes[NEWS] = urllib.error.URLError("https://secret-detail.invalid/")
    with pytest.raises(GuardError) as caught:
        feeds.arch_news(0)
    assert "secret-detail" not in str(caught.value)


def osv_route(fake, payload):
    def handler(request):
        assert request.get_method() == "POST"
        assert request.get_header("User-agent") == "cachy-guard"
        return json.dumps(payload).encode()

    fake.routes[feeds._OSV_URL] = handler


def test_osv_with_version_returns_mal_ids(fake):
    bodies = []

    def handler(request):
        bodies.append(json.loads(request.data))
        return json.dumps({"vulns": [{"id": "MAL-1"}, {"id": "GHSA-1"}, {"id": "MAL-2"}]}).encode()

    fake.routes[feeds._OSV_URL] = handler
    assert feeds.osv(Library("npm", "foo", "1.2.3")) == (("MAL-1", "MAL-2"), ())
    assert bodies[0] == {
        "package": {"name": "foo", "ecosystem": "npm"},
        "version": "1.2.3",
    }


def test_osv_without_version_skips_single_version_records(fake):
    pkg = {"name": "chalk", "ecosystem": "npm"}
    osv_route(fake, {"vulns": [
        {"id": "MAL-single", "affected": [{"package": pkg, "versions": ["5.6.1"]}]},
        {"id": "MAL-empty", "affected": [{"package": pkg, "versions": []}]},
        {"id": "MAL-range", "affected": [{"package": pkg, "versions": ["1.0"],
            "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}]}]}]},
        {"id": "MAL-fixed", "affected": [{"package": pkg, "versions": ["1.0"],
            "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "2.0"}]}]}]},
        {"id": "MAL-lastaffected", "affected": [{"package": pkg, "versions": ["1.0"],
            "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"last_affected": "2.0"}]}]}]},
        {"id": "MAL-other", "affected": [{"package": {"name": "other", "ecosystem": "npm"},
                                          "versions": []}]},
        {"id": "MAL-empty"},
        {"id": "GHSA-x", "affected": [{"package": pkg, "versions": []}]},
        {"id": "MAL-empty", "affected": [{"package": pkg, "versions": []}]},
    ]})
    assert feeds.osv(Library("npm", "chalk")) == (("MAL-empty", "MAL-range"), ("MAL-single", "MAL-fixed", "MAL-lastaffected", "MAL-other"))


@pytest.mark.parametrize("ecosystem,osv_name", [
    ("pypi", "PyPI"), ("cargo", "crates.io"), ("go", "Go"), ("gem", "RubyGems"),
])
def test_osv_ecosystem_names(fake, ecosystem, osv_name):
    bodies = []

    def handler(request):
        bodies.append(json.loads(request.data))
        return b'{"vulns": []}'

    fake.routes[feeds._OSV_URL] = handler
    assert feeds.osv(Library(ecosystem, "thing")) == ((), ())
    assert bodies[0]["package"] == {"name": "thing", "ecosystem": osv_name}
    assert "version" not in bodies[0]


def test_osv_invalid_library_and_response(fake):
    with pytest.raises(GuardError):
        feeds.osv(Library("weird", "thing"))
    fake.routes[feeds._OSV_URL] = b"not json"
    with pytest.raises(GuardError):
        feeds.osv(Library("npm", "foo"))
