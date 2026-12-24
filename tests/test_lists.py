import json

import pytest

from cachy_guard import state
from cachy_guard.lists import (
    NAME,
    Blacklist,
    Library,
    Whitelist,
    libraries,
    package_json_libraries,
)
from cachy_guard.models import GuardError


@pytest.fixture(autouse=True)
def dirs(tmp_path, monkeypatch):
    for v in ("XDG_CONFIG_HOME", "XDG_STATE_HOME", "XDG_CACHE_HOME"):
        monkeypatch.setenv(v, str(tmp_path / v))
    monkeypatch.setenv("HOME", str(tmp_path))


def lib(ecosystem, name, version=""):
    return Library(ecosystem, name, version)


@pytest.mark.parametrize("text,expected", [
    ("npm install foo bar@1.2.3", {lib("npm", "foo"), lib("npm", "bar", "1.2.3")}),
    ("npm i -g @scope/pkg@2.0", {lib("npm", "@scope/pkg", "2.0")}),
    ("npm install --save-dev foo", {lib("npm", "foo")}),
    ("npm add foo", {lib("npm", "foo")}),
    ("npx --yes foo@latest", {lib("npm", "foo", "latest")}),
    ("npx -y foo", {lib("npm", "foo")}),
    ("pnpm add foo", {lib("npm", "foo")}),
    ("pnpm dlx foo@1", {lib("npm", "foo", "1")}),
    ("yarn add foo", {lib("npm", "foo")}),
    ("yarn dlx foo", {lib("npm", "foo")}),
    ("yarn global add foo", {lib("npm", "foo")}),
    ("bun add foo", {lib("npm", "foo")}),
    ("bun install foo", {lib("npm", "foo")}),
    ("bun x foo@1", {lib("npm", "foo", "1")}),
    ("bunx foo", {lib("npm", "foo")}),
    ("pip install foo==1.2.3 bar", {lib("pypi", "foo", "1.2.3"), lib("pypi", "bar")}),
    ("pip3 install --upgrade foo", {lib("pypi", "foo")}),
    ("python -m pip install foo~=2.0", {lib("pypi", "foo", "2.0")}),
    ("python3.12 -m pip install foo", {lib("pypi", "foo")}),
    ("/usr/bin/python3 -m pip install foo", {lib("pypi", "foo")}),
    ("uv pip install foo", {lib("pypi", "foo")}),
    ("pipx install foo", {lib("pypi", "foo")}),
    ("uvx foo@1.2", {lib("pypi", "foo", "1.2")}),
    ("cargo install ripgrep", {lib("cargo", "ripgrep")}),
    ("cargo install --root /tmp/x ripgrep", {lib("cargo", "ripgrep")}),
    ("go install example.com/cmd@v1.2.3", {lib("go", "example.com/cmd", "v1.2.3")}),
    ("gem install rails", {lib("gem", "rails")}),
    ("gem install rails -v 7.1.0", {lib("gem", "rails", "7.1.0")}),
    ("pip install 'requests[security]==2.32'", {lib("pypi", "requests", "2.32")}),
    ('npm install "foo" \'bar@1\'', {lib("npm", "foo"), lib("npm", "bar", "1")}),
    ("npm install foo && pip install bar ; cargo install baz | cat", {
        lib("npm", "foo"), lib("pypi", "bar"), lib("cargo", "baz")}),
    ("true || npm install foo", {lib("npm", "foo")}),
    ("npm install \\\n  foo \\\n  bar", {lib("npm", "foo"), lib("npm", "bar")}),
    ('sh -c "npm install foo"', {lib("npm", "foo")}),
    ("bash -lc 'pip install bar'", {lib("pypi", "bar")}),
    ("/bin/sh -c 'npx foo'", {lib("npm", "foo")}),
    ("sudo npm install foo", {lib("npm", "foo")}),
    ("FOO=1 npm install foo", {lib("npm", "foo")}),
    ("pip install --index-url https://example.invalid/simple foo", {lib("pypi", "foo")}),
    ("pip install -r requirements.txt foo", {lib("pypi", "foo")}),
    ("npm install --registry https://example.invalid foo", {lib("npm", "foo")}),
    ("npm exec --package foo@1 foo-bin arg", {lib("npm", "foo", "1")}),
    ("uvx --from foo tool arg", {lib("pypi", "foo")}),
    ("uvx -p 3.12 foo", {lib("pypi", "foo")}),
    ("pip install foo > /tmp/log.txt", {lib("pypi", "foo")}),
])
def test_libraries_commands(text, expected):
    assert libraries(text) == expected


@pytest.mark.parametrize("text", [
    "npm install ./foo /tmp/bar ../foo ~/foo https://example.com/x.tgz $PKG ${FOO}",
    "npm ci",
    "yarn install",
    "cargo build foo",
    "echo npm install foo",
    "# npm install foo\npip list",
    "gem install ./foo.gem",
    "npm install foo$BAR",
])
def test_libraries_rejects_non_names(text):
    assert libraries(text) == set()


def test_libraries_pypi_direct_url_is_not_a_name():
    assert libraries("pip install https://example.invalid/foo-1.tgz") == set()


def test_package_json_libraries():
    text = json.dumps({
        "dependencies": {"foo": "1.2.3", "@a/b": "^2.0.0", "bad name": "1.0.0"},
        "devDependencies": {"bar": "*"},
        "optionalDependencies": {"baz": "~3.0"},
        "peerDependencies": {"nope": "1.0.0"},
    })
    assert package_json_libraries(text) == {
        lib("npm", "foo", "1.2.3"), lib("npm", "@a/b"), lib("npm", "bar"), lib("npm", "baz"),
    }
    assert package_json_libraries("not json") == set()
    assert package_json_libraries("[]") == set()


def test_name_regex():
    assert NAME.fullmatch("@scope/pkg-1")
    assert NAME.fullmatch("a_b.c+d")
    assert not NAME.fullmatch("bad name")
    assert not NAME.fullmatch("-bad")
    assert not NAME.fullmatch("")


def entry(blacklist, name, kind="library"):
    return next(e for e in blacklist.entries() if e["name"] == name and e["kind"] == kind)


def test_blacklist_builtins_on_first_load():
    bl = Blacklist.load()
    names = {e["name"] for e in bl.entries() if e["kind"] == "library"}
    assert {"atomic-lockfile", "js-digest", "lockfile-js", "nextfile-js"} <= names
    for name in ("atomic-lockfile", "js-digest", "lockfile-js", "nextfile-js"):
        e = entry(bl, name)
        assert e["sources"] == ["manual"] and e["active"] is True and e["dropped"] == []


def test_blacklist_save_load_round_trip():
    bl = Blacklist.load()
    bl.add_manual("mine", "library")
    bl.save()
    again = Blacklist.load()
    assert entry(again, "mine")["sources"] == ["manual"]


def test_blacklist_manual_validation():
    bl = Blacklist.load()
    with pytest.raises(GuardError):
        bl.add_manual("bad name!", "library")
    with pytest.raises(GuardError):
        bl.add_manual("x" * 215, "library")
    with pytest.raises(GuardError):
        bl.add_manual("fine", "other")
    with pytest.raises(GuardError):
        bl.set_active("missing", "library", False)
    with pytest.raises(GuardError):
        bl.merge("elsewhere", "library", {"x"})


def test_blacklist_merge_drops_without_deactivating():
    bl = Blacklist.load()
    bl.merge("aur-malware-check", "library", {"evil", "gone"})
    assert entry(bl, "evil")["sources"] == ["aur-malware-check"]
    bl.merge("aur-malware-check", "library", {"evil"})
    gone = entry(bl, "gone")
    assert gone["active"] is True
    assert gone["sources"] == ["aur-malware-check"]
    assert gone["dropped"] == ["aur-malware-check"]
    assert [e["name"] for e in bl.dropped_entries()] == ["gone"]
    bl.merge("aur-malware-check", "library", {"evil", "gone"})
    assert entry(bl, "gone")["dropped"] == []
    assert bl.dropped_entries() == []


def test_blacklist_manual_source_is_never_dropped_entry():
    bl = Blacklist.load()
    bl.merge("osv", "library", {"mine"})
    bl.add_manual("mine", "library")
    bl.merge("osv", "library", set())
    assert entry(bl, "mine")["dropped"] == ["osv"]
    assert "mine" not in {e["name"] for e in bl.dropped_entries()}


def test_blacklist_deactivated_stays_inactive_on_merge():
    bl = Blacklist.load()
    bl.merge("osv", "library", {"foo"})
    bl.set_active("foo", "library", False)
    bl.merge("osv", "library", {"foo"})
    bl.merge("aur-malware-check", "library", {"foo"})
    assert entry(bl, "foo")["active"] is False
    assert entry(bl, "foo")["sources"] == ["aur-malware-check", "osv"]


def test_blacklist_check_library_boundaries():
    bl = Blacklist.load()
    text = (
        "npm install my-js-digest js-digest-x @x/js-digest\n"
        "npm install js-digest@4.2.2 \"js-digest\" node_modules/js-digest\n"
        "JS-DIGEST again\n"
    )
    hits = bl.check({"PKGBUILD": text}, [])
    assert [(h.name, h.kind, h.where) for h in hits] == [
        ("js-digest", "library", "PKGBUILD:2"),
        ("js-digest", "library", "PKGBUILD:3"),
    ]
    assert hits[0].sources == ("manual",)


def test_blacklist_check_scoped_name():
    bl = Blacklist.load()
    bl.add_manual("@x/js-digest", "library")
    hits = bl.check({"f": "@x/js-digest node_modules/@x/js-digest"}, [])
    assert {h.name for h in hits} == {"@x/js-digest"}


def test_blacklist_check_packages_and_inactive():
    bl = Blacklist.load()
    bl.add_manual("evilpkg", "package")
    bl.add_manual("quietpkg", "package")
    bl.set_active("quietpkg", "package", False)
    hits = bl.check({}, ["other", "evilpkg", "quietpkg", "evilpkg"])
    assert [(h.name, h.kind, h.where) for h in hits] == [("evilpkg", "package", "evilpkg")]


def test_blacklist_check_large_text():
    bl = Blacklist.load()
    text = ("filler word " * 90000) + "\njs-digest\n" + ("more filler " * 1000)
    assert len(text) > 1024 * 1024
    hits = bl.check({"big.txt": text}, [f"pkg{i}" for i in range(2000)])
    assert [(h.name, h.where) for h in hits] == [("js-digest", "big.txt:2")]


def test_whitelist_round_trip_and_validation():
    wl = Whitelist.load()
    assert wl.names() == frozenset()
    wl.add("foo")
    wl.add("bar")
    wl.save()
    path = state.config_dir() / "whitelist.json"
    assert json.loads(path.read_text()) == {"dependencies": ["bar", "foo"]}
    assert Whitelist.load().names() == frozenset({"foo", "bar"})
    wl.remove("foo")
    wl.remove("missing")
    assert wl.names() == frozenset({"bar"})
    with pytest.raises(GuardError):
        wl.add("bad name!")
