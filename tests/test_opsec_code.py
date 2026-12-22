"""Known holes in what a project depends on, and mistakes in its GitHub workflows."""

import io
import json
import time

import pytest

from redscan import cli
from redscan.opsec import code


def hole(id_: str, *, fixed=None, severity=None, aliases=(), introduced="0") -> dict:
    """A record in the shape osv.dev gave for GHSA-35jh-r3h4-6jhm on 2026-12-22."""
    events = [{"introduced": introduced}, *([{"fixed": fixed}] if fixed else [])]
    return {"id": id_, "summary": "s", "aliases": list(aliases),
            "affected": [{"package": {}, "ranges": [{"type": "SEMVER", "events": events}]}],
            **({"database_specific": {"severity": severity}} if severity else {})}


@pytest.fixture
def osv(monkeypatch):
    """osv.dev, knowing the holes put in it: (ecosystem, name, version) to records."""
    known, asked = {}, []

    def urlopen(request, timeout):
        if request.data is None:
            id_ = request.full_url.rpartition("/")[2]
            key, record = next((key, each) for key, found in known.items() for each in found
                               if each["id"] == id_)
            record["affected"][0]["package"] = {"ecosystem": key[0], "name": key[1]}
            return io.BytesIO(json.dumps(record).encode())
        queries = json.loads(request.data)["queries"]
        asked.extend((query["package"]["ecosystem"], query["package"]["name"], query["version"])
                     for query in queries)
        results = [{"vulns": [{"id": each["id"]} for each in known[key]]} if key in known else {}
                   for key in asked[-len(queries):]]
        return io.BytesIO(json.dumps({"results": results}).encode())

    monkeypatch.setattr(code.urllib.request, "urlopen", urlopen)
    known_and_asked = type("Osv", (), {"known": known, "asked": asked})
    return known_and_asked


def told(folder) -> dict[str, tuple[str, str, str]]:
    return {check.name: (check.state, check.said, check.fix) for check in code.look(folder)}


@pytest.mark.parametrize("name, text, packages", [
    ("requirements.txt", "# x==9\nJinja2==2.4.1  # why\n"
     "ruamel_yaml[jinja2] == 0.17.1 ; python_version<'4'\n-r other.txt\n",
     [("PyPI", "jinja2", "2.4.1"), ("PyPI", "ruamel-yaml", "0.17.1")]),
    ("requirements-dev.txt", "pytest==8.0.0 \\\n    --hash=sha256:ab\n",
     [("PyPI", "pytest", "8.0.0")]),
    ("package-lock.json", json.dumps({"lockfileVersion": 3, "packages": {
        "": {"version": "1.0.0"}, "node_modules/lodash": {"version": "4.17.15"},
        "node_modules/a/node_modules/@b/c": {"version": "1.2.3"},
        "node_modules/mine": {"link": True}, "packages/mine": {"version": "9.9.9"}}}),
     [("npm", "@b/c", "1.2.3"), ("npm", "lodash", "4.17.15")]),
    ("package-lock.json", json.dumps({"lockfileVersion": 1, "dependencies": {
        "lodash": {"version": "4.17.15", "dependencies": {"x": {"version": "1.0.0"}}}}}),
     [("npm", "lodash", "4.17.15"), ("npm", "x", "1.0.0")]),
    ("yarn.lock", '# yarn lockfile v1\n\n"@b/c@^1.0.0", "@b/c@^1.2.0":\n  version "1.2.3"\n'
     '\nlodash@^4.17.0:\n  version "4.17.15"\n',
     [("npm", "@b/c", "1.2.3"), ("npm", "lodash", "4.17.15")]),
    ("yarn.lock", '__metadata:\n  version: 8\n\n"lodash@npm:^4.17.0":\n  version: 4.17.15\n',
     [("npm", "lodash", "4.17.15")]),
    ("pnpm-lock.yaml", "packages:\n\n  '@b/c@1.2.3':\n    resolution: {}\n\n"
     "  /lodash@4.17.15(react@1.0.0):\n    resolution: {}\n\nsnapshots:\n\n  lodash@4.17.15:\n",
     [("npm", "@b/c", "1.2.3"), ("npm", "lodash", "4.17.15")]),
    ("poetry.lock", '[[package]]\nname = "jinja2"\nversion = "2.4.1"\n',
     [("PyPI", "jinja2", "2.4.1")]),
    ("uv.lock", '[[package]]\nname = "mine"\nversion = "9.9.9"\nsource = { editable = "." }\n\n'
     '[[package]]\nname = "jinja2"\nversion = "2.4.1"\nsource = { registry = "x" }\n', [("PyPI", "jinja2", "2.4.1")]),
    ("Cargo.lock", '[[package]]\nname = "mine"\nversion = "9.9.9"\n\n'
     '[[package]]\nname = "time"\nversion = "0.1.42"\nsource = "registry+https://x"\n', [("crates.io", "time", "0.1.42")]),
    ("Pipfile.lock", '{"_meta": {}, "default": {"jinja2": {"version": "==2.4.1"}}, "develop": {}}',
     [("PyPI", "jinja2", "2.4.1")]),
    ("go.mod", "module me.org/x\n\ngo 1.21\n\nrequire (\n\tgithub.com/a/b v1.2.3\n\tgolang.org/x/net "
     "v0.1.0 // indirect\n)\nrequire gopkg.in/y v2.0.0+incompatible\n",
     [("Go", "github.com/a/b", "1.2.3"), ("Go", "golang.org/x/net", "0.1.0"),
      ("Go", "gopkg.in/y", "2.0.0+incompatible")]),
    ("Gemfile.lock", "GEM\n  remote: https://rubygems.org/\n  specs:\n    rack (2.0.1)\n      x (>= 1)\n"
     "\nPLATFORMS\n  ruby\n", [("RubyGems", "rack", "2.0.1")]),
    ("composer.lock", '{"packages": [{"name": "a/b", "version": "v1.0.2"}], "packages-dev": []}',
     [("Packagist", "a/b", "1.0.2")]),
])
def test_every_kind_of_lock_file_is_read(tmp_path, osv, name, text, packages):
    (tmp_path / name).write_text(text)
    checks = told(tmp_path)
    assert sorted(osv.asked) == packages and checks[name][0] == "ok"


def test_a_package_with_holes_is_told_once_with_the_version_that_closes_them(tmp_path, osv):
    osv.known["npm", "lodash", "4.17.15"] = [
        hole("GHSA-1", fixed="4.17.21", severity="HIGH", aliases=["CVE-2021-23337"]),
        hole("GHSA-2", fixed="4.17.19", severity="MODERATE", aliases=["CVE-2020-8203"])]
    (tmp_path / "web").mkdir()
    (tmp_path / "web" / "package-lock.json").write_text(
        '{"packages": {"node_modules/lodash": {"version": "4.17.15"}}}')
    state, said, fix = told(tmp_path)["lodash 4.17.15"]
    assert state == "fix" and said == "2 known holes, the worst high: CVE-2021-23337, CVE-2020-8203"
    assert "4.17.21" in fix and "web/package-lock.json" in fix


def test_the_same_hole_under_two_numbers_counts_once(tmp_path, osv):
    osv.known["PyPI", "jinja2", "2.4.1"] = [
        hole("PYSEC-1", fixed="2.10.1", aliases=["CVE-2019-10906", "GHSA-1"]),
        hole("GHSA-1", fixed="2.10.1", severity="LOW", aliases=["CVE-2019-10906"])]
    (tmp_path / "requirements.txt").write_text("jinja2==2.4.1")
    state, said, _ = told(tmp_path)["jinja2 2.4.1"]
    assert state == "look" and said == "1 known hole, low: CVE-2019-10906"


def test_the_fix_named_is_the_one_for_the_version_in_use(tmp_path, osv):
    record = hole("GHSA-1", fixed="3.2.25", severity="CRITICAL")
    record["affected"][0]["ranges"].append(
        {"type": "ECOSYSTEM", "events": [{"introduced": "4.0"}, {"fixed": "4.2.18"}]})
    osv.known["PyPI", "django", "4.1.0"] = [record, hole("GHSA-2", severity="LOW")]
    (tmp_path / "requirements.txt").write_text("Django==4.1.0")
    fix = told(tmp_path)["django 4.1.0"][2]
    assert "4.2.18" in fix and "3.2.25" not in fix and "but 1 has no fix yet" in fix


@pytest.mark.parametrize("introduced, fixed, version, closed", [
    ("4.1a1", "4.1.7", "4.1.0", True),              # as GHSA-2hrw-hx67-34x6 has it for Django
    ("0", "2.0.0-rc.1", "2.0.0-beta.3", True), ("1.0.0", "1.0.0.post1", "1.0", True),
    ("0", "0.0.0-20220315160706-3147a52a75dd", "0.0.0-20210921155107-089bfa567519", True),
    ("0", "1.10.0", "1.9.0", True), ("0", "2.0.0-rc1", "2.0.0", False),
])
def test_versions_are_put_in_order_as_their_makers_mean_them(tmp_path, osv, introduced, fixed,
                                                             version, closed):
    osv.known["PyPI", "x", version] = [hole("GHSA-1", introduced=introduced, fixed=fixed)]
    (tmp_path / "requirements.txt").write_text(f"x=={version}")
    assert (fixed in told(tmp_path)[f"x {version}"][2]) == closed


def test_a_package_known_to_be_malware_is_a_trap(tmp_path, osv):
    osv.known["npm", "evil", "1.0.0"] = [hole("MAL-2025-1")]
    (tmp_path / "yarn.lock").write_text('evil@^1:\n  version "1.0.0"\n')
    state, said, fix = told(tmp_path)["evil 1.0.0"]
    assert state == "bad" and "malware" in said and "stolen" in fix


def test_what_has_no_exact_version_is_told_and_not_passed(tmp_path, osv):
    (tmp_path / "requirements.txt").write_text("rich>=13\nrequests\nclick==8.1.7\n"
                                               "git+https://x.org/y.git\n")
    state, said, _ = told(tmp_path)["requirements.txt"]
    assert state == "look" and "rich, requests" in said and "click" not in said


def test_without_an_answer_nothing_passes(tmp_path, monkeypatch, capsys):
    def urlopen(request, timeout):
        raise OSError("offline")
    monkeypatch.setattr(code.urllib.request, "urlopen", urlopen)
    (tmp_path / "requirements.txt").write_text("click==8.1.7")
    assert cli.main(["code", str(tmp_path)]) == 2
    assert "offline" in capsys.readouterr().out
    (tmp_path / "requirements.txt").unlink()
    assert cli.main(["code", str(tmp_path)]) == 2 and "Nothing" in capsys.readouterr().out
    assert cli.main(["code", str(tmp_path / "gone")]) == 2


def test_a_broken_lock_file_costs_only_itself(tmp_path, osv):
    (tmp_path / "package-lock.json").write_text("{")
    (tmp_path / "requirements.txt").write_text("click==8.1.7")
    checks = told(tmp_path)
    assert checks["package-lock.json"][0] == "unknown" and checks["requirements.txt"][0] == "ok"


def workflow(folder, text: str):
    path = folder / ".github" / "workflows" / "ci.yml"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return [(check.state, check.said) for check in code.look(folder)]


SHA = "0123456789abcdef0123456789abcdef01234567"


def test_text_from_strangers_must_not_reach_a_shell(tmp_path):
    (state, said), = workflow(tmp_path, """on: issues
jobs:
  a:
    steps:
      - name: ${{ github.event.issue.title }}
        env:
          TITLE: ${{ github.event.issue.title }}
        run: |
          echo ok
          echo "${{ github.event.issue.title }}"
      - run: echo ${{ github.sha }}
""")
    assert state == "fix" and "line 10" in said and "github.event.issue.title" in said
    (state, said), = workflow(tmp_path, "jobs:\n  a:\n    steps:\n"
                              "      - run: git checkout ${{github.head_ref}}\n")
    assert state == "fix" and "line 4" in said


def test_a_strangers_code_must_not_run_with_the_repositorys_secrets(tmp_path):
    text = """on:
  %s:
jobs:
  a:
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
"""
    (state, said), = workflow(tmp_path, text % "pull_request_target")
    assert state == "fix" and "secrets" in said
    assert [state for state, _ in workflow(tmp_path, text % "pull_request")] == ["ok"]


def test_actions_that_can_change_under_you_are_told(tmp_path):
    (state, said), = workflow(tmp_path, f"""jobs:
  a:
    permissions: write-all
    steps:
      - uses: actions/checkout@v4
      - uses: some/thing@{SHA}  # v2
      - uses: ./local
      - uses: docker://alpine:3
      - uses: "other/action/sub@v1"
      # - uses: old/one@v1
""")[1:]
    assert state == "look" and "other/action/sub@v1" in said and "some/thing" not in said
    assert "old/one" not in said and "checkout" not in said


def test_a_token_that_may_do_anything_is_told(tmp_path):
    assert workflow(tmp_path, "permissions: write-all\njobs: {}\n")[0][0] == "fix"
    assert workflow(tmp_path, "permissions: read-all\njobs: {}\n") == [
        ("ok", "none of the usual mistakes")]


@pytest.mark.parametrize("name, start, again, times", [
    ("go.mod", "", "a.", 20000), ("go.mod", "", "\n", 50000), ("yarn.lock", '"a@1":\n', "  b\n", 20000),
    ("requirements.txt", "", "a", 50000), ("Gemfile.lock", "GEM\n", "    a", 20000),
    ("pnpm-lock.yaml", "  /", "@a/", 20000), ("Cargo.lock", "", '[[package]]\nname = "', 5000),
])
def test_a_lock_file_made_to_waste_time_does_not(tmp_path, osv, name, start, again, times):
    (tmp_path / name).write_text(start + again * times + "!")
    began = time.perf_counter()
    code.look(tmp_path)
    assert time.perf_counter() - began < 2
