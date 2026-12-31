"""Tests for dependency discovery. The scanner's own environment is faked."""
import pytest

from aibom.scanner import deps


@pytest.fixture(autouse=True)
def fake_env(monkeypatch):
    monkeypatch.setattr(deps, "_pip_freeze", lambda: {
        "requests": "2.31.0", "huggingface_hub": "0.20.0", "Unrelated": "1.0",
    })


def scan(path, **options):
    issues = []
    found = deps.scan_dependencies(str(path), issues, **options)
    return {d.name: d for d in found}, issues


def write(path, name, text):
    target = path / name
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text)


def test_declared_but_not_installed_is_reported(tmp_path):
    write(tmp_path, "requirements.txt", "torch==1.8.0\ntransformers>=4\n")
    found, issues = scan(tmp_path)
    assert found["torch"].version == "1.8.0" and not found["torch"].installed
    assert found["transformers"].version == "unknown"
    assert issues == []


def test_pin_wins_over_scanner_environment(tmp_path):
    write(tmp_path, "requirements.txt", "requests==2.25.0\n")
    assert scan(tmp_path)[0]["requests"].version == "2.25.0"


def test_installed_version_used_only_when_it_satisfies_the_range(tmp_path):
    write(tmp_path, "requirements.txt", "requests>=2.30\nhuggingface-hub<0.10\n")
    assert scan(tmp_path)[0]["requests"].version == "unknown"
    found, _ = scan(tmp_path, use_environment=True)
    assert found["requests"].version == "2.31.0"
    assert found["huggingface_hub"].version == "unknown"


def test_requirements_syntax(tmp_path):
    write(tmp_path, "requirements.txt", (
        "-r deps/base.in\n--index-url https://example.invalid\n-e .\n"
        "a[extra]==1.0 ; python_version > '3'  # note\n"
        "b==2.0 \\\n    --hash=sha256:abc\n"
        "git+https://user:secret@example.invalid/org/c.git@v1\n"
        "never>=1; python_version < '3'\n"
        "!!! token=secret\n"
    ))
    write(tmp_path, "deps/base.in", "d==4.0\n-r ../requirements.txt\n")
    found, issues = scan(tmp_path)
    assert {n: d.version for n, d in found.items()} == {
        "a": "1.0", "b": "2.0", "c": "unknown", "d": "4.0",
    }
    assert len(issues) == 1 and "secret" not in issues[0]


def test_loose_and_pinned_declarations_merge(tmp_path):
    write(tmp_path, "requirements.txt", "torch==2.0.0\n")
    write(tmp_path, "pyproject.toml", '[project]\nname="x"\ndependencies=["torch>=1"]\n')
    assert [d.version for d in deps.scan_dependencies(str(tmp_path))] == ["2.0.0"]


def test_poetry(tmp_path):
    write(tmp_path, "pyproject.toml", (
        '[tool.poetry.dependencies]\npython="^3.10"\ntorch="1.8.0"\nflask={version="^2.0"}\n'))
    found, _ = scan(tmp_path)
    assert {n: d.version for n, d in found.items()} == {"torch": "1.8.0", "flask": "unknown"}


@pytest.mark.parametrize("text", ["not toml [", '[project]\nname="x"\ndynamic=["dependencies"]\n'])
def test_unreadable_pyproject_is_an_issue(tmp_path, text):
    write(tmp_path, "pyproject.toml", text)
    assert scan(tmp_path)[1]


def test_tool_only_pyproject_is_not_a_manifest(tmp_path):
    write(tmp_path, "pyproject.toml", "[tool.ruff]\nline-length=100\n")
    assert "Unrelated" in scan(tmp_path, use_environment=True)[0]


def test_without_a_manifest_nothing_is_made_up(tmp_path):
    """The packages installed next to the tool are not the project's."""
    found, issues = scan(tmp_path)
    assert found == {} and "No dependency manifest" in issues[0]


def test_subfolders_are_read(tmp_path):
    write(tmp_path, "api/requirements.txt", "a==1\n")
    write(tmp_path, "worker/requirements/prod.txt", "a==1\nb==2\n")
    write(tmp_path, "node_modules/x/package.json", '{"dependencies": {"no": "1.0.0"}}')
    found, _ = scan(tmp_path)
    assert set(found) == {"a", "b"}
    assert found["a"].declared_in == ["api/requirements.txt", "worker/requirements/prod.txt"]


UV = """
[[package]]
name = "mine"
version = "0.1"
source = { editable = "." }
[[package]]
name = "torch"
version = "2.3.0"
source = { registry = "https://pypi.org/simple" }
"""


@pytest.mark.parametrize("name,text", [
    ("uv.lock", UV), ("poetry.lock", '[[package]]\nname = "torch"\nversion = "2.3.0"\n'),
    ("Pipfile.lock", '{"default": {"torch": {"version": "==2.3.0"}}}'),
])
def test_python_lock_files_give_the_version(tmp_path, name, text):
    write(tmp_path, name, text)
    write(tmp_path, "app/pyproject.toml", '[project]\nname="mine"\ndependencies=["Torch>=2", "extra"]\n')
    found, _ = scan(tmp_path)
    assert {n: d.version for n, d in found.items()} == {"torch": "2.3.0", "extra": "unknown"}


NPM_V3 = """{"lockfileVersion": 3, "packages": {"": {"name": "app"}, "packages/ui": {"version": "1.0.0"},
"node_modules/ui": {"resolved": "packages/ui", "link": true},
"node_modules/@a/b": {"version": "1.2.3", "license": "MIT"},
"node_modules/@a/b/node_modules/c": {"version": "4.0.0-beta.1"}}}"""
NPM_V1 = """{"lockfileVersion": 1, "dependencies": {"@a/b": {"version": "1.2.3",
"dependencies": {"c": {"version": "4.0.0-beta.1"}}}, "local": {"version": "file:../x"}}}"""
PNPM_9 = """lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      ui: {}
packages:

  '@a/b@1.2.3':
    resolution: {integrity: x}

  c@4.0.0-beta.1(d@1.0.0):
    resolution: {integrity: x}

snapshots:
  zzz@9.9.9: {}
"""
PNPM_5 = "packages:\n\n  /@a/b/1.2.3:\n    dev: false\n  /c/4.0.0-beta.1_d@1.0.0:\n    dev: true\n"
YARN_1 = """# yarn lockfile v1


"@a/b@^1.0.0", "@a/b@^1.2.0":
  version "1.2.3"
  dependencies:
    c "^4.0.0"

c@next:
  version "4.0.0-beta.1"
"""
YARN_BERRY = """__metadata:
  version: 6

"@a/b@npm:^1.0.0":
  version: 1.2.3
  resolution: "@a/b@npm:1.2.3"

"c@npm:next":
  version: 4.0.0-beta.1

"app@workspace:.":
  version: 0.0.0-use.local
"""


@pytest.mark.parametrize("name,text", [
    ("package-lock.json", NPM_V3), ("package-lock.json", NPM_V1), ("pnpm-lock.yaml", PNPM_9),
    ("pnpm-lock.yaml", PNPM_5), ("yarn.lock", YARN_1), ("yarn.lock", YARN_BERRY),
])
def test_npm_lock_files(tmp_path, name, text):
    write(tmp_path, name, text)
    write(tmp_path, "package.json", '{"dependencies": {"@a/b": "^1.0.0"}}')
    found, issues = scan(tmp_path)
    assert {n: d.version for n, d in found.items()} == {"npm:@a/b": "1.2.3", "npm:c": "4.0.0-beta.1"}
    assert issues == []
    assert (found["npm:@a/b"].ecosystem, found["npm:@a/b"].package) == ("npm", "@a/b")


def test_npm_package_that_may_ship_is_not_only_for_development(tmp_path):
    write(tmp_path, "package-lock.json", """{"lockfileVersion": 3, "packages": {"": {}, "node_modules/a": {"version": "1.0.0", "dev": true},
        "node_modules/b": {"version": "1.0.0", "devOptional": true}, "node_modules/c": {"version": "1.0.0"}}}""")
    found, _ = scan(tmp_path)
    assert {n for n, d in found.items() if d.dev} == {"npm:a"}


def test_pnpm_development_packages(tmp_path):
    write(tmp_path, "pnpm-lock.yaml", """lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      app: {specifier: ^1.0.0, version: 1.0.0(react@19.0.0)}
    devDependencies:
      tool: {specifier: ^2.0.0, version: 2.0.0}
packages:
  app@1.0.0: {}
  tool@2.0.0: {}
  shared@3.0.0: {}
  only-tool@4.0.0: {}
  lost@5.0.0: {}
snapshots:
  app@1.0.0(react@19.0.0):
    dependencies: {shared: 3.0.0}
  tool@2.0.0:
    dependencies: {shared: 3.0.0, only-tool: 4.0.0}
  shared@3.0.0: {}
  only-tool@4.0.0: {}
  lost@5.0.0: {}
""")
    found, _ = scan(tmp_path)
    assert {n.removeprefix("npm:") for n, d in found.items() if d.dev} == {"tool", "only-tool"}


def test_package_json_without_a_lock(tmp_path):
    write(tmp_path, "package.json", """{"dependencies": {"a": "1.2.3", "b": "^2.0.0", "c": "workspace:*",
        "d": "npm:real@3.0.0"}, "devDependencies": {"e": "4.0.0"}}""")
    write(tmp_path, "bun.lockb", "")
    found, issues = scan(tmp_path)
    assert {n: d.version for n, d in found.items()} == {
        "npm:a": "1.2.3", "npm:b": "unknown", "npm:real": "3.0.0", "npm:e": "4.0.0"}
    assert "bun.lockb" in issues[0]


def test_setup_py_is_read_but_not_run(tmp_path):
    write(tmp_path, "setup.py", "reqs = ['a==1', 'b>=2']\nsetup(install_requires=reqs)\nraise SystemExit\n")
    found, issues = scan(tmp_path)
    assert {n: d.version for n, d in found.items()} == {"a": "1", "b": "unknown"} and not issues
    write(tmp_path, "setup.py", "setup(install_requires=open('r.txt').read())")
    assert "setup.py" in scan(tmp_path)[1][0]


@pytest.mark.parametrize("url,name", [
    ("https://github.com/org/tool/archive/1.45.2.zip", "tool"),
    ("https://example.com/files/tool-1.2.tar.gz", "tool"),
    ("https://example.com/tool-1.2-py3-none-any.whl", "tool"), ("git+https://h/org/tool.git@v1", "tool"),
])
def test_names_from_urls(tmp_path, url, name):
    write(tmp_path, "requirements.txt", url + "\n")
    assert set(scan(tmp_path)[0]) == {name}


def test_broken_lock_is_reported(tmp_path):
    write(tmp_path, "web/package-lock.json", "{")
    assert "web/package-lock.json" in scan(tmp_path)[1][0]
