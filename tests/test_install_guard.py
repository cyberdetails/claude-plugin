"""Install guard tests: no network (a loopback stub stands in for the API)."""
import json
import os
import re
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.error
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest import mock

# Source tree: claude-code/tests -> claude-code/hooks. Exported repository: tests/ at the root,
# the plugin in plugins/cdguard (tests are kept out of the plugin folder that users install).
HOOK = next(p for p in (Path(__file__).resolve().parents[1] / "hooks" / "install_guard.py",
                        Path(__file__).resolve().parents[1] / "plugins" / "cdguard" / "hooks" / "install_guard.py")
            if p.is_file())
sys.path.insert(0, str(HOOK.parent))
import install_guard as g  # noqa: E402


def targets(command):
    found, skipped, seen = g.install_targets(command)
    return found, [(e, n) for e, n, _ in skipped], seen


class ParseTests(unittest.TestCase):
    def test_exact_versions_per_ecosystem(self):
        cases = {
            "npm install lodash@4.17.20": [("npm", "lodash", "4.17.20")],
            "pnpm add @types/node@20.1.0 -D": [("npm", "@types/node", "20.1.0")],
            "yarn global add left-pad@v1.3.0": [("npm", "left-pad", "1.3.0")],
            "bun add zod@3.22.4": [("npm", "zod", "3.22.4")],
            "pip install requests==2.19.0": [("PyPI", "requests", "2.19.0")],
            "python3 -m pip install -U 'requests[socks]==2.19.0'": [("PyPI", "requests", "2.19.0")],
            "uv pip install urllib3===1.26.4": [("PyPI", "urllib3", "1.26.4")],
            "uv add django==4.2.0": [("PyPI", "django", "4.2.0")],
            "go get golang.org/x/net@v0.17.0": [("Go", "golang.org/x/net", "v0.17.0")],
            "cargo install ripgrep --version 13.0.0": [("crates.io", "ripgrep", "13.0.0")],
            "cargo add serde@=1.0.100": [("crates.io", "serde", "1.0.100")],
            "gem install rails -v 6.1.0": [("RubyGems", "rails", "6.1.0")],
            "gem install rack:2.2.3": [("RubyGems", "rack", "2.2.3")],
            "composer require monolog/monolog:2.9.1": [("Packagist", "monolog/monolog", "2.9.1")],
            "composer require guzzlehttp/guzzle 7.4.0": [("Packagist", "guzzlehttp/guzzle", "7.4.0")],
            # running a package downloads it too
            "npx create-react-app@5.0.1 my-app": [("npm", "create-react-app", "5.0.1")],
            "npx -y -p typescript@5.0.4 tsc --version": [("npm", "typescript", "5.0.4")],
            "npm exec --package=cowsay@1.5.0 -- cowsay hi": [("npm", "cowsay", "1.5.0")],
            "npm exec -- cowsay@1.5.0 hi": [("npm", "cowsay", "1.5.0")],
            "pnpm dlx degit@2.8.4 user/repo": [("npm", "degit", "2.8.4")],
            "bunx prettier@3.0.0 --check .": [("npm", "prettier", "3.0.0")],
            "uvx ruff@0.4.4 check": [("PyPI", "ruff", "0.4.4")],
            "uvx --from 'httpie==3.2.1' http GET x": [("PyPI", "httpie", "3.2.1")],
            "pipx run black==23.1.0 .": [("PyPI", "black", "23.1.0")],
            "uv tool install ruff==0.4.4": [("PyPI", "ruff", "0.4.4")],
        }
        for command, want in cases.items():
            with self.subTest(command=command):
                found, _, seen = targets(command)
                self.assertTrue(seen)
                self.assertEqual(found, want)

    def test_ranges_and_tags_are_not_checked_but_reported(self):
        for command, want in {
            "npm install express": ("npm", "express"),
            "npm i lodash@^4.17.0": ("npm", "lodash"),
            "npm i lodash@latest": ("npm", "lodash"),
            "npm i lodash@4.17": ("npm", "lodash"),
            "pip install 'requests>=2'": ("PyPI", "requests"),
            "pip install django==4.*": ("PyPI", "django"),
            "go get golang.org/x/net@latest": ("Go", "golang.org/x/net"),
            "cargo add serde@1.0.100": ("crates.io", "serde"),  # caret requirement
            "gem install rails -v '~> 6.1'": ("RubyGems", "rails"),
            "composer require monolog/monolog:^2.0": ("Packagist", "monolog/monolog"),
            "npx create-react-app my-app": ("npm", "create-react-app"),
            "uvx ruff check": ("PyPI", "ruff"),
        }.items():
            with self.subTest(command=command):
                found, skipped, seen = targets(command)
                self.assertTrue(seen)
                self.assertEqual(found, [])
                self.assertIn(want, skipped)

    def test_paths_urls_and_flag_values_are_not_packages(self):
        for command in ("npm install ./local-pkg", "npm i https://example.com/x.tgz", "npm i git+ssh://h/r.git",
                        "npm i github:user/repo", "pip install .",
                        "pip install -e ./src", "pip install ./dist/x-1.0-py3-none-any.whl",
                        "pip install --index-url https://pypi.example/simple"):
            with self.subTest(command=command):
                found, skipped, seen = targets(command)
                self.assertTrue(seen)
                self.assertEqual((found, skipped), ([], []))

    def test_missing_requirements_file_is_reported(self):
        found, skipped, _ = targets("pip install -r no-such-requirements.txt")
        self.assertEqual(found, [])
        self.assertEqual(skipped, [("PyPI", "no-such-requirements.txt")])

    def test_compound_commands_prefixes_and_redirects(self):
        found, _, _ = targets("cd app && sudo -u ci env CI=1 npm install a@1.0.0 2>/dev/null; "
                              "FOO=bar pip3 install b==2.0.0 | tee log\nyarn add c@3.0.0")
        self.assertEqual(found, [("npm", "a", "1.0.0"), ("PyPI", "b", "2.0.0"), ("npm", "c", "3.0.0")])

    def test_redirect_targets_are_not_packages(self):
        found, skipped, _ = targets("npm i a@1.0.0 >out.txt 2>> b@2.0.0")
        self.assertEqual((found, skipped), ([("npm", "a", "1.0.0")], []))

    def test_other_commands_are_ignored(self):
        for command in ("ls -la", "npm test", "npm run build", "pip list", "go build ./...",
                        "echo npm install lodash@4.17.20", "git commit -m 'pip install x==1'"):
            with self.subTest(command=command):
                self.assertFalse(targets(command)[2])

    def test_unparseable_command_is_reported(self):
        found, skipped, seen = targets("npm install 'lodash@4.17.20")
        self.assertTrue(seen)
        self.assertEqual(found, [])
        self.assertEqual(skipped, [("", "the command")])


LOCK_V3 = {
    "name": "app", "lockfileVersion": 3, "packages": {
        "": {"name": "app", "dependencies": {"lodash": "4.17.20"}},
        "node_modules/lodash": {"version": "4.17.20"},
        "node_modules/@scope/pkg": {"version": "1.0.0"},
        "node_modules/a/node_modules/b": {"version": "2.0.0"},
        "node_modules/jest": {"version": "29.0.0", "dev": True},
        "node_modules/fsevents": {"version": "2.3.3", "devOptional": True},
        "node_modules/local": {"resolved": "packages/local", "link": True},
        "packages/local": {"version": "0.0.1"},
    }}
LOCK_V3_PROD = [("npm", "@scope/pkg", "1.0.0"), ("npm", "b", "2.0.0"), ("npm", "lodash", "4.17.20")]
LOCK_V3_ALL = [("npm", "@scope/pkg", "1.0.0"), ("npm", "b", "2.0.0"), ("npm", "fsevents", "2.3.3"),
               ("npm", "jest", "29.0.0"), ("npm", "lodash", "4.17.20")]


# cdgate's TestPnpmLock v9 case (internal/parse/parse_test.go).
PNPM_V9 = """lockfileVersion: '9.0'

importers:

  .:
    dependencies:
      express:
        specifier: ^4.18.0
        version: 4.18.2
    devDependencies:
      '@types/node':
        specifier: ^20
        version: 20.0.0
    optionalDependencies:
      fsevents:
        specifier: ^2
        version: 2.3.3

packages:

  express@4.18.2:
    resolution: {integrity: a}
  body-parser@1.20.1:
    resolution: {integrity: b}
  '@types/node@20.0.0':
    resolution: {integrity: c}
  undici-types@5.26.5:
    resolution: {integrity: d}
  fsevents@2.3.3:
    resolution: {integrity: e}

snapshots:

  express@4.18.2:
    dependencies:
      body-parser: 1.20.1

  body-parser@1.20.1: {}

  '@types/node@20.0.0':
    dependencies:
      undici-types: 5.26.5

  undici-types@5.26.5: {}

  fsevents@2.3.3: {}
"""
PNPM_V9_PROD = [("npm", "body-parser", "1.20.1"), ("npm", "express", "4.18.2")]
PNPM_V9_ALL = [("npm", "@types/node", "20.0.0"), ("npm", "body-parser", "1.20.1"), ("npm", "express", "4.18.2"),
               ("npm", "fsevents", "2.3.3"), ("npm", "undici-types", "5.26.5")]
YARN_BERRY = ('__metadata:\n  version: 8\n\n"lodash@npm:^4.17.0, lodash@npm:^4.17.15":\n  version: 4.17.21\n\n'
              '"esbuild@npm:esbuild-wasm@^0.23.0":\n  version: 0.23.0\n\n'
              '"resolve@patch:resolve@npm%3A^1.20.0#~builtin<compat/resolve>":\n  version: 1.22.8\n\n'
              '"jest@npm:^29.0.0":\n  version: 29.7.0\n\n"app@workspace:.":\n  version: 0.0.0-use.local\n')


def pkgs(*specs):
    return [("npm",) + tuple(s.rsplit("@", 1)) for s in specs]


# Shaped like poetry 2.1 output (groups, optional group, extras, nested inline tables, quoted keys).
POETRY_V2 = '''# This file is automatically @generated by Poetry 2.1.3 and should not be changed by hand.

[[package]]
name = "anyio"
version = "4.16.0"
description = "High-level concurrency and networking framework on top of asyncio or Trio"
optional = true
python-versions = ">=3.10"
groups = ["main"]
markers = "extra == \\"server\\""
files = [
    {file = "anyio-4.16.0-py3-none-any.whl", hash = "sha256:c66ae634"},
    {file = "anyio-4.16.0.tar.gz", hash = "sha256:59bb0325"},
]

[package.dependencies]
exceptiongroup = {version = ">=1.0.2", markers = "python_version < \\"3.11\\""}
idna = ">=2.8"

[package.extras]
trio = ["trio (>=0.32.0)"]

[[package]]
name = "black"
version = "23.12.1"
description = "The uncompromising code formatter."
optional = false
python-versions = ">=3.8"
groups = ["dev"]
files = []

[[package]]
name = "markdown"
version = "3.10.2"
description = "Python implementation of John Gruber's Markdown."
optional = false
python-versions = ">=3.10"
groups = ["docs"]
files = []

[[package]]
name = "requests"
version = "2.31.0"
description = "Python HTTP for Humans."
optional = false
python-versions = ">=3.7"
groups = ["main", "dev"]
markers = {main = "extra == \\"server\\"", dev = "python_version == \\"3.10\\""}
files = []

[package.dependencies]
"charset-normalizer" = ">=2,<4"
urllib3 = ">=1.21.1,<3"

[package.extras]
socks = ["PySocks (>=1.5.6,!=1.5.7)"]

[extras]
server = ["uvicorn"]

[metadata]
lock-version = "2.1"
python-versions = ">=3.10,<4.0"
content-hash = "57ad3803875822867d43826f56b82d15954a65b57ab6017ab9475b49a780f5d5"
'''
POETRY_V2_ALL = [("PyPI", "anyio", "4.16.0"), ("PyPI", "black", "23.12.1"), ("PyPI", "markdown", "3.10.2"),
                 ("PyPI", "requests", "2.31.0")]
# poetry 1.1: `category`, hashes under [metadata.files].
POETRY_V1 = '''[[package]]
name = "jinja2"
version = "2.10"
description = "A small but fast and easy to use stand-alone template engine written in pure python."
category = "main"
optional = false
python-versions = "*"

[package.dependencies]
MarkupSafe = ">=0.23"

[package.extras]
i18n = ["Babel (>=0.8)"]

[[package]]
name = "pytest"
version = "7.4.4"
description = "pytest: simple powerful testing with Python"
category = "dev"
optional = false
python-versions = ">=3.7"

[metadata]
lock-version = "1.1"
python-versions = "^3.9"
content-hash = "aad758e8"

[metadata.files]
jinja2 = [
    {file = "Jinja2-2.10-py2.py3-none-any.whl", hash = "sha256:74c935a1"},
]
pytest = []
'''
META = '\n[metadata]\nlock-version = "2.0"\n'
# cdgate's TestUvLock fixture (uv 0.9 shape); `trivy fs` v0.76.2 reports the same packages plus the
# root, the member and the path/git packages, which are not sent.
UV_LOCK = '''version = 1
revision = 3
requires-python = ">=3.10"

[manifest]
members = ["app", "member"]

[[package]]
name = "app"
version = "0.1.0"
source = { virtual = "." }
dependencies = [
    { name = "flask" },
    { name = "member" },
    { name = "mylib" },
    { name = "six" },
]

[package.optional-dependencies]
server = [
    { name = "uvicorn", version = "0.29.0", source = { registry = "https://pypi.org/simple" }, marker = "python_full_version < '3.11'" },
    { name = "uvicorn", version = "0.30.0", source = { registry = "https://pypi.org/simple" }, marker = "python_full_version >= '3.11'" },
]

[package.dev-dependencies]
dev = [{ name = "pytest" }, { name = "plain" }]

[[package]]
name = "flask"
version = "3.0.0"
source = { registry = "https://pypi.org/simple" }
dependencies = [{ name = "werkzeug" }, { name = "ghost" }]
sdist = { url = "https://files.example/flask-3.0.0.tar.gz", hash = "sha256:00", size = 674000, upload-time = "2023-09-30T14:36:12Z" }

[[package]]
name = "member"
version = "1.0.0"
source = { editable = "packages/member" }
dependencies = [{ name = "attrs" }]

[[package]]
name = "attrs"
version = "23.2.0"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "mylib"
version = "0.0.1"
source = { editable = "libs/mylib" }

[[package]]
name = "plain"
version = "0.0.2"
source = { directory = "libs/plain" }

[[package]]
name = "pytest"
version = "8.0.0"
source = { registry = "https://pypi.org/simple" }
dependencies = [{ name = "pluggy" }]

[[package]]
name = "pluggy"
version = "1.4.0"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "six"
version = "1.16.0"
source = { git = "https://github.com/benjaminp/six?rev=1.16.0#65486e43" }

[[package]]
name = "uvicorn"
version = "0.29.0"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "uvicorn"
version = "0.30.0"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "werkzeug"
version = "3.0.1"
source = { registry = "https://pypi.org/simple" }
'''
UV_ALL = [("PyPI", "flask", "3.0.0"), ("PyPI", "attrs", "23.2.0"), ("PyPI", "pytest", "8.0.0"), ("PyPI", "pluggy", "1.4.0"),
          ("PyPI", "uvicorn", "0.29.0"), ("PyPI", "uvicorn", "0.30.0"), ("PyPI", "werkzeug", "3.0.1")]
# Shaped like the files pipenv 2024.4.1, composer 2 and bundler (Ruby 3.3) wrote for the parity check.
PIPFILE_LOCK = json.dumps({"_meta": {"hash": {"sha256": "fb86"}, "pipfile-spec": 6},
                           "default": {"requests": {"hashes": [], "index": "pypi", "version": "==2.19.0"},
                                       "locallib": {"editable": True, "path": "./locallib"},
                                       "six": {"git": "https://github.com/benjaminp/six.git", "ref": "65486e43"},
                                       "idna": {"version": "==2.7"}},
                           "develop": {"pytest": {"version": "==7.4.4"}}})
PIPFILE_PROD = [("PyPI", "idna", "2.7"), ("PyPI", "requests", "2.19.0")]
COMPOSER_LOCK = json.dumps({"_readme": [], "content-hash": "b1",
                            "packages": [{"name": "acme/lib", "version": "1.2.0",
                                          "dist": {"type": "path", "url": "lib/acme-lib"}},
                                         {"name": "monolog/monolog", "version": "3.5.0",
                                          "dist": {"type": "zip", "url": "https://api.github.com/x"}}],
                            "packages-dev": [{"name": "phpunit/phpunit", "version": "10.5.0"}]})
GEMFILE_LOCK = """GIT
  remote: https://github.com/rack/rack-test.git
  revision: 81a2ea15e107785d3692b81d7fa2bef969acc88f
  tag: v2.1.0
  specs:
    rack-test (2.1.0)
      rack (>= 1.3)

PATH
  remote: .
  specs:
    myapp (1.0.0)
      rack (= 2.2.3)

PATH
  remote: acme_lib
  specs:
    acme_lib (0.0.3)

GEM
  remote: https://rubygems.org/
  specs:
    nokogiri (1.15.4-x86_64-linux)
      racc (~> 1.4)
    rack (2.2.3)
    rubocop (1.50.0)

PLATFORMS
  ruby
  x86_64-linux

DEPENDENCIES
  rack-test!

BUNDLED WITH
   2.5.22
"""
# A bun 1.4 lockfile cut down from a real one (2026-12-13).
BUN_LOCK = """{
  // bun writes JSONC
  "lockfileVersion": 1,
  "workspaces": {
    "": {
      "name": "app",
      "dependencies": { "express": "4.17.1", "my-lodash": "npm:lodash@4.17.15", "locallib": "file:../locallib",
        "left-pad": "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz", },
      "devDependencies": { "jest": "29.0.0", },
      "optionalDependencies": { "fsevents": "2.3.2", },
    },
    "packages/y": { "name": "@acme/y", "version": "0.3.0", "dependencies": { "semver": "5.7.1", }, },
  },
  "packages": {
    "@acme/y": ["@acme/y@workspace:packages/y"],
    "express": ["express@4.17.1", "", { "dependencies": { "debug": "2.6.9" } }, "sha512-x"],
    "express/debug": ["debug@2.6.9", "", { "dependencies": { "ms": "2.0.0" } }, "sha512-x"],
    "express/debug/ms": ["ms@2.0.0", "", {}, "sha512-x"],
    "fsevents": ["fsevents@2.3.2", "", { "os": "darwin" }, "sha512-x"],
    "jest": ["jest@29.0.0", "", {}, "sha512-x"],
    "left-pad": ["left-pad@https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz", {}, "sha512-x"],
    "locallib": ["locallib@file:../locallib", { "dependencies": { "ms": "2.0.0" } }],
    "my-lodash": ["lodash@4.17.15", "", {}, "sha512-x"],
    "@acme/y/semver": ["semver@5.7.1", "", {}, "sha512-x"],
  },
}
"""
BUN_ALL = [("npm", "semver", "5.7.1"), ("npm", "express", "4.17.1"), ("npm", "debug", "2.6.9"), ("npm", "ms", "2.0.0"),
           ("npm", "fsevents", "2.3.2"), ("npm", "jest", "29.0.0"), ("npm", "lodash", "4.17.15")]
BUN_PROD = [p for p in BUN_ALL if p[1] != "jest"]
GEMS = [("RubyGems", "nokogiri", "1.15.4"), ("RubyGems", "rack", "2.2.3"), ("RubyGems", "rubocop", "1.50.0")]
UV_NOT_SENT = ("PyPI", "uv.lock", "3 package(s) from a path, git or URL source: not sent, not checked")
UV_RELOCK = ("PyPI", "uv.lock", "without --locked or --frozen, uv sync may update uv.lock first: "
             "packages added since it was written are not checked")


def fallback(text):
    """The reader used where tomllib is missing, whatever Python runs the test."""
    try:
        return g.TomlReader(text).document()
    except ValueError:
        return None


class PoetryReaderTests(unittest.TestCase):
    """cdgate's parsePoetryLock with dev included; Go decoding rules measured against cdgate."""

    def read_both(self, text):
        """poetry_lock_packages through tomllib (when present) and through the fallback reader."""
        got = [g.poetry_lock_packages(text)]
        with mock.patch.object(g, "toml_document", fallback):
            got.append(g.poetry_lock_packages(text))
        return got

    def test_every_package_of_both_formats(self):
        for text, want in ((POETRY_V2, POETRY_V2_ALL),
                           (POETRY_V1, [("PyPI", "jinja2", "2.10"), ("PyPI", "pytest", "7.4.4")])):
            for got in self.read_both(text):
                self.assertEqual(got, want)

    def test_go_decoding_rules(self):
        pkg = '[[package]]\nname = "a"\n'
        cases = {
            pkg + 'version = 1\n': None,                       # incompatible type: the file fails
            pkg + 'version = true\n': None,
            pkg + 'version = "1.0"\ngroups = "main"\n': None,
            pkg + 'version = "1.0"\ngroups = [true]\n': None,
            pkg + 'version = "1.0"\ncategory = false\n': None,
            pkg + 'version = "1.0"\ndependencies = "x"\n': [("PyPI", "a", "1.0")],  # ignored by Go
            pkg + 'version = "1.0"\ndependencies = []\n': [("PyPI", "a", "1.0")],
            '[[package]]\nName = "a"\nVERSION = "1.0"\n': [("PyPI", "a", "1.0")],   # EqualFold
            pkg + '"ver\u017fion" = "1.0"\n': [("PyPI", "a", "1.0")],               # long s folds to s
            pkg + 'NAME = "a"\nversion = "1.0"\n': None,       # two keys, one field: Go's map order decides
            '[[Package]]\nname = "a"\nversion = "1"\n[[package]]\nname = "b"\nversion = "2"\n': None,
            '[package]\nname = "a"\nversion = "1.0"\n': None,  # a table, not an array of tables
            'package = ["a"]\n': None,
            'package = [{name = "a", version = "1.0"}]\n': [("PyPI", "a", "1.0")],
            pkg + '\n[[package]]\nname = "b"\nversion = " 2.0\\u00a0"\n': [("PyPI", "b", "2.0")],
            '[[package]]\nname = "' + "b" * 215 + '"\nversion = "1.0"\n': [],
        }
        for body, want in cases.items():
            for got in self.read_both(body + META):
                with self.subTest(body=body):
                    self.assertEqual(got, want)
        for got in self.read_both('[[package]]\nname = "a"\nversion = "1.0"\n'):  # poetry always writes [metadata]
            self.assertIsNone(got)
        self.assertIsNone(g.poetry_lock_packages('a = "x"\nb = {c = 1,\n}\n' + META))  # TOML 1.1: not read

    def test_clean_follows_go(self):
        self.assertIsNone(g.clean("1.0\x1c", 100))           # Go's TrimSpace keeps U+001C, then rejects it
        self.assertEqual(g.clean("\u20031.0\u00a0", 100), "1.0")
        self.assertEqual(g.clean("a\x90b", 100), "a\x90b")    # only U+0000-U+001F and U+007F are refused
        self.assertIsNone(g.clean("\u00e9" * 51, 100))        # 102 UTF-8 bytes
        self.assertEqual(g.clean("\u00e9" * 50, 100), "\u00e9" * 50)

    def test_fallback_reader_follows_toml_rules(self):
        refused = ['[a]\nb = "1"\n[a]\n', '[[a]]\n[a]\n', 'a = [{x = "1"}]\n[[a]]\n', 'a = {b = "c"}\n[a.d]\n',
                   'a = "1"\na = "2"\n', '"a" = "1"\na = "2"\n', 'a = {b = "1",}\n', 'a = [,]\n', 'a = "x" b = "y"\n',
                   'a = "x"\r', '# \x01\n', 'k = "\\ud800"\n', 'a = truex\n', 'k = "a\x01"\n', "k = 'a\x7f'\n",
                   'n = 01\n', 'n = 1__0\n',
                   'n = 1.5\n', 'n = 0x1F\n', 'n = 1e3\n', 'd = 1979-05-27\n', 't = 07:32:00\n', 'd = """x"""\n',
                   'a.b = "c"\n', 'a = ' + "[" * 70 + "]" * 70 + "\n"]  # from 1.5 on: valid TOML, not read here
        for text in refused:
            with self.subTest(text=text):
                self.assertIsNone(fallback(text))
        self.assertEqual(fallback('n = [1_000, -0, +7]\n'), {"n": [1000, 0, 7]})
        self.assertEqual(fallback('[a.b]\nc = true\n[a]\nd = [\n  "x", # note\n  "y",\n]\n'
                                  '[[e]]\n[[e]]\nf = {g = {h = [\n"i"]}}\n[e.j]\n\'k\' = "\\u00e9\\t"\r\n'),
                         {"a": {"b": {"c": True}, "d": ["x", "y"]},
                          "e": [{}, {"f": {"g": {"h": ["i"]}}, "j": {"k": "\u00e9\t"}}]})
        try:
            import tomllib
        except ImportError:
            return
        for text in (POETRY_V1, POETRY_V2):
            self.assertEqual(fallback(text), tomllib.loads(text))


class PnpmYarnReaderTests(unittest.TestCase):
    """cdgate's TestPnpmLock / TestYarnLockV1AndBerry / TestYarnAliasReportsTheRealPackage, ported."""

    def test_pnpm_v6_skips_dev_only_when_asked(self):
        v6 = ("lockfileVersion: '6.0'\n\npackages:\n\n  /lodash@4.17.21:\n    resolution: {integrity: x}\n"
              "    dev: false\n\n  /jest@29.0.0:\n    dev: true\n\n  /@babel/core@7.0.0(supports-color@5.5.0):\n"
              "    dev: false\n")
        self.assertEqual(g.pnpm_lock_packages(v6, False), pkgs("lodash@4.17.21", "@babel/core@7.0.0"))
        self.assertEqual(g.pnpm_lock_packages(v6, True),
                         pkgs("lodash@4.17.21", "jest@29.0.0", "@babel/core@7.0.0"))

    def test_pnpm_v9_dev_comes_from_importers_and_the_graph(self):
        self.assertEqual(g.pnpm_lock_packages(PNPM_V9, False), PNPM_V9_PROD)
        self.assertEqual(g.pnpm_lock_packages(PNPM_V9, True), PNPM_V9_ALL)
        # An edge to a package missing from `packages:` is not installed and not followed (Trivy).
        ghost = PNPM_V9.replace("      body-parser: 1.20.1\n", "      body-parser: 1.20.1\n      ghost: 1.0.0\n") \
            + "\n  ghost@1.0.0: {}\n"
        self.assertEqual(g.pnpm_lock_packages(ghost, False), PNPM_V9_PROD)
        self.assertIn(("npm", "ghost", "1.0.0"), g.pnpm_lock_packages(ghost, True))

    def test_pnpm_v5_keys_peers_and_tarballs(self):
        v5 = ("lockfileVersion: 5.4\n\npackages:\n\n  /lodash/4.17.21:\n    dev: false\n\n"
              "  /@babel/core/7.0.0_supports-color@5.5.0:\n    dev: false\n")
        self.assertEqual(g.pnpm_lock_packages(v5, False), pkgs("lodash@4.17.21", "@babel/core@7.0.0"))
        odd = ("packages:\n\n  /@scope/pkg/1.2.3_@types+node@20.0.0:\n    dev: false\n\n"
               "  tarball@https://x/y.tgz:\n    resolution: {}\n")
        self.assertIsNone(g.pnpm_lock_packages(odd, True))  # no lockfileVersion: not read, never "clean"
        self.assertEqual(g.pnpm_lock_packages("lockfileVersion: 5.4\n" + odd, True), pkgs("@scope/pkg@1.2.3"))

    def test_pnpm_nesting_cap(self):
        deep = "lockfileVersion: '9.0'\n" + "".join(" " * i + f"k{i}:\n" for i in range(70))
        self.assertIsNone(g.pnpm_lock_packages(deep, True))

    def test_yarn_v1_berry_alias_and_protocols(self):
        v1 = ('# yarn lockfile v1\n\nlodash@^4.17.0, lodash@^4.17.15:\n  version "4.17.15"\n  resolved "x"\n\n'
              '"@babel/core@^7.0.0":\n  version "7.0.0"\n\nlocal@file:../local:\n  version "1.0.0"\n')
        self.assertEqual(g.yarn_lock_packages(v1), pkgs("lodash@4.17.15", "@babel/core@7.0.0"))
        # patch: and workspace: blocks are not registry packages; the alias reports esbuild-wasm.
        self.assertEqual(g.yarn_lock_packages(YARN_BERRY),
                         pkgs("lodash@4.17.21", "esbuild-wasm@0.23.0", "jest@29.7.0"))
        self.assertIsNone(g.yarn_lock_packages('lodash@^4:\n  version "4.17.15"\n'))

    def test_control_characters_are_dropped(self):
        self.assertEqual(g.yarn_lock_packages('# yarn lockfile v1\n\nev\x1bil@^1:\n  version "1.0.0"\n'
                                              'ok@^1:\n  version "1.0.0"\n'), pkgs("ok@1.0.0"))


class UvReaderTests(unittest.TestCase):
    """cdgate's parseUvLock (Trivy's uv parser); Go decoding rules measured against cdgate."""

    def read_both(self, text, include_dev=True):
        got = [g.uv_lock_packages(text, include_dev)]
        with mock.patch.object(g, "toml_document", fallback):
            got.append(g.uv_lock_packages(text, include_dev))
        return got

    def test_graph_and_own_projects(self):
        for got in self.read_both(UV_LOCK):
            self.assertEqual(got, (UV_ALL, 3))  # mylib (editable), plain (directory), six (git)
        prod = [p for p in UV_ALL if p[1] not in ("pytest", "pluggy")]
        for got in self.read_both(UV_LOCK, include_dev=False):
            self.assertEqual(got, (prod, 2))    # plain is reachable only from a dev group

    def test_go_decoding_rules(self):
        r = 'source = { registry = "r" }\n'
        x = '[[package]]\nname = "x"\nversion = "1.0"\n' + r
        app = '[[package]]\nname = "app"\nversion = "0"\nsource = { virtual = "." }\ndependencies = [{ name = "x" }]\n'
        cases = {
            x: ([("PyPI", "x", "1.0")], 0),
            app + '[[package]]\nName = "x"\nVersion = "1.0"\n' + r: ([("PyPI", "x", "1.0")], 0),       # EqualFold
            '[[package]]\nname = "app"\nversion = "0"\nSource = { Virtual = "." }\n' + x: ([("PyPI", "x", "1.0")], 0),
            '[manifest]\nmembers = ["x"]\n' + x: ([], 0),                  # a member is never sent
            '[manifest]\nMembers = ["x"]\n' + x: ([], 0),
            x + 'optional-dependencies = "y"\n': ([("PyPI", "x", "1.0")], 0),   # not a table: left empty
            x + 'dev-dependencies = "y"\n': ([("PyPI", "x", "1.0")], 0),
            '[[package]]\nname = "x"\nversion = "1.0"\nsource = { registry = 1 }\n': ([], 1),
            app + '[[package]]\nname = "x"\nversion = "1.0"\nsource = { url = "https://x/x.whl" }\n': ([], 1),
            x + 'dependencies = "y"\n': None,                               # every other mismatch fails the file
            x + 'dependencies = ["y"]\n': None,
            x + 'dependencies = [{ name = 1 }]\n': None,
            x + 'optional-dependencies = { g = "y" }\n': None,
            x + 'dev-dependencies = { g = [1] }\n': None,
            'manifest = "m"\n' + x: None,
            '[manifest]\nmembers = "x"\n' + x: None,
            '[[package]]\nname = "x"\nversion = 1\n' + r: None,
            '[[package]]\nname = "x"\nversion = "1"\nsource = "registry+https://pypi.org/simple"\n': None,
            '[[package]]\nname = "x"\nversion = "1"\nsource = { virtual = 1 }\n': None,
            x + 'Source = { virtual = "." }\n': None,                       # two keys, one field
            app + '[[package]]\nname = "b"\nversion = "1"\nsource = { editable = "." }\n': None,  # two roots
        }
        for body, want in cases.items():
            for got in self.read_both("version = 1\n" + body):
                with self.subTest(body=body):
                    self.assertEqual(got, want)
        # A workspace whose root is not a package: the members are where the graph starts.
        ws = '[manifest]\nmembers = ["m"]\n[[package]]\nname = "m"\nversion = "1.0"\n' + r + 'dependencies = [{ name = "x" }]\n' + x
        for got in self.read_both("version = 1\n" + ws, include_dev=False):
            self.assertEqual(got, ([("PyPI", "x", "1.0")], 0))
        # Joined by name, the last package of a name winning (Trivy's map): x@1.0's edge to y is lost.
        dup = app + x + 'dependencies = [{ name = "y" }]\n' + x.replace("1.0", "2.0") + x.replace('"x"', '"y"')
        for got in self.read_both("version = 1\n" + dup, include_dev=False):
            self.assertEqual(got, ([("PyPI", "x", "1.0"), ("PyPI", "x", "2.0")], 0))


class JsonAndGemReaderTests(unittest.TestCase):
    """cdgate's parsePipfileLock, parseComposerLock and parseGemfileLock; Go's encoding/json rules
    measured against cdgate (58 comparisons, real files and edge files, no difference)."""

    def test_pipfile(self):
        self.assertEqual(g.pipfile_lock_packages(PIPFILE_LOCK, False), (PIPFILE_PROD, 2))
        self.assertEqual(g.pipfile_lock_packages(PIPFILE_LOCK, True),
                         (PIPFILE_PROD + [("PyPI", "pytest", "7.4.4")], 2))
        meta = '{"_meta": {}, '
        cases = {
            meta + '"Default": {"a": {"VERSION": "==1.0"}}}': ([("PyPI", "a", "1.0")], 0),       # EqualFold
            meta + '"default": {"a": null, "b": {"version": null}, "c": {"version": "==2"}}}':
                ([("PyPI", "c", "2")], 2),
            meta + '"default": {"a": {"version": "==1"}, "a": {"version": "==2"}}}': ([("PyPI", "a", "2")], 0),
            meta + '"default": {"a": {"version": "===1.0"}}}': ([("PyPI", "a", "=1.0")], 0),
            meta + '"default": {"a": {"version": 1}}}': None,                 # a wrong kind fails the file
            meta + '"default": {"a": {"version": 1}, "a": {"version": "==2"}}}': None,  # even if a later key is valid
            meta + '"default": []}': None,
            meta + '"default": {}, "develop": {"b": {"version": 5}}}': None,   # develop is decoded even when unused
            meta + '"default": {}, "Default": {}}': None,                      # two keys, one field: not imitated
            '{"default": {"a": {"version": "==1"}}}': None,                    # pipenv always writes _meta
            '{"_meta": {}, "default": {}} trailing': None,
        }
        for text, want in cases.items():
            with self.subTest(text=text):
                self.assertEqual(g.pipfile_lock_packages(text, False), want)

    def test_composer(self):
        self.assertEqual(g.composer_lock_packages(COMPOSER_LOCK, False), ([("Packagist", "monolog/monolog", "3.5.0")], 1))
        self.assertEqual(g.composer_lock_packages(COMPOSER_LOCK, True),
                         ([("Packagist", "monolog/monolog", "3.5.0"), ("Packagist", "phpunit/phpunit", "10.5.0")], 1))
        h = '{"content-hash": "x", '
        cases = {
            h + '"Packages": [{"Name": "a/b", "VERSION": "1.0", "DIST": {"TYPE": "path"}}]}': ([], 1),
            h + '"packages": [{"name": "a/b", "version": "1.0", "dist": {"type": 3}}]}': ([("Packagist", "a/b", "1.0")], 0),
            h + '"packages": [{"name": "a/b", "version": "1.0", "dist": "path"}]}': ([("Packagist", "a/b", "1.0")], 0),
            h + '"packages": [null, {"name": "a/b", "version": "1.0", "dist": null}]}': ([("Packagist", "a/b", "1.0")], 0),
            h + '"packages": null}': ([], 0),
            h + '"packages": ["a"]}': None,
            h + '"packages": {"name": "a/b"}}': None,
            h + '"packages": {}}': None,                                          # an object is not an array
            h + '"packages": [{"name": "a/b", "version": 1}]}': None,
            h + '"packages": [], "packages-dev": [{"name": 1}]}': None,
            '{"packages": [{"name": "a/b", "version": "1.0"}]}': None,          # composer always writes content-hash
        }
        for text, want in cases.items():
            with self.subTest(text=text):
                self.assertEqual(g.composer_lock_packages(text, False), want)

    def test_gemfile(self):
        self.assertEqual(g.gemfile_lock_packages(GEMFILE_LOCK), (GEMS, 3))  # rack-test, myapp, acme_lib not sent
        cases = {
            "GEM\r\n  specs:\r\n    rack (2.2.3)\r\n": ([("RubyGems", "rack", "2.2.3")], 0),
            "GEM\n  specs:\n     five (1.0)\n    weird (1.0 )\n    tab\t(1.0)\n    ok (1.0)\n": ([("RubyGems", "ok", "1.0")], 0),
            "PLATFORMS\n  specs:\n    rack (2.2.3)\nGEM\n  specs:\n    ok (1.0)\n": ([("RubyGems", "ok", "1.0")], 0),
            "GEM\n  specs:\n    x86thing (1.0-x86)\n    ffi (1.15.5-java)\n    a (-x86_64)\n":
                ([("RubyGems", "x86thing", "1.0"), ("RubyGems", "ffi", "1.15.5"), ("RubyGems", "a", "-x86_64")], 0),
            "  specs:\n    rack (2.2.3)\n": None,                                  # no section: not a Gemfile.lock
        }
        for text, want in cases.items():
            with self.subTest(text=text):
                self.assertEqual(g.gemfile_lock_packages(text), want)


class BunReaderTests(unittest.TestCase):
    """encoding/json/v2's rules as Trivy v0.76.2 applies them to bun.lock (cdgate TestBunLock has the same cases)."""

    def test_decoding_rules(self):
        ok = {"null top": b"null", "null id": b'{"packages":{"a":[null]}}', "one element": b'{"packages":{"a":["a@1.0.0"]}}',
              "five elements": b'{"packages":{"a":["a@1.0.0","",{},"s",7]}}', "null meta": b'{"packages":{"a":["a@1.0.0",null]}}',
              "lv -0": b'{"lockfileVersion":-0}', "lv int64 max": b'{"lockfileVersion":9223372036854775807}',
              "tiny number": b'{"packages":{"a":["a@1.0.0","",{"n":1e-400},"s"]}}',
              "1e400 elsewhere": b'{"zzz":1e400,"packages":{"a":["a@1.0.0","",{},1e400]}}',
              "case variant": b'{"packages":{},"PACKAGES":{}}', "comment utf8": b"// \xff\n{}", "unclosed block": b"{} /* x",
              "surrogate pair": b'{"packages":{"a":["a@1.0.0\\ud83d\\ude00"]}}',
              "null dep value": b'{"workspaces":{"":{"dependencies":{"a":null}}}}',
              "commas": b'{"packages":{"a":["a@1.0.0",,],,},}'}
        for name, data in ok.items():
            self.assertIsNotNone(g.bun_lock_packages(data, True), name)
        bad = {"duplicate": b'{"packages":{},"packages":{}}', "duplicate deep": b'{"zzz":{"q":1,"q":2}}',
               "escaped dup": b'{"packages":{"a":["a@1"],"\\u0061":["a@2"]}}', "invalid utf8": b'{"zzz":"\xff"}',
               "lone surrogate": b'{"packages":{"a":["a@1\\ude00"]}}', "trailing data": b"{} x", "bom": b"\xef\xbb\xbf{}",
               "lv float": b'{"lockfileVersion":1.0}', "lv overflow": b'{"lockfileVersion":9223372036854775808}',
               "lv bool": b'{"lockfileVersion":true}', "lv string": b'{"lockfileVersion":"1"}',
               "big meta number": b'{"packages":{"a":["a@1.0.0","",{"n":' + b"9" * 400 + b'},"s"]}}',
               "pkg null": b'{"packages":{"a":null}}', "pkg empty": b'{"packages":{"a":[]}}', "pkg object": b'{"packages":{"a":{}}}',
               "id number": b'{"packages":{"a":[1]}}', "meta string": b'{"packages":{"a":["a@1.0.0","x"]}}',
               "meta 4th string": b'{"packages":{"a":["a@1.0.0","","x","s"]}}', "ws string": b'{"workspaces":{"":"x"}}',
               "ws name number": b'{"workspaces":{"":{"name":1}}}', "ws dep object": b'{"workspaces":{"":{"peerDependencies":{"a":{}}}}}',
               "depth 10001": b'{"x":' + b"[" * 10000 + b"]" * 10000 + b"}", "vertical tab": b'{"packages":\x0b{}}',
               "lone slash": b"{} /", "NaN": b'{"zzz":NaN}', "array top": b"[]", "raw control": b'{"zzz":"\x01"}',
               "packages array": b'{"packages":[]}'}
        for name, data in bad.items():
            self.assertIsNone(g.bun_lock_packages(data, True), name)
        # Nesting Go reads but this hook's json module cannot: not read, never a clean result.
        self.assertIsNone(g.bun_lock_packages(b'{"x":' + b"[" * 5000 + b"]" * 5000 + b"}", True))

    def test_jsonc_filter(self):
        self.assertEqual(g.jsonc_to_rfc8259(b'{"a": "x//y", /* c */ "b": [1,],} // e\n'),
                         b'{"a": "x//y",         "b": [1 ] }     \n')  # same length: offsets are kept
        self.assertEqual(g.jsonc_to_rfc8259(b"/*/ x */{}"), b"    x */{}")  # Trivy ends `/*/` at once
        self.assertEqual(g.jsonc_to_rfc8259(b"/* a/b */{}"), b"         {}")  # a slash alone does not end it
        dup = b'{"packages":{"a/x":["x@1.0.0"],"x":["x@1.0.0"],"y":["y@1.0.0"]}}'
        self.assertEqual(g.bun_lock_packages(dup, True), ([("npm", "x", "1.0.0"), ("npm", "y", "1.0.0")], 0))
        with tempfile.TemporaryDirectory() as d:
            Path(d, "bun.lock").write_text(BUN_LOCK, encoding="utf-8")
            v = g.Versionless("bun", "add", d, [], {}, "npm", "express")
            self.assertEqual(g.locked_versions(v), [("npm", "express", "4.17.1")])
            self.assertIsNone(g.locked_versions(v._replace(args=["--cwd=x"])))

    def test_names_versions_and_production(self):
        result = g.bun_lock_packages(BUN_LOCK.encode(), True)
        self.assertEqual(result, (BUN_ALL, 3))
        self.assertEqual(g.bun_lock_packages(BUN_LOCK.encode(), False), (BUN_PROD, 3))
        opt_peer = (b'{"workspaces":{"":{"dependencies":{"p":"1"},"devDependencies":{"q":"1","r":"1"}}},"packages":{'
                    b'"p":["p@1.0.0","",{"optionalDependencies":{"q":"1"},"peerDependencies":{"r":"1"}},"s"],'
                    b'"q":["q@1.0.0","",{},"s"],"r":["r@1.0.0","",{},"s"],"x":["x@1.0.0","",{},"s"]}}')
        self.assertEqual(g.bun_lock_packages(opt_peer, False)[0], [("npm", "p", "1.0.0"), ("npm", "q", "1.0.0"), ("npm", "r", "1.0.0")])
        trivy_walk = (b'{"workspaces":{"":{"dependencies":{"e":"1"},"devDependencies":{"d":"1"}}},"packages":{'
                      b'"e":["e@1.0.0","",{"dependencies":{"d":"2"}},"s"],"e/d":["d@2.0.0"],"d":["d@1.0.0"]}}')
        # bun resolves e's d to e/d; Trivy's walk by plain name also marks the dev d: kept, never fewer than Trivy.
        self.assertEqual(g.bun_lock_packages(trivy_walk, False)[0],
                         [("npm", "d", "1.0.0"), ("npm", "e", "1.0.0"), ("npm", "d", "2.0.0")])


class LockfileTests(unittest.TestCase):
    """Installs from a file: read locally with cdgate's rules (internal/parse)."""

    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.cwd = self.dir.name

    def tearDown(self):
        self.dir.cleanup()

    def write(self, name, text):
        path = os.path.join(self.cwd, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)
        return path

    def targets(self, command):
        found, skipped, seen = g.install_targets(command, self.cwd)
        return found, [(e, n, r) for e, n, r in skipped], seen

    def test_requirements_rules_match_cdgate(self):
        found, unpinned, nested = g.requirements_packages(
            "# comment\nDjango==3.2.0\nrequests[socks] == 2.25.0  # pinned\nurllib3===1.26.4\n"
            "anyio==4.16.0 \\\n    --hash=sha256:abc\n-e git+https://h/r.git#egg=x\n-c constraints.txt\n"
            "-r base.txt\n--requirement=other.txt\nflask>=2\nnumpy\npywin32==306 ; sys_platform == 'win32'\n")
        self.assertEqual(found, [("PyPI", "Django", "3.2.0"), ("PyPI", "requests", "2.25.0"),
                                 ("PyPI", "urllib3", "1.26.4"), ("PyPI", "anyio", "4.16.0"),
                                 ("PyPI", "pywin32", "306")])
        self.assertEqual((unpinned, nested), (2, ["base.txt", "other.txt"]))

    def test_pip_install_r_reads_the_file_from_cwd(self):
        self.write("req/requirements.txt", "\ufeffdjango==3.2.0\nflask\n-r dev.txt\n")
        found, skipped, seen = self.targets("pip install -r req/requirements.txt")
        self.assertTrue(seen)
        self.assertEqual(found, [("PyPI", "django", "3.2.0")])
        self.assertIn(("PyPI", "req/requirements.txt", "1 line(s) without an exact version"), skipped)
        self.assertIn(("PyPI", "dev.txt", "requirements file included by req/requirements.txt, not read"), skipped)
        absolute = os.path.join(self.cwd, "req", "requirements.txt")
        self.assertEqual(g.install_targets(f"python -m pip install -r {absolute}", "/")[0], found)

    def test_requirements_after_cd_is_not_guessed(self):
        self.write("requirements.txt", "django==3.2.0\n")
        found, skipped, _ = self.targets("cd app && pip install -r requirements.txt")
        self.assertEqual(found, [])
        self.assertEqual(skipped, [("PyPI", "requirements.txt", "not read: the command changes directory first")])

    def test_unreadable_requirements_and_constraints_are_reported(self):
        os.mkdir(os.path.join(self.cwd, "adir"))
        _, skipped, _ = self.targets("pip install -r adir -c c.txt")
        self.assertIn(("PyPI", "adir", "not a regular file, not read"), skipped)
        self.assertIn(("PyPI", "c.txt", "constraints file not read"), skipped)

    def test_npm_install_reads_the_lockfile_with_dev_dependencies(self):
        self.write("package-lock.json", json.dumps(LOCK_V3))
        for command in ("npm install", "npm i", "npm ci", "npm ci --ignore-scripts"):
            with self.subTest(command=command):
                found, skipped, seen = self.targets(command)
                self.assertTrue(seen)
                self.assertEqual((sorted(found), skipped), (LOCK_V3_ALL, []))

    def test_omitting_dev_dependencies_skips_them(self):
        self.write("package-lock.json", json.dumps(LOCK_V3))
        for command in ("npm ci --omit=dev", "npm install --omit dev", "npm install --production"):
            with self.subTest(command=command):
                self.assertEqual(sorted(self.targets(command)[0]), LOCK_V3_PROD)

    def test_shrinkwrap_wins_and_v1_is_read(self):
        self.write("package-lock.json", json.dumps(LOCK_V3))
        self.write("npm-shrinkwrap.json", json.dumps({"lockfileVersion": 1, "dependencies": {
            "a": {"version": "1.0.0", "dependencies": {"b": {"version": "2.0.0"}}},
            "c": {"version": "file:../c"}, "d": {"version": "3.0.0", "dev": True}}}))
        self.assertEqual(self.targets("npm ci")[0], [("npm", "a", "1.0.0"), ("npm", "b", "2.0.0"),
                                                     ("npm", "d", "3.0.0")])

    def test_npm_install_with_a_package_does_not_read_the_lockfile(self):
        self.write("package-lock.json", json.dumps(LOCK_V3))
        self.assertEqual(self.targets("npm install axios@0.21.0")[0], [("npm", "axios", "0.21.0")])

    def test_npm_lockfile_problems_are_reported(self):
        cases = {"npm install": ("npm", "package-lock.json",
                                 "no lockfile: versions are chosen at install time, not checked"),
                 "npm ci --prefix sub": ("npm", "package-lock.json",
                                         "not read: another directory or a workspace is named"),
                 "cd sub && npm ci": ("npm", "package-lock.json", "not read: the command changes directory first")}
        for command, want in cases.items():
            with self.subTest(command=command):
                self.assertEqual(self.targets(command)[1], [want])
        self.write("package-lock.json", "{not json")
        self.assertEqual(self.targets("npm ci")[1],
                         [("npm", "package-lock.json", "not a lockfile npm writes, not read")])

    def test_pnpm_install_reads_the_lockfile(self):
        self.write("pnpm-lock.yaml", PNPM_V9)
        for command, want in (("pnpm install", PNPM_V9_ALL), ("pnpm i --frozen-lockfile", PNPM_V9_ALL),
                              ("pnpm -r install", PNPM_V9_ALL), ("pnpm install --prod", PNPM_V9_PROD),
                              ("pnpm install -P", PNPM_V9_PROD), ("sudo pnpm install --production", PNPM_V9_PROD)):
            with self.subTest(command=command):
                found, skipped, seen = self.targets(command)
                self.assertTrue(seen)
                self.assertEqual((found, skipped), (want, []))
        self.assertEqual(self.targets("pnpm install zod@3.22.4")[0], [("npm", "zod", "3.22.4")])

    def test_yarn_install_reads_the_lockfile(self):
        self.write("yarn.lock", YARN_BERRY)
        want = pkgs("lodash@4.17.21", "esbuild-wasm@0.23.0", "jest@29.7.0")
        for command in ("yarn", "yarn install", "yarn --frozen-lockfile", "yarn install --immutable"):
            with self.subTest(command=command):
                found, skipped, seen = self.targets(command)
                self.assertTrue(seen)
                self.assertEqual((found, skipped), (want, []))
        self.assertEqual(self.targets("yarn --cwd sub add left-pad@1.3.0")[0], [("npm", "left-pad", "1.3.0")])

    def test_pnpm_yarn_lockfile_problems_are_reported(self):
        cases = {"pnpm install": ("npm", "pnpm-lock.yaml", "no pnpm-lock.yaml in this directory, not checked"),
                 "yarn": ("npm", "yarn.lock", "no yarn.lock in this directory, not checked"),
                 "cd sub && pnpm install": ("npm", "pnpm-lock.yaml", "not read: the command changes directory first"),
                 "pnpm -C sub install": ("npm", "pnpm-lock.yaml",
                                         "not read: another directory, a filter or a global install is named"),
                 "pnpm install --filter app": ("npm", "pnpm-lock.yaml",
                                               "not read: another directory, a filter or a global install is named"),
                 "yarn --cwd sub": ("npm", "yarn.lock",
                                    "not read: another directory, a filter or a global install is named"),
                 "pnpm install -D": ("npm", "pnpm-lock.yaml", "not read: this install leaves part of the lockfile out"),
                 "yarn install --production": ("npm", "yarn.lock",
                                               "not read: this install leaves part of the lockfile out")}
        for command, want in cases.items():
            with self.subTest(command=command):
                found, skipped, seen = self.targets(command)
                self.assertTrue(seen)
                self.assertEqual((found, skipped), ([], [want]))
        self.write("pnpm-lock.yaml", "packages:\n  /a/1.0.0:\n")
        self.write("yarn.lock", "{}")
        self.assertEqual(self.targets("pnpm install")[1],
                         [("npm", "pnpm-lock.yaml", "not a lockfile pnpm writes, not read")])
        self.assertEqual(self.targets("yarn install")[1], [("npm", "yarn.lock", "not a lockfile yarn writes, not read")])

    def test_poetry_install_reads_the_lockfile(self):
        self.write("poetry.lock", POETRY_V2)
        for command in ("poetry install", "poetry sync", "poetry install --sync --no-root", "poetry install --with docs",
                        "poetry install -E server --all-extras", "poetry -n install", "poetry install -nE server",
                        "poetry --no-cache install --compile"):
            with self.subTest(command=command):
                found, skipped, seen = self.targets(command)
                self.assertTrue(seen)
                self.assertEqual((found, skipped), (POETRY_V2_ALL, []))
        self.assertEqual(self.targets("poetry add requests==2.19.0")[0], [("PyPI", "requests", "2.19.0")])
        self.assertEqual(self.targets("poetry -C sub add requests==2.19.0")[0], [("PyPI", "requests", "2.19.0")])

    def test_poetry_lockfile_problems_are_reported(self):
        where = ("PyPI", "poetry.lock", "not read: another project directory is named")
        part = ("PyPI", "poetry.lock", "not read: this install leaves part of the lockfile out")
        cases = {"poetry install": ("PyPI", "poetry.lock",
                                    "no poetry.lock: versions are chosen at install time, not checked"),
                 "cd sub && poetry install": ("PyPI", "poetry.lock", "not read: the command changes directory first"),
                 # cleo accepts every one of these forms (measured with poetry 2.1.3)
                 "poetry -C sub install": where, "poetry install -Csub": where, "poetry -nC sub install": where,
                 "poetry --directory=sub install": where, "poetry --dir sub install": where,
                 "poetry -P sub sync": where, "poetry install --proj=sub": where,
                 "poetry install --without dev": part, "poetry install --only main": part,
                 "poetry install --only-root": part, "poetry install --no-dev": part, "poetry sync --witho=dev": part}
        for command, want in cases.items():
            with self.subTest(command=command):
                found, skipped, seen = self.targets(command)
                self.assertTrue(seen)
                self.assertEqual((found, skipped), ([], [want]))
        self.write("poetry.lock", 'n = 1.5\n[metadata]\n')
        self.assertEqual(self.targets("poetry install")[1], [] if sys.version_info >= (3, 11) else
                         [("PyPI", "poetry.lock", "not a lockfile poetry writes, or TOML this hook does not read")])
        self.write("poetry.lock", "[[package]]\nname = 'a'\n")
        self.assertEqual(self.targets("poetry install")[1],
                         [("PyPI", "poetry.lock", "not a lockfile poetry writes, or TOML this hook does not read")])

    def test_uv_sync_reads_the_lockfile(self):
        self.write("uv.lock", UV_LOCK)
        for command in ("uv sync --locked", "uv sync --frozen --all-extras", "uv --quiet sync --locked",
                        "uv -n sync --frozen --group docs", "uv sync --locked --no-install-project",
                        "UV_FROZEN=1 uv sync", "export UV_LOCKED=true; uv sync"):
            with self.subTest(command=command):
                found, skipped, seen = self.targets(command)
                self.assertTrue(seen)
                self.assertEqual((found, skipped), (UV_ALL, [UV_NOT_SENT]))
        for command in ("uv sync", "uv --cache-dir /tmp/c sync", "UV_FROZEN=0 uv sync"):
            with self.subTest(command=command):
                self.assertEqual(self.targets(command)[:2], (UV_ALL, [UV_NOT_SENT, UV_RELOCK]))
        with mock.patch.dict(os.environ, {"UV_FROZEN": "1"}):
            self.assertEqual(self.targets("uv sync")[1], [UV_NOT_SENT])
        self.assertEqual(self.targets("uv --directory sub add requests==2.19.0")[0], [("PyPI", "requests", "2.19.0")])

    def test_uv_lockfile_problems_are_reported(self):
        where = ("PyPI", "uv.lock", "not read: another project directory is named")
        part = ("PyPI", "uv.lock", "not read: this install leaves part of the lockfile out")
        upgrade = ("PyPI", "uv.lock", "not read: --upgrade resolves new versions before installing, not checked")
        cases = {"uv sync": ("PyPI", "uv.lock", "no uv.lock: versions are chosen at install time, not checked"),
                 "cd sub && uv sync": ("PyPI", "uv.lock", "not read: the command changes directory first"),
                 "uv sync --directory sub": where, "uv --project=sub sync": where, "UV_PROJECT=sub uv sync": where,
                 "export UV_WORKING_DIRECTORY=sub && uv sync": where,
                 "uv sync --no-dev": part, "uv sync --only-group lint": part, "uv sync --package app": part,
                 "UV_NO_DEV=1 uv sync": part,
                 "uv sync -U": upgrade, "uv sync -qU": upgrade, "uv sync --upgrade-package=x": upgrade,
                 "uv sync -Px": upgrade,
                 "uv sync --script s.py": ("PyPI", "uv.lock", "not read: --script syncs a script's dependencies, not uv.lock")}
        for command, want in cases.items():
            with self.subTest(command=command):
                found, skipped, seen = self.targets(command)
                self.assertTrue(seen)
                self.assertEqual((found, skipped), ([], [want]))
        with mock.patch.dict(os.environ, {"UV_PROJECT": "/elsewhere"}):
            self.assertEqual(self.targets("uv sync")[1], [where])
        self.write("uv.lock", "version = 1\n[[package]]\nname = 'a'\nversion = 1\n")
        self.assertEqual(self.targets("uv sync --locked")[1],
                         [("PyPI", "uv.lock", "not a lockfile uv writes, or TOML this hook does not read")])
        # `-p 3.12` is a value, not -P; `uv --directory sub pip install -r` does not read ./requirements.txt
        self.write("uv.lock", UV_LOCK)
        self.assertEqual(self.targets("uv sync -p3.12 --locked")[0], UV_ALL)
        self.assertEqual(self.targets("uv sync -ihttps://U.example/simple --locked")[0], UV_ALL)
        self.write("requirements.txt", "requests==2.19.0\n")
        self.assertEqual(self.targets("uv --directory sub pip install -r requirements.txt")[:2],
                         ([], [("PyPI", "requirements.txt", "not read: the command changes directory first")]))
        self.assertEqual(self.targets("uv pip install -r requirements.txt")[0], [("PyPI", "requests", "2.19.0")])

    def test_pipenv_install_reads_the_lockfile(self):
        self.write("Pipfile", "[packages]\n")
        self.write("Pipfile.lock", PIPFILE_LOCK)
        not_sent = ("PyPI", "Pipfile.lock", "2 package(s) from a git or path source: not sent, not checked")
        relock = ("PyPI", "Pipfile.lock", "without --deploy or --ignore-pipfile, pipenv install may re-lock first: "
                  "packages added since Pipfile.lock was written are not checked")
        dev = PIPFILE_PROD + [("PyPI", "pytest", "7.4.4")]
        for command, want in (("pipenv sync", (PIPFILE_PROD, [not_sent])), ("pipenv sync --dev", (dev, [not_sent])),
                              ("pipenv sync -dq", (dev, [not_sent])), ("PIPENV_DEV=1 pipenv sync", (dev, [not_sent])),
                              ("pipenv install", (PIPFILE_PROD, [not_sent, relock])),
                              ("pipenv install --deploy", (PIPFILE_PROD, [not_sent])),
                              ("pipenv install --ignore-pipfile --python 3.12", (PIPFILE_PROD, [not_sent])),
                              ("pipenv install -i https://d.example/simple --deploy", (PIPFILE_PROD, [not_sent]))):
            with self.subTest(command=command):
                found, skipped, seen = self.targets(command)
                self.assertTrue(seen)
                self.assertEqual((found, skipped), want)
        self.assertEqual(self.targets("pipenv install requests==2.19.0 --dev")[:2], ([("PyPI", "requests", "2.19.0")], []))

    def test_composer_install_reads_the_lockfile(self):
        self.write("composer.json", "{}")
        self.write("composer.lock", COMPOSER_LOCK)
        not_sent = ("Packagist", "composer.lock", "1 package(s) from a path repository: not sent, not checked")
        prod = [("Packagist", "monolog/monolog", "3.5.0")]
        for command, want in (("composer install", prod + [("Packagist", "phpunit/phpunit", "10.5.0")]),
                              ("composer ins --no-dev", prod), ("composer inst -n --no-dev", prod),
                              ("composer i --no-dev", prod), ("composer -q install --no-dev", prod),
                              ("COMPOSER_NO_DEV=1 composer install", prod)):
            with self.subTest(command=command):
                found, skipped, seen = self.targets(command)
                self.assertTrue(seen)
                self.assertEqual((found, skipped), (want, [not_sent]))
        self.assertEqual(self.targets("COMPOSER_NO_DEV=true composer install")[0], prod + [("Packagist", "phpunit/phpunit", "10.5.0")])
        self.assertEqual(self.targets("composer in")[2], False)  # ambiguous (init, install): composer refuses it

    def test_bundle_install_reads_the_lockfile(self):
        self.write("Gemfile", "source 'https://rubygems.org'\n")
        self.write("Gemfile.lock", GEMFILE_LOCK)
        not_sent = ("RubyGems", "Gemfile.lock", "3 gem(s) from a git or path source: not sent, not checked")
        resolve = ("RubyGems", "Gemfile.lock", "without --frozen or --deployment, bundle install may re-resolve first: "
                   "gems added to the Gemfile since Gemfile.lock was written are not checked")
        with mock.patch.dict(os.environ, {"HOME": self.cwd}):
            for command in ("bundle install --frozen", "bundle --frozen", "bundle i --deployment", "bundle ins --frozen",
                            "BUNDLE_FROZEN=true bundle install", "bundle install --jobs 4 --frozen"):
                with self.subTest(command=command):
                    found, skipped, seen = self.targets(command)
                    self.assertTrue(seen)
                    self.assertEqual((found, skipped), (GEMS, [not_sent]))
            self.assertEqual(self.targets("bundle")[:2], (GEMS, [not_sent, resolve]))
            self.write(".bundle/config", '---\nBUNDLE_FROZEN: "true"\n')
            self.assertEqual(self.targets("bundle install")[:2], (GEMS, [not_sent]))
            self.assertEqual(self.targets("bundle --version")[2], False)
            self.assertEqual(self.targets("bundle exec rake")[2], False)

    def test_credentials_in_the_environment_and_bundle_config_are_not_read(self):
        secrets = {"COMPOSER_AUTH": '{"github-oauth":{"github.com":"x"}}', "UV_PUBLISH_TOKEN": "x",
                   "UV_INDEX_PRIVATE_PASSWORD": "x", "BUNDLE_GEMS__EXAMPLE__COM": "user:pass", "PIPENV_PYPI_MIRROR": "x"}
        with mock.patch.dict(os.environ, {**secrets, "COMPOSER": "x.json", "UV_FROZEN": "1"}):
            env = g.tool_env({"BUNDLE_RUBYGEMS__PKG__GITHUB__COM": "user:token", "BUNDLE_FROZEN": "true"})
        self.assertEqual(env, {"COMPOSER": "x.json", "UV_FROZEN": "1", "BUNDLE_FROZEN": "true"})
        # every environment read names its variable literally, and under the same key
        source = HOOK.read_text()
        reads = re.findall(r'os\.environ(?:\.get)?\(\s*"([A-Z_]+)"', source)
        self.assertEqual(sorted(reads), sorted(g.ENV_NAMES | {"CD_API_URL", g.KEY_ENV}))
        self.assertEqual(re.findall(r'"([A-Z_]+)": os\.environ\.get\("\1"\)', source), sorted(g.ENV_NAMES, key=reads.index))
        self.assertNotRegex(source, r"os\.environ(?!\.get\(\")|os\.getenv")
        self.write(".bundle/config", '---\nBUNDLE_GEMS__EXAMPLE__COM: "user:pass"\nBUNDLE_FROZEN: "true"\n')
        with mock.patch.dict(os.environ, {"HOME": self.cwd}):
            self.assertEqual(g.bundle_config(self.cwd), 'BUNDLE_FROZEN: "true"\nBUNDLE_FROZEN: "true"\n')

    def test_pipenv_composer_bundle_problems_are_reported(self):
        def only(command, want):
            with self.subTest(command=command):
                found, skipped, seen = self.targets(command)
                self.assertTrue(seen)
                self.assertEqual((found, skipped), ([], [want]))
        with mock.patch.dict(os.environ, {"HOME": self.cwd}):
            only("pipenv sync", ("PyPI", "Pipfile.lock", "no Pipfile in this directory: pipenv looks in parent "
                                 "directories, not read"))
            only("composer install", ("Packagist", "composer.lock", "no composer.json in this directory: composer looks "
                                      "in parent directories, not read"))
            only("bundle install", ("RubyGems", "Gemfile.lock", "no Gemfile in this directory: bundler looks in parent "
                                    "directories, not read"))
            self.write("Pipfile", "")
            self.write("composer.json", "{}")
            self.write("Gemfile", "")
            only("pipenv sync", ("PyPI", "Pipfile.lock", "no Pipfile.lock: versions are chosen at install time, not checked"))
            only("composer install", ("Packagist", "composer.lock",
                                      "no composer.lock: versions are chosen at install time, not checked"))
            only("bundle install", ("RubyGems", "Gemfile.lock",
                                    "no Gemfile.lock: versions are chosen at install time, not checked"))
            for command, want in (
                    ("cd sub && pipenv sync", ("PyPI", "Pipfile.lock", "not read: the command changes directory first")),
                    ("PIPENV_PIPFILE=x/Pipfile pipenv sync", ("PyPI", "Pipfile.lock", "not read: another Pipfile is named")),
                    ("pipenv install --skip-lock", ("PyPI", "Pipfile.lock",
                                                    "not read: --skip-lock resolves versions at install time, not checked")),
                    ("pipenv sync --categories docs", ("PyPI", "Pipfile.lock",
                                                       "not read: this install leaves part of the lockfile out")),
                    ("composer install -d sub", ("Packagist", "composer.lock",
                                                 "not read: another project directory or composer.json is named")),
                    ("composer -d sub install", ("Packagist", "composer.lock",
                                                 "not read: another project directory or composer.json is named")),
                    ("composer -dsub install", ("Packagist", "composer.lock",
                                                "not read: another project directory or composer.json is named")),
                    ("composer install -nd sub", ("Packagist", "composer.lock",
                                                  "not read: another project directory or composer.json is named")),
                    ("composer --working-dir=sub install", ("Packagist", "composer.lock",
                                                            "not read: another project directory or composer.json is named")),
                    ("COMPOSER=other.json composer install", ("Packagist", "composer.lock",
                                                              "not read: another project directory or composer.json is named")),
                    ("bundle install --gemfile=x/Gemfile", ("RubyGems", "Gemfile.lock", "not read: another Gemfile is named")),
                    ("BUNDLE_GEMFILE=x bundle", ("RubyGems", "Gemfile.lock", "not read: another Gemfile is named")),
                    ("bundle install --without development", ("RubyGems", "Gemfile.lock",
                                                              "not read: this install leaves part of the lockfile out"))):
                only(command, want)
            self.write(".bundle/config", '---\nBUNDLE_GEMFILE: "other/Gemfile"\n')
            only("bundle install", ("RubyGems", "Gemfile.lock", "not read: another Gemfile is named"))
        self.write("Pipfile.lock", "{}")
        self.assertEqual(self.targets("pipenv sync")[1], [("PyPI", "Pipfile.lock", "not a lockfile pipenv writes, not read")])

    def test_bun_install_reads_the_lockfile(self):
        relock = ("npm", "bun.lock", "without --frozen-lockfile, bun install may update bun.lock first: "
                  "packages added since it was written are not checked")
        local = ("npm", "bun.lock", "3 workspace or file/link/git/tarball package(s): not sent, not checked")
        self.assertEqual(self.targets("bun install")[1], [("npm", "bun.lock", "no package.json in this directory: not read")])
        self.write("package.json", "{}")
        self.assertEqual(self.targets("bun i")[1], [("npm", "bun.lock", "no bun.lock in this directory, not checked")])
        self.write("bun.lockb", "")
        self.assertIn("only the binary bun.lockb", self.targets("bun i")[1][0][2])
        self.write("bun.lock", BUN_LOCK)
        for command in ("bun install", "bun i --frozen-lockfile"):
            found, skipped, seen = self.targets(command)
            self.assertTrue(seen)
            self.assertEqual(found, BUN_ALL)
            self.assertEqual(skipped, [local] + ([] if "frozen" in command else [relock]))
        for command in ("bun install -p --frozen-lockfile", "bun install --production --frozen-lockfile",
                        "bun install --omit=dev --frozen-lockfile"):
            self.assertEqual(self.targets(command), (BUN_PROD, [local], True), command)
        for command in ("bun install --cwd=x", "bun install -g", "bun install --filter x"):
            self.assertEqual(self.targets(command)[1][0][2],
                             "not read: another directory, a global install or a workspace filter is named", command)
        self.write("bun.lock", '{"packages": {}, "packages": {}}')
        self.assertEqual(self.targets("bun i --frozen-lockfile")[1], [("npm", "bun.lock", "not a lockfile bun writes, not read")])
        self.assertEqual(self.targets("bun add zod@3.22.4")[0], [("npm", "zod", "3.22.4")])
        self.assertEqual(self.targets("pnpm add zod@3.22.4")[0], [("npm", "zod", "3.22.4")])
        self.assertEqual(self.targets("yarn build")[2], False)


# Lines as the tools printed them in disposable containers (2026-12-11), trimmed.
INSTALL_OUTPUT = """Installing collected packages: typing-extensions, propcache, aiohttp
Successfully installed aiohttp-3.9.1 aiosignal-1.4.0 typing-extensions-4.16.0
Requirement already satisfied: idna in /v/lib/python3.12/site-packages (3.22)
 + yarl==1.25.1
 + six==1.16.0 (from git+https://github.com/benjaminp/six@65486e43)
  - Installing attrs (26.1.0)
  - Updating click (8.1.0 -> 8.5.1)
  - Installing six (1.16.0 65486e4)
  installed package cowsay 6.1, installed using Python 3.12.16
+ lodash 4.17.20 (4.18.1 is available)
\u2514\u2500 @babel/core@7.0.0
\u251c\u2500 ms@2.1.3
installed left-pad@1.3.0
\x1b[32m+ chalk 5.3.0\x1b[39m
Successfully installed not_a_version-x.y
"""


class PostInstallTests(unittest.TestCase):
    """A versionless install is checked after it ran, at the version it got."""

    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.cwd = self.dir.name

    def tearDown(self):
        self.dir.cleanup()

    def write(self, name, text):
        with open(os.path.join(self.cwd, name), "w", encoding="utf-8") as f:
            f.write(text)

    def test_output_lines(self):
        new, present = g.installed_from_output(INSTALL_OUTPUT)
        self.assertEqual(new, [("PyPI", "aiohttp", "3.9.1"), ("PyPI", "aiosignal", "1.4.0"),
                               ("PyPI", "typing-extensions", "4.16.0"), ("PyPI", "yarl", "1.25.1"),
                               ("PyPI", "attrs", "26.1.0"), ("PyPI", "click", "8.5.1"), ("PyPI", "cowsay", "6.1"),
                               ("npm", "lodash", "4.17.20"), ("npm", "@babel/core", "7.0.0"), ("npm", "ms", "2.1.3"),
                               ("npm", "left-pad", "1.3.0"), ("npm", "chalk", "5.3.0")])  # git sources are not read
        self.assertEqual(present, [("PyPI", "idna", "3.22")])

    def test_locked_versions(self):
        def v(prog, sub, name, args=(), base="cwd", env=None, eco="npm"):
            return g.Versionless(prog, sub, self.cwd if base == "cwd" else base, list(args), env or {}, eco, name)
        self.write("package-lock.json", json.dumps(LOCK_V3))
        self.assertEqual(g.locked_versions(v("npm", "install", "lodash")), [("npm", "lodash", "4.17.20")])
        for args in (["-g"], ["--global"], ["--prefix", "x"], ["--location=global"]):
            self.assertIsNone(g.locked_versions(v("npm", "install", "lodash", args)))
        self.assertIsNone(g.locked_versions(v("npm", "install", "lodash", base=None)))
        self.write("pnpm-lock.yaml", PNPM_V9)
        self.assertEqual(g.locked_versions(v("pnpm", "add", "express")), [("npm", "express", "4.18.2")])
        self.write("yarn.lock", YARN_BERRY)
        self.assertEqual(g.locked_versions(v("yarn", "add", "lodash")), [("npm", "lodash", "4.17.21")])
        self.assertIsNone(g.locked_versions(v("yarn", "global", "lodash")))
        self.write("uv.lock", UV_LOCK)
        self.assertEqual(g.locked_versions(v("uv", "add", "Flask", eco="PyPI")), [("PyPI", "flask", "3.0.0")])
        self.assertIsNone(g.locked_versions(v("uv", "add", "flask", ["--project", "x"], eco="PyPI")))
        self.assertIsNone(g.locked_versions(v("uv", "add", "flask", env={"UV_PROJECT": "x"}, eco="PyPI")))
        self.write("poetry.lock", POETRY_V2)
        self.assertEqual(g.locked_versions(v("poetry", "add", "Requests", eco="PyPI")), [("PyPI", "requests", "2.31.0")])
        self.assertIsNone(g.locked_versions(v("poetry", "add", "requests", ["-C", "x"], eco="PyPI")))
        self.write("Pipfile.lock", PIPFILE_LOCK)
        self.assertEqual(g.locked_versions(v("pipenv", "install", "idna", eco="PyPI")), [("PyPI", "idna", "2.7")])
        self.assertIsNone(g.locked_versions(v("pip", "install", "idna", eco="PyPI")))  # pip has no lockfile

    def test_after_install(self):
        asked = []

        def fake_check(packages, notes):
            asked.append(list(packages))
            return ([g.label(p) + ": known exploited" for p in packages if p[1] in ("aiohttp", "lodash")],
                    [g.label(p) + ": high risk" for p in packages if p[1] == "idna"])

        out = "Successfully installed aiohttp-3.9.1 idna-3.22 six-1.17.0\n"
        with mock.patch.object(g, "check", fake_check):
            r = g.after_install('pip install "aiohttp<3.9.2" six==1.17.0', self.cwd, out, "PostToolUse")
            self.assertEqual(asked[-1], [("PyPI", "aiohttp", "3.9.1"), ("PyPI", "idna", "3.22")])  # six was checked before
            self.assertEqual(r["decision"], "block")
            self.assertIn("aiohttp==3.9.1 (PyPI): known exploited", r["reason"])
            self.assertIn("It is installed now", r["reason"])
            self.assertNotIn("aiohttp", r["hookSpecificOutput"]["additionalContext"])  # said once, in the reason
            self.assertIn("idna==3.22 (PyPI): high risk", r["hookSpecificOutput"]["additionalContext"])
            r = g.after_install('pip install "aiohttp<3.9.2" && pytest', self.cwd, "Exit code 1\n" + out,
                                "PostToolUseFailure")
            self.assertNotIn("decision", r)  # the failure event takes context only
            self.assertIn("aiohttp==3.9.1", r["hookSpecificOutput"]["additionalContext"])
            calls = len(asked)
            for command, output in (("cat log.txt", out), ("pip install six==1.17.0", out),
                                    ("pip install --upgrade", out)):
                self.assertIsNone(g.after_install(command, self.cwd, output, "PostToolUse"))
            self.assertEqual(len(asked), calls)  # nothing was asked: no versionless install
            # PEP 503: the output's flask-cors is the Flask_Cors that was asked for, so no "not determined" note
            self.assertIsNone(g.after_install('pip install "Flask_Cors<4"', self.cwd,
                                              "Successfully installed flask-cors-3.0.10\n", "PostToolUse"))
            r = g.after_install('pip install "aiohttp<3.9.2"', self.cwd, "", "PostToolUse")
            self.assertIn("could not be determined", r["hookSpecificOutput"]["additionalContext"])
            calls = len(asked)
            r = g.after_install("pip install -q requests", self.cwd, "", "PostToolUse")
            self.assertIn("requests (PyPI): the installed version could not be determined",
                          r["hookSpecificOutput"]["additionalContext"])
            self.assertEqual(len(asked), calls)  # nothing to ask about
            self.write("package-lock.json", json.dumps(LOCK_V3))
            r = g.after_install("npm install lodash", self.cwd, "added 1 package\n", "PostToolUse")
            self.assertEqual(asked[-1], [("npm", "lodash", "4.17.20")])
            self.assertEqual(r["decision"], "block")


# Lines measured in containers on 2026-12-13 (go 1.27, cargo 1.100, gem 3.5, composer 2).
GO_OUTPUT = """go: downloading golang.org/x/text v0.45.0
go: added golang.org/x/text v0.45.0
go: downgraded golang.org/x/net v0.51.0 => v0.30.0
go: upgraded github.com/gin-gonic/gin v1.9.0 => v1.12.0
"""
CARGO_OUTPUT = """      Adding serde_json v1 to dependencies
     Locking 4 packages to highest Rust 1.100.1 compatible versions
      Adding itoa v1.0.19
    Updating memchr v2.7.0 -> v2.8.4
   Installed package `cowsay v0.14.0` (executable `cowsay`)
     Ignored package `dtg v6.4.5` is already installed, use --force to override
    Replaced package `bat v0.24.0` with `bat v0.25.0` (executable `bat`)
"""
GEM_OUTPUT = """Successfully installed nokogiri-1.19.7-aarch64-linux-gnu
Successfully installed rack-session-2.1.2
6 gems installed
"""
COMPOSER_OUTPUT = """  - Locking monolog/monolog (3.13.0)
  - Upgrading psr/log (2.0.0 => 3.0.2)
  - Installing symfony/console (v7.2.0): Extracting archive
"""
CARGO_LOCK = """# This file is automatically @generated by Cargo.
version = 4

[[package]]
name = "app"
version = "0.1.0"
dependencies = [
 "serde_json",
]

[[package]]
name = "itoa"
version = "1.0.19"
source = "git+https://github.com/dtolnay/itoa#9339ca9"

[[package]]
name = "serde_json"
version = "1.0.157"
source = "registry+https://github.com/rust-lang/crates.io-index"
"""
GO_MOD = """module example.com/m

go 1.27

require (
	golang.org/x/text v0.34.0 // indirect
	golang.org/x/tools v0.54.0
	example.com/local v1.0.0
)

require golang.org/x/tools/gopls v0.20.0

replace example.com/local => ../local
"""


class MorePostInstallTests(unittest.TestCase):
    """Go, Cargo, RubyGems and Composer after the install; updates; uv pip sync and uv run --with."""

    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.cwd = self.dir.name

    def tearDown(self):
        self.dir.cleanup()

    def write(self, name, text):
        with open(os.path.join(self.cwd, name), "w", encoding="utf-8") as f:
            f.write(text)

    def test_readers_follow_cdgate(self):
        self.assertEqual(g.cargo_lock_packages(CARGO_LOCK),
                         ([("crates.io", "itoa", "1.0.19"), ("crates.io", "serde_json", "1.0.157")], 1))
        self.assertEqual(g.go_mod_packages(GO_MOD), [("Go", "golang.org/x/text", "v0.34.0"),
                                                     ("Go", "golang.org/x/tools", "v0.54.0"),
                                                     ("Go", "golang.org/x/tools/gopls", "v0.20.0")])
        self.assertEqual(g.go_mod_packages("require (\n a.b/c v1.0.0\n)\nreplace a.b/c => d.e/f v2.0.0\n"),
                         [("Go", "d.e/f", "v2.0.0")])
        self.assertEqual(g.go_mod_packages("require  a.b/c v1.0.0\n"), [])  # Go keeps the second space
        self.assertEqual(g.gem_token("otp-2fa-1.0.0"), ("otp-2fa", "1.0.0"))  # a name part may start with a digit
        self.assertIsNone(g.gem_token("rack"))

    def test_output_lines(self):
        new, present = g.installed_from_output(GO_OUTPUT + CARGO_OUTPUT + GEM_OUTPUT + COMPOSER_OUTPUT)
        self.assertEqual(present, [])
        self.assertEqual([p for p in new if p[0] != "PyPI"], [
            ("Go", "golang.org/x/text", "v0.45.0"), ("Go", "golang.org/x/net", "v0.30.0"),
            ("Go", "github.com/gin-gonic/gin", "v1.12.0"),
            ("crates.io", "itoa", "1.0.19"), ("crates.io", "memchr", "2.8.4"), ("crates.io", "cowsay", "0.14.0"),
            ("crates.io", "dtg", "6.4.5"), ("crates.io", "bat", "0.25.0"),
            ("RubyGems", "nokogiri", "1.19.7"), ("RubyGems", "rack-session", "2.1.2"),
            ("Packagist", "monolog/monolog", "3.13.0"), ("Packagist", "psr/log", "3.0.2"),
            ("Packagist", "symfony/console", "v7.2.0")])

    def test_locked_versions(self):
        def v(prog, sub, name, eco, args=(), env=None):
            return g.Versionless(prog, sub, self.cwd, list(args), env or {}, eco, name)
        self.write("Cargo.lock", CARGO_LOCK)
        self.assertEqual(g.locked_versions(v("cargo", "add", "serde-json", "crates.io")),
                         [("crates.io", "serde_json", "1.0.157")])
        self.assertIsNone(g.locked_versions(v("cargo", "add", "serde_json", "crates.io", ["--manifest-path", "x"])))
        self.assertIsNone(g.locked_versions(v("cargo", "install", "serde_json", "crates.io")))  # no lockfile
        self.write("go.mod", GO_MOD)
        self.assertEqual(g.locked_versions(v("go", "get", "golang.org/x/tools/gopls/internal", "Go")),
                         [("Go", "golang.org/x/tools/gopls", "v0.20.0")])  # the longest module path
        self.assertEqual(g.locked_versions(v("go", "get", "golang.org/x/text", "Go")),
                         [("Go", "golang.org/x/text", "v0.34.0")])
        for args, env in ((["-C", "x"], {}), (["-modfile", "x.mod"], {}), ([], {"GOFLAGS": "-modfile=x.mod"})):
            self.assertIsNone(g.locked_versions(v("go", "get", "golang.org/x/text", "Go", args, env)))
        self.assertIsNone(g.locked_versions(v("go", "install", "golang.org/x/text", "Go")))
        self.write("composer.lock", COMPOSER_LOCK)
        self.assertIsNone(g.locked_versions(v("composer", "require", "monolog/monolog", "Packagist")))  # no composer.json
        self.write("composer.json", "{}")
        self.assertEqual(g.locked_versions(v("composer", "require", "Monolog/Monolog", "Packagist")),
                         [("Packagist", "monolog/monolog", "3.5.0")])
        for args, env in ((["--no-update"], {}), (["-d", "x"], {}), (["-dx"], {}), ([], {"COMPOSER": "x.json"})):
            self.assertIsNone(g.locked_versions(v("composer", "require", "monolog/monolog", "Packagist", args, env)))
        self.assertEqual(g.locked_versions(v("composer", "update", "", "Packagist")),
                         [("Packagist", "monolog/monolog", "3.5.0"), ("Packagist", "phpunit/phpunit", "10.5.0")])
        for args, env in ((["--no-dev"], {}), ([], {"COMPOSER_NO_DEV": "1"})):
            self.assertEqual(g.locked_versions(v("composer", "update", "", "Packagist", args, env)),
                             [("Packagist", "monolog/monolog", "3.5.0")])
        self.write("Gemfile.lock", GEMFILE_LOCK)
        self.assertIsNone(g.locked_versions(v("bundle", "update", "", "RubyGems")))  # no Gemfile
        self.write("Gemfile", "")
        self.assertEqual(g.locked_versions(v("bundle", "update", "", "RubyGems")), GEMS)
        self.assertIsNone(g.locked_versions(v("bundle", "update", "", "RubyGems", ["--gemfile", "x"])))
        self.assertIsNone(g.locked_versions(v("gem", "install", "rack", "RubyGems")))

    def test_updates_sync_and_run_with(self):
        update = g.UPDATE_NOTE
        for sub in ("u", "up", "upd", "update", "upg", "upgrade"):  # measured with composer 2
            self.assertEqual(targets(f"composer {sub}"), ([], [("Packagist", "composer.lock")], True), sub)
        for sub in ("u", "up", "update"):  # measured with bundler
            self.assertEqual(targets(f"bundle {sub} rack"), ([], [("RubyGems", "Gemfile.lock")], True), sub)
        self.assertFalse(targets("composer upx")[2])
        self.assertEqual(targets("bundle")[1], [("RubyGems", "Gemfile.lock")])  # still the install
        self.assertNotIn(update, [w for _, _, w in g.install_targets("bundle", self.cwd)[1]])
        vl = []
        g.install_targets("composer -d . update --no-dev && bundle up", self.cwd, vl)
        self.assertEqual([(x.prog, x.sub, x.eco, x.name) for x in vl],
                         [("composer", "update", "Packagist", ""), ("bundle", "up", "RubyGems", "")])
        self.write("r.txt", "six==1.16.0\nidna\n")
        found, skipped, seen = g.install_targets("uv pip sync r.txt pyproject.toml --python 3.12", self.cwd)
        self.assertEqual(found, [("PyPI", "six", "1.16.0")])
        self.assertEqual(skipped, [("PyPI", "pyproject.toml", "not a requirements file, not read"),
                                   ("PyPI", "r.txt", "1 line(s) without an exact version")])
        self.assertFalse(targets("pip sync r.txt")[2])  # pip has no sync; pip-tools is pip-sync
        vl = []
        g.install_targets("pip install -r r.txt", self.cwd, vl)
        self.assertEqual([(x.eco, x.name) for x in vl], [("PyPI", "")])  # unpinned lines: checked after
        for cmd in ('uv run --with "six==1.16.0,idna==3.7" pytest', "uv run -w=six==1.16.0 -widna==3.7 pytest",
                    "uv run -qw six==1.16.0 --with=idna==3.7 python -m x", "uv --directory d run --with six==1.16.0,idna==3.7 x"):
            self.assertEqual(targets(cmd)[0], [("PyPI", "six", "1.16.0"), ("PyPI", "idna", "3.7")], cmd)
        self.assertEqual(targets("uv run pytest --with six==1.16.0"), ([], [], False))  # pytest's own argument
        self.assertEqual(targets("uv run pytest"), ([], [], False))
        self.assertEqual(targets("uv run --python 3.12 --with six x")[1], [("PyPI", "six")])
        self.assertEqual(targets("uv run --with-editable ./lib x")[1], [("PyPI", "./lib")])
        self.write("w.txt", "six==1.15.0\n")
        self.assertEqual(g.install_targets("uv run --with-requirements w.txt x", self.cwd)[0], [("PyPI", "six", "1.15.0")])

    def test_after_install(self):
        asked = []

        def fake_check(packages, notes):
            asked.append(list(packages))
            return [g.label(p) + ": known exploited" for p in packages], []

        with mock.patch.object(g, "check", fake_check):
            r = g.after_install("gem install nokogiri rack-session", self.cwd, GEM_OUTPUT, "PostToolUse")
            self.assertEqual(asked[-1], [("RubyGems", "nokogiri", "1.19.7"), ("RubyGems", "rack-session", "2.1.2")])
            self.assertEqual(r["decision"], "block")
            g.after_install("go get golang.org/x/text", self.cwd, GO_OUTPUT, "PostToolUseFailure")
            self.assertEqual(asked[-1], [("Go", "golang.org/x/text", "v0.45.0"), ("Go", "golang.org/x/net", "v0.30.0"),
                                         ("Go", "github.com/gin-gonic/gin", "v1.12.0")])
            g.after_install("cargo install cowsay", self.cwd, CARGO_OUTPUT, "PostToolUse")
            self.assertIn(("crates.io", "cowsay", "0.14.0"), asked[-1])
            self.write("go.mod", GO_MOD)  # `go get` of a module already at that version prints nothing
            g.after_install("go get golang.org/x/text", self.cwd, "", "PostToolUse")
            self.assertEqual(asked[-1], [("Go", "golang.org/x/text", "v0.34.0")])
            calls = len(asked)
            r = g.after_install("go install golang.org/x/tools/cmd/stringer@latest", self.cwd, "", "PostToolUse")
            self.assertIn("golang.org/x/tools/cmd/stringer (Go): the installed version could not be determined",
                          r["hookSpecificOutput"]["additionalContext"])
            self.assertEqual(len(asked), calls)
            self.write("composer.json", "{}")
            self.write("composer.lock", COMPOSER_LOCK)
            g.after_install("composer update", self.cwd, "Nothing to modify in lock file\n", "PostToolUse")
            self.assertEqual(asked[-1], [("Packagist", "monolog/monolog", "3.5.0"), ("Packagist", "phpunit/phpunit", "10.5.0")])
            self.write("r.txt", "six==1.16.0\nidna\n")
            r = g.after_install("uv pip sync r.txt", self.cwd, " + idna==3.10\n + six==1.16.0\n", "PostToolUse")
            self.assertEqual(asked[-1], [("PyPI", "idna", "3.10")])  # six was checked before the install
            self.assertNotIn("hookSpecificOutput", r)  # the output named the versions: no "not determined" note
            r = g.after_install("pip install -r r.txt", self.cwd, "", "PostToolUse")
            self.assertIn("PyPI: the versions this command installed could not be determined",
                          r["hookSpecificOutput"]["additionalContext"])
            calls = len(asked)  # pip's single-package line is not a gem, and gem's is not pip's
            g.after_install('pip install "six<2"', self.cwd, "Successfully installed six-1.17.0\n", "PostToolUse")
            self.assertEqual(asked[-1], [("PyPI", "six", "1.17.0")])
            g.after_install('gem install rack -v "~> 3"', self.cwd, "Successfully installed rack-3.2.9\n", "PostToolUse")
            self.assertEqual(asked[-1], [("RubyGems", "rack", "3.2.9")])


class RateLimitTests(unittest.TestCase):
    """HTTP 429 from the API: Claude is told why, for how long, and how to get a key."""

    def serve(self, retry_after):
        test = self
        self.requests = []

        class Stub(BaseHTTPRequestHandler):
            def do_POST(self):
                test.requests.append(dict(self.headers))
                self.rfile.read(int(self.headers["Content-Length"]))
                data = b'{"detail": "hourly package query limit reached"}'
                self.send_response(429)
                if retry_after is not None:
                    self.send_header("Retry-After", retry_after)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *a):
                pass

        server = HTTPServer(("127.0.0.1", 0), Stub)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return f"http://127.0.0.1:{server.server_port}"

    def context(self, url, packages, key=None):
        env = {"CD_API_URL": url, **({g.KEY_ENV: key} if key else {})}
        with mock.patch.dict(os.environ, env, clear=False):
            if not key:
                os.environ.pop(g.KEY_ENV, None)
            notes = []
            blocked, high = g.check(packages, notes)
        self.assertEqual((blocked, high), ([], []))
        return notes

    def test_anonymous_limit(self):
        url = self.serve("2101")  # rounded up: 35 min 1 s -> about 36 minutes
        pkgs = [("npm", f"p{i}", "1.0.0") for i in range(700)]  # two batches
        notes = self.context(url, pkgs)
        self.assertEqual(len(self.requests), 1)  # the second batch is not sent: it would be refused too
        self.assertIn("p0@1.0.0 (npm): not checked, the hourly check limit for this IP address was reached", notes)
        advice = [n for n in notes if n.startswith("CyberDetails: the anonymous hourly limit")]
        self.assertEqual(len(advice), 1)
        self.assertIn("about 36 minutes", advice[0])
        self.assertIn("write to contact@cyberdetails.org", advice[0])
        self.assertIn("api_key option", advice[0])

    def test_key_limit_and_odd_retry_after(self):
        notes = self.context(self.serve("60"), [("npm", "a", "1.0.0")], key="CD-testkeynotreal123")
        self.assertIn("a@1.0.0 (npm): not checked, the hourly limit of this API key was reached", notes)
        self.assertTrue(any("API key in the api_key option was reached" in n and "about 1 minute." in n for n in notes))
        self.assertFalse(any("contact@" in n for n in notes))
        self.assertFalse(any("CD-testkeynotreal123" in n for n in notes))
        for value in (None, "Wed, 21 Oct 2026 07:28:00 GMT", "-5", "99999999"):
            with self.subTest(retry_after=value):
                notes = self.context(self.serve(value), [("npm", "a", "1.0.0")])
                advice = [n for n in notes if "anonymous hourly limit" in n]
                self.assertEqual(len(advice), 1)
                self.assertNotIn("minute", advice[0])


class BatchTests(unittest.TestCase):
    def test_large_lockfile_is_sent_in_batches_and_capped(self):
        pkgs = [("npm", f"p{i}", "1.0.0") for i in range(1200)]
        calls = []

        def fake(base, chunk, timeout):
            calls.append(len(chunk))
            return {"packages": [row(n, v, findings=[finding("CVE-2021-1", "known_exploited", True)])
                                 for _, n, v in chunk]}
        with mock.patch.object(g, "install_targets", return_value=(pkgs, [], True)), \
                mock.patch.object(g, "query", side_effect=fake), mock.patch.dict(os.environ, {"CD_API_URL": ""}):
            out = g.decide("npm ci")
        self.assertEqual(calls, [500, 500])
        h = out["hookSpecificOutput"]
        self.assertEqual(h["permissionDecision"], "deny")
        self.assertIn("and 990 more package(s)", h["permissionDecisionReason"])
        self.assertEqual(h["permissionDecisionReason"].count("known exploited"), 10)
        self.assertIn("200 package(s) over the per-command limit of 1000, not checked", h["additionalContext"])

    def test_the_time_limit_stops_further_batches(self):
        pkgs = [("npm", f"p{i}", "1.0.0") for i in range(600)]
        calls = []
        clock = iter([0.0, 9.0, 11.5])  # start, before batch 1 (3 s left), before batch 2 (12 s deadline)

        def fake(base, chunk, timeout):
            calls.append((len(chunk), timeout))
            return {"packages": [row(n, v, status="no_known_vulnerabilities") for _, n, v in chunk]}
        with mock.patch.object(g, "install_targets", return_value=(pkgs, [], True)), \
                mock.patch.object(g.time, "monotonic", side_effect=lambda: next(clock)), \
                mock.patch.object(g, "query", side_effect=fake), mock.patch.dict(os.environ, {"CD_API_URL": ""}):
            out = g.decide("npm ci")
        self.assertEqual(calls, [(500, 3.0)])  # a request never outlives the deadline
        self.assertIn("p500@1.0.0 (npm): not checked, the time limit for the check ran out",
                      out["hookSpecificOutput"]["additionalContext"])

    def test_a_failed_batch_is_reported_and_the_rest_still_decides(self):
        pkgs = [("npm", f"p{i}", "1.0.0") for i in range(600)]

        def fake(base, chunk, timeout):
            if chunk[0][1] == "p0":
                raise g.CheckError("the CyberDetails API answered HTTP 503")
            return {"packages": [row(n, v, status="no_known_vulnerabilities") for _, n, v in chunk]}
        with mock.patch.object(g, "install_targets", return_value=(pkgs, [], True)), \
                mock.patch.object(g, "query", side_effect=fake), mock.patch.dict(os.environ, {"CD_API_URL": ""}):
            out = g.decide("npm ci")
        h = out["hookSpecificOutput"]
        self.assertNotIn("permissionDecision", h)
        self.assertIn("p0@1.0.0 (npm): not checked, the CyberDetails API answered HTTP 503", h["additionalContext"])
        self.assertIn("and 490 more package(s)", h["additionalContext"])


def row(name, version, **kw):
    return {"ecosystem": "npm", "name": name, "version": version, "status": "vulnerable",
            "findings": [], "findings_total": 0, "upgrade_to": None, "remove": False, "unfixed": 0, **kw}


def finding(cve, urgency, blocked):
    return {"id": "GHSA-xxxx-yyyy-zzzz", "cves": [cve], "urgency": urgency, "blocked": blocked,
            "path": f"/cve/{cve}"}


class DecisionTests(unittest.TestCase):
    def decide(self, command, packages=None, error=None):
        def fake(base, pkgs, *timeout):
            if error:
                raise g.CheckError(error)
            return {"packages": packages}
        with mock.patch.object(g, "query", side_effect=fake) as q, \
                mock.patch.dict(os.environ, {"CD_API_URL": ""}, clear=False):
            out = g.decide(command)
        return out, q

    def test_known_exploited_is_denied_with_fix(self):
        out, _ = self.decide("npm install lodash@4.17.20", [row(
            "lodash", "4.17.20", findings=[finding("CVE-2021-23337", "known_exploited", True)],
            findings_total=1, upgrade_to="4.17.21")])
        h = out["hookSpecificOutput"]
        self.assertEqual(h["permissionDecision"], "deny")
        self.assertIn("lodash@4.17.20 (npm): known exploited CVE-2021-23337 (1 finding in total)", h["permissionDecisionReason"])
        self.assertIn("Use 4.17.21 or later", h["permissionDecisionReason"])
        self.assertIn("https://cyberdetails.org/cve/CVE-2021-23337", h["permissionDecisionReason"])

    def test_compromised_release_is_denied_with_clean_version(self):
        f = {"id": "GHSA-pjwm-rvh2-c87w", "cves": ["CVE-2021-4229"], "urgency": "malicious_package",
             "blocked": True, "path": "/cve/CVE-2021-4229"}
        out, _ = self.decide("npm i ua-parser-js@0.7.29", [row("ua-parser-js", "0.7.29", findings=[f],
                                                            findings_total=1, upgrade_to="0.7.30")])
        reason = out["hookSpecificOutput"]["permissionDecisionReason"]
        self.assertEqual(out["hookSpecificOutput"]["permissionDecision"], "deny")
        self.assertIn("ua-parser-js@0.7.29 (npm): compromised release (shipped malware) CVE-2021-4229", reason)
        self.assertIn("Use 0.7.30 or later", reason)
        self.assertNotIn("Remove it", reason)

    def test_malicious_package_is_denied(self):
        out, _ = self.decide("npm i evil@1.0.0", [row(
            "evil", "1.0.0", remove=True, findings=[finding("CVE-2024-0001", "malicious_package", True)])])
        self.assertEqual(out["hookSpecificOutput"]["permissionDecision"], "deny")
        self.assertIn("known malicious package", out["hookSpecificOutput"]["permissionDecisionReason"])
        self.assertIn("Remove it", out["hookSpecificOutput"]["permissionDecisionReason"])

    def test_high_asks_the_user(self):
        out, _ = self.decide("npm i a@1.0.0", [row("a", "1.0.0", findings_total=2, findings=[
            finding("CVE-2020-3003", "standard", False), finding("CVE-2020-1001", "high", False)])])
        h = out["hookSpecificOutput"]
        self.assertEqual(h["permissionDecision"], "ask")
        self.assertIn("a@1.0.0 (npm): high risk CVE-2020-1001 (2 findings in total)", h["permissionDecisionReason"])

    def test_blocked_reason_names_the_exploited_cve_first(self):
        out, _ = self.decide("npm i a@1.0.0", [row("a", "1.0.0", findings_total=2, findings=[
            finding("CVE-2020-9009", "standard", False), finding("CVE-2021-44228", "known_exploited", True)])])
        reason = out["hookSpecificOutput"]["permissionDecisionReason"]
        self.assertIn("known exploited CVE-2021-44228 (2 findings in total)", reason)
        self.assertNotIn("CVE-2020-9009", reason)

    def test_standard_and_clean_stay_silent(self):
        out, _ = self.decide("npm i a@1.0.0 b@2.0.0", [
            row("a", "1.0.0", findings=[finding("CVE-2020-2", "standard", False)]),
            row("b", "2.0.0", status="no_known_vulnerabilities")])
        self.assertIsNone(out)

    def test_api_failure_lets_the_command_run_and_says_so(self):
        out, _ = self.decide("npm i a@1.0.0", error="the CyberDetails API could not be reached")
        h = out["hookSpecificOutput"]
        self.assertNotIn("permissionDecision", h)
        self.assertIn("not checked, the CyberDetails API could not be reached", h["additionalContext"])

    def test_package_missing_from_answer_is_not_clean(self):
        out, _ = self.decide("npm i a@1.0.0 b@2.0.0", [row("a", "1.0.0", status="no_known_vulnerabilities")])
        self.assertIn("b@2.0.0 (npm): missing from the API answer", out["hookSpecificOutput"]["additionalContext"])

    def test_unpinned_install_does_not_call_the_api(self):
        out, q = self.decide("npm install express")
        q.assert_not_called()
        self.assertIn("express (npm): no exact version", out["hookSpecificOutput"]["additionalContext"])

    def test_server_text_is_flattened(self):
        out, _ = self.decide("npm i a@1.0.0", [row(
            "a", "1.0.0", findings=[finding("CVE-2021-1", "known_exploited", True)],
            upgrade_to="1.0.1\x1b[31m‮")])
        self.assertIn("Use 1.0.1[31m or later", out["hookSpecificOutput"]["permissionDecisionReason"])

    def test_untrusted_paths_and_ids_are_dropped(self):
        f = {"id": "<script>", "cves": ["javascript:x"], "urgency": "known_exploited", "blocked": True,
             "path": "https://evil.example/cve/CVE-2021-1"}
        out, _ = self.decide("npm i a@1.0.0", [row("a", "1.0.0", findings=[f])])
        reason = out["hookSpecificOutput"]["permissionDecisionReason"]
        self.assertNotIn("evil.example", reason)
        self.assertNotIn("<script>", reason)
        self.assertNotIn("javascript", reason)

    def test_advisory_id_without_cve_is_shown(self):
        f = {"id": "MAL-2024-1234", "cves": [], "urgency": "malicious_package", "blocked": True}
        out, _ = self.decide("npm i a@1.0.0", [row("a", "1.0.0", findings=[f], remove=True)])
        self.assertIn("a@1.0.0 (npm): known malicious package MAL-2024-1234", out["hookSpecificOutput"]["permissionDecisionReason"])


class ConfigTests(unittest.TestCase):
    def test_api_base_rules(self):
        for value, ok in (("", True), ("https://cyberdetails.org/", True), ("http://127.0.0.1:8766", True),
                          ("http://localhost:8000", True), ("http://cyberdetails.org", False),
                          ("https://u:p@cyberdetails.org", False), ("ftp://x", False)):
            with self.subTest(value=value), mock.patch.dict(os.environ, {"CD_API_URL": value}):
                if ok:
                    g.api_base()
                else:
                    self.assertRaises(g.CheckError, g.api_base)

    def test_refused_key_is_named_once_and_stops_the_batches(self):
        calls = []

        def refuse(req, timeout):
            calls.append(req)
            raise urllib.error.HTTPError(req.full_url, 401, "Unauthorized", None, None)

        pkgs = [("npm", f"p{i}", "1.0.0") for i in range(700)]  # two batches
        with mock.patch.dict(os.environ, {g.KEY_ENV: "CD-testkeynotreal123"}), \
                mock.patch.object(g.urllib.request, "urlopen", refuse):
            notes = []
            self.assertEqual(g.check(pkgs, notes), ([], []))
        self.assertEqual(len(calls), 1)
        self.assertIn("p0@1.0.0 (npm): not checked, the API key in the api_key option was refused", notes)
        advice = [n for n in notes if "refused the key" in n]
        self.assertEqual(len(advice), 1)
        self.assertIn("claude plugin configure cdguard@cyberdetails", advice[0])
        self.assertFalse(any("CD-testkeynotreal123" in n for n in notes))

    def test_401_without_a_key_stays_generic(self):
        def refuse(req, timeout):
            raise urllib.error.HTTPError(req.full_url, 401, "Unauthorized", None, None)

        env = {k: v for k, v in os.environ.items() if k != g.KEY_ENV}
        with mock.patch.dict(os.environ, env, clear=True), mock.patch.object(g.urllib.request, "urlopen", refuse):
            notes = []
            g.check([("npm", "a", "1.0.0")], notes)
        self.assertIn("a@1.0.0 (npm): not checked, the CyberDetails API answered HTTP 401", notes)
        self.assertFalse(any("api_key" in n for n in notes))

    def test_invalid_key_is_refused_without_echo(self):
        with mock.patch.dict(os.environ, {g.KEY_ENV: "bad key\n"}):
            with self.assertRaises(g.CheckError) as ctx:
                g.headers()
        self.assertNotIn("bad key", str(ctx.exception))


class EndToEndTests(unittest.TestCase):
    """The real script, stdin to stdout, against a loopback stub API."""

    def setUp(self):
        self.requests = []
        test = self

        class Stub(BaseHTTPRequestHandler):
            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                test.requests.append((self.path, dict(self.headers), body))
                pkgs = [dict(p, status="vulnerable", findings=[finding("CVE-2021-23337", "known_exploited", True)],
                             findings_total=1, upgrade_to="4.17.21") for p in body["packages"]]
                data = json.dumps({"packages": pkgs}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *a):
                pass

        self.server = HTTPServer(("127.0.0.1", 0), Stub)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()

    def run_hook(self, event, env_extra=None):
        env = {k: v for k, v in os.environ.items() if k not in (g.KEY_ENV, "CD_API_URL")}
        env["CD_API_URL"] = f"http://127.0.0.1:{self.server.server_port}"
        env.update(env_extra or {})
        return subprocess.run([sys.executable, "-I", str(HOOK)], input=json.dumps(event), text=True,
                              capture_output=True, env=env, timeout=30)

    def test_only_ecosystem_name_version_leave_the_machine(self):
        event = {"tool_name": "Bash", "cwd": "/home/secret-project", "session_id": "s",
                 "tool_input": {"command": "cd /home/secret-project && npm install lodash@4.17.20"}}
        p = self.run_hook(event, {g.KEY_ENV: "test-key-not-a-secret"})
        self.assertEqual(p.returncode, 0, p.stderr)
        out = json.loads(p.stdout)
        self.assertEqual(out["hookSpecificOutput"]["permissionDecision"], "deny")
        self.assertEqual(len(self.requests), 1)
        path, hdrs, body = self.requests[0]
        self.assertEqual(path, "/api/v1/sca/query")
        self.assertEqual(body, {"packages": [{"ecosystem": "npm", "name": "lodash", "version": "4.17.20"}],
                                "block_at": "known_exploited", "block_unknown": False})
        self.assertNotIn("secret-project", json.dumps(body) + json.dumps(hdrs))
        self.assertNotIn("test-key-not-a-secret", p.stdout + p.stderr)

    def test_lockfile_install_sends_only_package_identity(self):
        with tempfile.TemporaryDirectory(prefix="secret-project-") as d:
            with open(os.path.join(d, "package-lock.json"), "w") as f:
                json.dump(LOCK_V3, f)
            p = self.run_hook({"tool_name": "Bash", "cwd": d, "tool_input": {"command": "npm ci --omit=dev"}})
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(json.loads(p.stdout)["hookSpecificOutput"]["permissionDecision"], "deny")
        _, _, body = self.requests[0]
        self.assertEqual(sorted((x["ecosystem"], x["name"], x["version"]) for x in body["packages"]), LOCK_V3_PROD)
        self.assertEqual(set(body), {"packages", "block_at", "block_unknown"})
        self.assertTrue(all(set(x) == {"ecosystem", "name", "version"} for x in body["packages"]))
        self.assertNotIn("secret-project", json.dumps(body))

    def test_pnpm_lockfile_sends_only_package_identity(self):
        with tempfile.TemporaryDirectory(prefix="secret-project-") as d:
            with open(os.path.join(d, "pnpm-lock.yaml"), "w") as f:
                f.write(PNPM_V9)
            p = self.run_hook({"tool_name": "Bash", "cwd": d, "tool_input": {"command": "pnpm install --prod"}})
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(json.loads(p.stdout)["hookSpecificOutput"]["permissionDecision"], "deny")
        _, _, body = self.requests[0]
        self.assertEqual(sorted((x["ecosystem"], x["name"], x["version"]) for x in body["packages"]), PNPM_V9_PROD)
        self.assertTrue(all(set(x) == {"ecosystem", "name", "version"} for x in body["packages"]))
        self.assertNotIn("secret-project", json.dumps(body))

    def test_poetry_lockfile_sends_only_package_identity(self):
        with tempfile.TemporaryDirectory(prefix="secret-project-") as d:
            with open(os.path.join(d, "poetry.lock"), "w") as f:
                f.write(POETRY_V2)
            p = self.run_hook({"tool_name": "Bash", "cwd": d, "tool_input": {"command": "poetry install"}})
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(json.loads(p.stdout)["hookSpecificOutput"]["permissionDecision"], "deny")
        _, _, body = self.requests[0]
        self.assertEqual([(x["ecosystem"], x["name"], x["version"]) for x in body["packages"]], POETRY_V2_ALL)
        self.assertTrue(all(set(x) == {"ecosystem", "name", "version"} for x in body["packages"]))
        self.assertNotIn("secret-project", json.dumps(body))

    def test_uv_lockfile_sends_only_package_identity(self):
        with tempfile.TemporaryDirectory(prefix="secret-project-") as d:
            with open(os.path.join(d, "uv.lock"), "w") as f:
                f.write(UV_LOCK)
            p = self.run_hook({"tool_name": "Bash", "cwd": d, "tool_input": {"command": "uv sync --locked"}})
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(json.loads(p.stdout)["hookSpecificOutput"]["permissionDecision"], "deny")
        _, _, body = self.requests[0]
        self.assertEqual([(x["ecosystem"], x["name"], x["version"]) for x in body["packages"]], UV_ALL)
        self.assertTrue(all(set(x) == {"ecosystem", "name", "version"} for x in body["packages"]))
        for private in ("secret-project", "mylib", "plain", "six", "member", "app"):
            self.assertNotIn(private, json.dumps(body))

    def test_pipenv_composer_bundle_send_only_registry_packages(self):
        cases = ((("Pipfile", "Pipfile.lock"), PIPFILE_LOCK, "pipenv sync", PIPFILE_PROD, ("locallib", "six")),
                 (("composer.json", "composer.lock"), COMPOSER_LOCK, "composer install --no-dev",
                  [("Packagist", "monolog/monolog", "3.5.0")], ("acme/lib",)),
                 (("Gemfile", "Gemfile.lock"), GEMFILE_LOCK, "bundle install --frozen", GEMS,
                  ("myapp", "acme_lib", "rack-test")))
        for (manifest, lockfile), text, command, want, private in cases:
            with self.subTest(command=command), tempfile.TemporaryDirectory(prefix="secret-project-") as d:
                for name, body in ((manifest, "{}" if manifest.endswith(".json") else ""), (lockfile, text)):
                    with open(os.path.join(d, name), "w") as f:
                        f.write(body)
                self.requests.clear()
                p = self.run_hook({"tool_name": "Bash", "cwd": d, "tool_input": {"command": command}},
                                  {"HOME": d})
                self.assertEqual(p.returncode, 0, p.stderr)
                self.assertEqual(json.loads(p.stdout)["hookSpecificOutput"]["permissionDecision"], "deny")
                _, _, body = self.requests[0]
                self.assertEqual([(x["ecosystem"], x["name"], x["version"]) for x in body["packages"]], want)
                for name in private + ("secret-project",):
                    self.assertNotIn(name, json.dumps(body))

    def test_versionless_install_says_it_is_checked_after(self):
        p = self.run_hook({"tool_name": "Bash", "tool_input": {"command": 'pip install "aiohttp<3.9.2"'}})
        context = json.loads(p.stdout)["hookSpecificOutput"]["additionalContext"]
        self.assertIn("aiohttp (PyPI): no exact version", context)
        self.assertIn("checked right after the install, at the version it got", context)
        self.assertEqual(self.requests, [])

    def test_after_install_sends_only_what_was_installed(self):
        with tempfile.TemporaryDirectory(prefix="secret-project-") as d:
            event = {"hook_event_name": "PostToolUse", "tool_name": "Bash", "cwd": d,
                     "tool_input": {"command": 'pip install "aiohttp<3.9.2"'},
                     "tool_response": {"stdout": "Collecting aiohttp<3.9.2\nSuccessfully installed aiohttp-3.9.1 yarl-1.25.1\n",
                                       "stderr": "", "interrupted": False, "isImage": False}}
            p = self.run_hook(event)
        self.assertEqual(p.returncode, 0, p.stderr)
        out = json.loads(p.stdout)
        self.assertEqual(out["decision"], "block")
        self.assertIn("aiohttp==3.9.1", out["reason"])
        _, _, body = self.requests[0]
        self.assertEqual(body["packages"], [{"ecosystem": "PyPI", "name": "aiohttp", "version": "3.9.1"},
                                            {"ecosystem": "PyPI", "name": "yarl", "version": "1.25.1"}])
        self.assertNotIn("secret-project", json.dumps(body))
        self.requests.clear()
        failed = {k: v for k, v in event.items() if k != "tool_response"}  # `pip install x && pytest` failed
        failed.update(hook_event_name="PostToolUseFailure", error="Exit code 1\nSuccessfully installed aiohttp-3.9.1\n")
        out = json.loads(self.run_hook(failed).stdout)
        self.assertNotIn("decision", out)
        self.assertEqual(out["hookSpecificOutput"]["hookEventName"], "PostToolUseFailure")
        self.assertIn("aiohttp==3.9.1", out["hookSpecificOutput"]["additionalContext"])
        self.requests.clear()
        event["tool_input"]["command"] = "cat install.log"  # the same text from another command is not read
        self.assertEqual(self.run_hook(event).stdout, "")
        self.assertEqual(self.requests, [])

    def test_update_sends_only_registry_packages(self):
        with tempfile.TemporaryDirectory(prefix="secret-project-") as d:
            for name, text in (("Gemfile", ""), ("Gemfile.lock", GEMFILE_LOCK), ("composer.json", "{}"),
                               ("composer.lock", COMPOSER_LOCK)):
                Path(d, name).write_text(text, encoding="utf-8")
            pre = self.run_hook({"tool_name": "Bash", "cwd": d, "tool_input": {"command": "bundle update && composer u"}})
            self.assertIn("checked right after it runs", json.loads(pre.stdout)["hookSpecificOutput"]["additionalContext"])
            self.assertEqual(self.requests, [])
            p = self.run_hook({"hook_event_name": "PostToolUse", "tool_name": "Bash", "cwd": d,
                               "tool_input": {"command": "bundle update && composer u"},
                               "tool_response": {"stdout": "Bundle updated!\n", "stderr": ""}})
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(json.loads(p.stdout)["decision"], "block")
        sent = [x for _, _, body in self.requests for x in body["packages"]]
        self.assertEqual(sent, [{"ecosystem": e, "name": n, "version": v} for e, n, v in GEMS + [
            ("Packagist", "monolog/monolog", "3.5.0"), ("Packagist", "phpunit/phpunit", "10.5.0")]])
        for own in ("myapp", "acme_lib", "acme/lib", "rack-test", "secret-project"):
            self.assertNotIn(own, json.dumps([b for _, _, b in self.requests]))

    def test_non_install_and_other_tools_make_no_request(self):
        for event in ({"tool_name": "Bash", "tool_input": {"command": "ls"}},
                      {"tool_name": "Write", "tool_input": {"file_path": "/x"}}, "not json"):
            with self.subTest(event=event):
                p = self.run_hook(event)
                self.assertEqual((p.returncode, p.stdout), (0, ""))
        self.assertEqual(self.requests, [])

    def test_unreachable_api_fails_open(self):
        self.server.shutdown()
        self.server.server_close()
        p = self.run_hook({"tool_name": "Bash", "tool_input": {"command": "npm i lodash@4.17.20"}})
        self.server = HTTPServer(("127.0.0.1", 0), BaseHTTPRequestHandler)  # for tearDown
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.assertEqual(p.returncode, 0)
        h = json.loads(p.stdout)["hookSpecificOutput"]
        self.assertNotIn("permissionDecision", h)
        self.assertIn("could not be reached", h["additionalContext"])


if __name__ == "__main__":
    unittest.main()
