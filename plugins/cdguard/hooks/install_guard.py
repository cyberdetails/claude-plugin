#!/usr/bin/env python3
"""cdguard, the CyberDetails install guard: Claude Code PreToolUse and PostToolUse hooks for Bash.

Before Claude runs a package install that names an exact version
(`npm install lodash@4.17.20`, `pip install requests==2.19.0`,
`go get example.com/mod@v1.2.3`, ...), the hook asks the public CyberDetails
API whether that version has a known vulnerability. Installs from a file are
read locally: `pip install -r <file>` (pinned lines), `npm install` /
`npm ci` without package arguments (package-lock.json or npm-shrinkwrap.json),
`pnpm install` (pnpm-lock.yaml), `yarn` / `yarn install` (yarn.lock),
`poetry install` / `poetry sync` (poetry.lock), `uv sync` (uv.lock),
`pipenv sync` / `pipenv install` (Pipfile.lock), `composer install`
(composer.lock), `bundle install` (Gemfile.lock), `bun install` (bun.lock) and
`uv pip sync` (requirements files).
Only ecosystem, package name and version leave the machine: never the command,
a path, file contents or the environment.

- Known-exploited vulnerability or known malicious package: the call is
  denied and Claude is told why and which version to use instead.
- High-urgency vulnerability: the user is asked to confirm.
- Anything else runs. Packages that were not checked (no exact version, a
  lockfile this hook does not read, an API that could not be reached) are
  listed for Claude, so a missing check never reads as a clean one.
- After an install without an exact version (PostToolUse, PostToolUseFailure),
  the version it got is read from the lockfile or the tool's output and
  checked; Claude is told to replace a blocked one at once. `composer update`
  and `bundle update` are checked the same way, over the lockfile they rewrote.

The hook fails open: a crash or a timeout lets the command run, as Claude Code
does for any hook that exits with a code other than 0 or 2. Standard library
only; nothing is written to disk.
"""
from __future__ import annotations

import ipaddress
import json
import math
import os
import re
import shlex
import stat
import sys
import time
import unicodedata
import urllib.error
import urllib.request
from typing import Dict, List, NamedTuple, Optional, Tuple
from urllib.parse import urlsplit

VERSION = "0.9.6"
KEY_ENV = "CLAUDE_PLUGIN_OPTION_API_KEY"
DEFAULT_API = "https://cyberdetails.org"
CONTACT = "contact@cyberdetails.org"  # free API keys are asked for by e-mail
QUERY_PATH = "/api/v1/sca/query"
TIMEOUT_SECONDS = 8
DEADLINE_SECONDS = 12            # hooks.json gives the hook 15 s; all requests together stay under it
BATCH = 500                      # the API's per-request maximum
MAX_PACKAGES = 1000              # per command, so two requests at most
MAX_FILE_BYTES = 4 * 1024 * 1024
MAX_RESPONSE_BYTES = 8 * 1024 * 1024

# Cheap pre-check: commands that cannot be an install never reach the parser.
INSTALL_HINT = re.compile(
    r"\b(npm|npx|pnpm|yarn|bun|bunx|pip[0-9.]*|pipenv|uv|uvx|poetry|pipx|go|cargo|gem|bundle|composer)\b")

SEPARATORS = {"&&", "||", ";", ";;", "|", "|&", "&", "(", ")", "{", "}"}
REDIRECTS = {">", ">>", "<", "<<", "<<<", ">&", "<&", "&>", "&>>", ">|"}
PREFIX_COMMANDS = {"sudo", "doas", "time", "nohup", "command", "exec", "nice", "env"}
PREFIX_FLAGS_WITH_VALUE = {"-u", "-g", "-n", "--user", "--group"}
ASSIGNMENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")

# Specs that point somewhere other than the registry are not packages to query.
NOT_A_REGISTRY_SPEC = re.compile(
    r"(://|^[./~]|^(git|git\+[a-z]+|file|link|workspace|portal|patch|npm|github|gitlab|bitbucket):"
    r"|\.(tgz|tar\.gz|tar\.bz2|zip|whl|gem|crate)$)", re.IGNORECASE)

NPM_NAME = re.compile(r"^(@[A-Za-z0-9][A-Za-z0-9._~-]*/)?[A-Za-z0-9][A-Za-z0-9._~-]*$")
NPM_EXACT = re.compile(r"^v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?)$")
PYPI_NAME = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?$")
PYPI_EXACT = re.compile(r"^[0-9][0-9A-Za-z.+!-]*$")
GO_MODULE = re.compile(r"^[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+(/[A-Za-z0-9._~-]+)*$")
GO_EXACT = re.compile(r"^v\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+incompatible)?$")
CRATE_NAME = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{0,63}$")
SEMVER_EXACT = re.compile(r"^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$")
GEM_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
GEM_EXACT = re.compile(r"^\d+(?:\.[0-9A-Za-z]+)+$")
COMPOSER_NAME = re.compile(r"^[a-z0-9]([_.-]?[a-z0-9]+)*/[a-z0-9](([_.]|-{1,2})?[a-z0-9]+)*$")
COMPOSER_EXACT = re.compile(r"^v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.]+)?)$")

# Lockfile readers: the same rules as cdgate's (internal/parse: parseRequirements, parseNpmLock,
# parseYarnLock, parsePnpmLock).
REQ_LINE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?\s*===?\s*([^\s;#]+)")
REQ_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*")
CHDIR = {"cd", "pushd", "popd"}
# Installs from a lockfile this hook does not read: reported, never silent.
BUN_LOCATION_FLAGS = {"--cwd", "-g", "--global", "-F", "--filter"}

# yarn.lock entry header (cdgate devgraph.go yarnPattern / yarnAlias). Go's \s is [\t\n\f\r ].
YARN_PATTERN = re.compile(r'^[\t\n\f\r ]?\\?"?([^\t\n\f\r ]+?)@(?:([^\t\n\f\r ]+?):)?(.+?)\\?"?:?$')
YARN_ALIAS = re.compile(r"^npm:((?:@[^/]+/)?[^@]+)@(.+)$")
# pnpm v9 and later record dev/prod per importer and the graph under `snapshots:`.
PNPM_V9 = re.compile(r"^lockfileVersion:[\t\n\f\r ]*['\"]?(9|[1-9][0-9])\.", re.MULTILINE)
PNPM_LOCKFILE = re.compile(r"^lockfileVersion:", re.MULTILINE)
YARN_LOCKFILE = re.compile(r"^(# yarn lockfile v1|__metadata:)[\t\r ]*$", re.MULTILINE)
# pnpm and yarn take global flags before the subcommand (`pnpm -C dir install`).
LEADING_VALUE_FLAGS = {"-C", "--dir", "--filter", "-F", "--filter-prod", "--cwd"}
# Go's unicode.IsSpace (strings.TrimSpace); Python's str.strip() also removes U+001C-U+001F.
GO_SPACE = "\t\n\v\f\r \x85\xa0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a" \
           "\u2028\u2029\u202f\u205f\u3000"
TOML_BARE_KEY = re.compile(r"[A-Za-z0-9_-]+")
TOML_ESCAPES = {"b": "\b", "t": "\t", "n": "\n", "f": "\f", "r": "\r", '"': '"', "\\": "\\"}
TOML_MAX_DEPTH = 64
# poetry (cleo) options: long names may be shortened to any unambiguous prefix (`--dir`), short
# ones bundled and given a value in the same token (`-nC/path`). Measured with poetry 2.1.3.
POETRY_LONG_OPTIONS = {"with", "sync", "no-root", "no-directory", "dry-run", "extras", "all-extras",
                       "all-groups", "compile", "help", "quiet", "version", "ansi", "no-ansi",
                       "no-interaction", "no-plugins", "no-cache", "verbose"}
POETRY_LOCATION = ("directory", "project")
POETRY_PART = ("without", "only", "only-root", "no-dev")  # no-dev: poetry 1.x
TOML_INT = re.compile(r"[+-]?(?:0|[1-9](?:_?[0-9])*)")
# uv (clap): no abbreviations; global options may stand before the subcommand. Measured with uv 0.9.9.
UV_SUBCOMMANDS = {"run", "init", "add", "remove", "version", "sync", "lock", "export", "tree", "format", "tool",
                  "python", "pip", "venv", "build", "publish", "cache", "self", "auth", "help"}
UV_LOCATION_FLAGS = {"--directory", "--project"}
UV_LOCATION_ENV = {"UV_PROJECT", "UV_WORKING_DIRECTORY"}
UV_PART_FLAGS = {"--no-dev", "--only-dev", "--no-group", "--no-default-groups", "--only-group", "--package",
                 "--no-install-package", "--no-extra"}
UV_PART_ENV = {"UV_NO_DEV", "UV_NO_GROUP", "UV_NO_DEFAULT_GROUPS"}
UV_SHORT_VALUE = "pifCP"  # short options of `uv sync` that take a value (-P is --upgrade-package)
# The only environment variables read for these tools' decisions, each by its literal name (so a
# reader can see which): the rest of the environment is never looked at (COMPOSER_AUTH,
# UV_PUBLISH_TOKEN, BUNDLE_<HOST> hold credentials).
def environ_settings() -> Dict[str, Optional[str]]:
    return {
        "UV_PROJECT": os.environ.get("UV_PROJECT"),
        "UV_WORKING_DIRECTORY": os.environ.get("UV_WORKING_DIRECTORY"),
        "UV_NO_DEV": os.environ.get("UV_NO_DEV"),
        "UV_NO_GROUP": os.environ.get("UV_NO_GROUP"),
        "UV_NO_DEFAULT_GROUPS": os.environ.get("UV_NO_DEFAULT_GROUPS"),
        "UV_LOCKED": os.environ.get("UV_LOCKED"),
        "UV_FROZEN": os.environ.get("UV_FROZEN"),
        "PIPENV_PIPFILE": os.environ.get("PIPENV_PIPFILE"),
        "PIPENV_SKIP_LOCK": os.environ.get("PIPENV_SKIP_LOCK"),
        "PIPENV_CATEGORIES": os.environ.get("PIPENV_CATEGORIES"),
        "PIPENV_DEV": os.environ.get("PIPENV_DEV"),
        "PIPENV_DEPLOY": os.environ.get("PIPENV_DEPLOY"),
        "PIPENV_IGNORE_PIPFILE": os.environ.get("PIPENV_IGNORE_PIPFILE"),
        "COMPOSER": os.environ.get("COMPOSER"),
        "COMPOSER_NO_DEV": os.environ.get("COMPOSER_NO_DEV"),
        "BUNDLE_GEMFILE": os.environ.get("BUNDLE_GEMFILE"),
        "BUNDLE_APP_CONFIG": os.environ.get("BUNDLE_APP_CONFIG"),
        "BUNDLE_WITHOUT": os.environ.get("BUNDLE_WITHOUT"),
        "BUNDLE_FROZEN": os.environ.get("BUNDLE_FROZEN"),
        "BUNDLE_DEPLOYMENT": os.environ.get("BUNDLE_DEPLOYMENT"),
        "GOFLAGS": os.environ.get("GOFLAGS"),
    }


ENV_NAMES = frozenset(environ_settings())
# The bundler settings read from .bundle/config; its other lines (gem server credentials) are dropped.
BUNDLE_CONFIG_LINE = re.compile(r"^BUNDLE_(?:GEMFILE|FROZEN|DEPLOYMENT):.*$", re.MULTILINE)
# pipenv (click, measured with 2024.4.1): no abbreviations; unknown flags become package names.
PIPENV_VALUE_FLAGS = {"-e", "--editable", "-r", "--requirements", "-i", "--index", "--categories",
                      "--extra-pip-args", "--python", "--pypi-mirror"}
# composer (Symfony console, measured with 2.x): a command may be shortened (`ins`, `inst`), options
# may not; `-d/path` and `--working-dir=path` name another project.
COMPOSER_GLOBAL_VALUE = {"-d", "--working-dir"}
# bundler (Thor, measured with Ruby 3.3): `bundle` alone installs; a command may be shortened.
BUNDLE_NOT_INSTALL = {"-v", "--version", "-V", "--verbose-version", "-h", "--help"}
GEM_SPEC = re.compile(r"^    ([A-Za-z0-9_.\-]+) \(([^)\t\n\f\r ]+)\)\Z")
GEM_PLATFORMS = ("-x86", "-arm", "-aarch64", "-java", "-universal", "-mingw", "-darwin", "-linux")

# Server text that is echoed back to Claude or the user.
CVE_ID = re.compile(r"^CVE-\d{4}-\d{4,}$")
ADVISORY_ID = re.compile(r"^[A-Z][A-Z0-9]{1,15}-[A-Za-z0-9._-]{1,48}$")  # GHSA-, PYSEC-, GO-, MAL-, ...
CVE_PAGE = re.compile(r"^/cve/CVE-\d{4}-\d{4,}$")

NPM_VALUE_FLAGS = {"--prefix", "--registry", "--tag", "-w", "--workspace", "--filter", "-C", "--dir",
                   "--cache", "--userconfig", "--omit", "--include", "--install-strategy",
                   "-F", "--filter-prod", "--cwd"}
PIP_VALUE_FLAGS = {"-r", "--requirement", "-c", "--constraint", "-e", "--editable", "-i", "--index-url",
                   "--extra-index-url", "-f", "--find-links", "-t", "--target", "--prefix", "--root",
                   "--trusted-host", "--platform", "--python-version", "--implementation", "--abi",
                   "--src", "--upgrade-strategy", "--progress-bar", "--log", "--cache-dir", "--proxy",
                   "--retries", "--timeout", "--exists-action", "--global-option", "--config-settings",
                   "-C", "--python", "-p", "--group", "--extra", "--only-binary", "--no-binary",
                   "--index", "--default-index", "--optional", "--dev-group", "--package"}
CARGO_VALUE_FLAGS = {"--version", "--vers", "--git", "--branch", "--tag", "--rev", "--path", "--registry",
                     "--index", "--features", "-F", "-p", "--package", "--root", "--target", "--rename",
                     "--manifest-path"}
GEM_VALUE_FLAGS = {"-v", "--version", "-i", "--install-dir", "-s", "--source", "-n", "--bindir",
                   "--platform"}
COMPOSER_VALUE_FLAGS = {"-d", "--working-dir"}
# Running a package (npx, pnpm dlx, bunx, uvx, pipx run) downloads it like an install.
NPX_SPEC_FLAGS = {"-p", "--package"}
NPX_VALUE_FLAGS = {"-c", "--call", "--cache", "--registry", "--prefix", "-w", "--workspace"}
UVX_SPEC_FLAGS = {"--from", "--spec"}
UVX_VALUE_FLAGS = {"--with", "-w", "--python", "-p", "--index", "--index-url", "--extra-index-url",
                   "--default-index", "--pip-args", "--with-requirements"}
# Options that take a value, from `uv pip sync --help` and `uv run --help` (uv 0.9.9, 2026-12-13).
UV_PIP_SYNC_VALUE = {"--allow-insecure-host", "--build-constraints", "--cache-dir", "--color", "--config-file",
                     "--config-setting", "--config-settings-package", "--constraints", "--default-index",
                     "--directory", "--exclude-newer", "--exclude-newer-package", "--extra", "--extra-index-url",
                     "--find-links", "--group", "--index", "--index-strategy", "--index-url", "--keyring-provider",
                     "--link-mode", "--no-binary", "--only-binary", "--prefix", "--project", "--python",
                     "--python-platform", "--python-version", "--refresh-package", "--reinstall-package",
                     "--target", "--torch-backend", "-C", "-b", "-c", "-f", "-i", "-p"}
UV_RUN_VALUE = {"--allow-insecure-host", "--cache-dir", "--color", "--config-file", "--config-setting",
                "--config-settings-package", "--default-index", "--directory", "--env-file", "--exclude-newer",
                "--exclude-newer-package", "--extra", "--extra-index-url", "--find-links", "--fork-strategy",
                "--group", "--index", "--index-strategy", "--index-url", "--keyring-provider", "--link-mode",
                "--no-binary-package", "--no-build-isolation-package", "--no-build-package", "--no-extra",
                "--no-group", "--only-group", "--package", "--prerelease", "--project", "--python",
                "--python-platform", "--refresh-package", "--reinstall-package", "--resolution",
                "--upgrade-package", "--with", "--with-editable", "--with-requirements"}
UV_RUN_SHORT_VALUE = "CPfipw"
UPDATE_NOTE = "versions are chosen by the update; checked right after it runs"

Package = Tuple[str, str, str]   # (ecosystem, name, version), ecosystem as the API names it
Unchecked = Tuple[str, str, str]  # (ecosystem, name or file, reason)


# ---------------------------------------------------------------- command parsing

def simple_commands(command: str) -> Optional[List[List[str]]]:
    """Split a shell command line into simple commands (token lists).

    None when the line cannot be tokenised (unbalanced quotes): the caller
    then checks nothing, which is reported, never treated as clean.
    """
    out: List[List[str]] = []
    for line in command.replace("\\\n", " ").splitlines():
        lex = shlex.shlex(line, posix=True, punctuation_chars=True)
        lex.whitespace_split = True
        try:
            tokens = list(lex)
        except ValueError:
            return None
        current: List[str] = []
        skip_next = False
        for i, tok in enumerate(tokens):
            if skip_next:
                skip_next = False
                continue
            if tok in SEPARATORS:
                if current:
                    out.append(current)
                current = []
            elif tok in REDIRECTS:
                skip_next = True  # the redirect target
                if current and current[-1].isdigit():
                    current.pop()  # `2>`: the file descriptor
            else:
                current.append(tok)
        if current:
            out.append(current)
    return out


def strip_prefixes(tokens: List[str]) -> List[str]:
    """`sudo -u x env A=1 time npm install ...` -> `npm install ...`."""
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if ASSIGNMENT.match(tok):
            i += 1
        elif tok in PREFIX_COMMANDS:
            i += 1
            while i < len(tokens) and tokens[i].startswith("-"):
                i += 2 if tokens[i] in PREFIX_FLAGS_WITH_VALUE else 1
        else:
            break
    return tokens[i:]


def positional(args: List[str], value_flags: set) -> List[Tuple[str, Optional[str]]]:
    """Arguments that are not flags, each with the flag value that preceded it
    when that flag takes a value (`-r file` -> ("file", "-r"))."""
    out: List[Tuple[str, Optional[str]]] = []
    i = 0
    while i < len(args):
        a = args[i]
        if a == "--":
            out.extend((x, None) for x in args[i + 1:])
            break
        if a.startswith("-"):
            if "=" not in a and a in value_flags and i + 1 < len(args):
                out.append((args[i + 1], a))
                i += 2
                continue
            i += 1
            continue
        out.append((a, None))
        i += 1
    return out


def npm_specs(args: List[str], found: List[Package], skipped: List[Unchecked]) -> None:
    for spec, flag in positional(args, NPM_VALUE_FLAGS):
        if flag is not None or NOT_A_REGISTRY_SPEC.search(spec):
            continue
        at = spec.rfind("@")
        name, version = (spec[:at], spec[at + 1:]) if at > 0 else (spec, "")
        if not NPM_NAME.match(name) or len(name) > 214:
            continue
        m = NPM_EXACT.match(version)
        if m:
            found.append(("npm", name, m.group(1)))
        else:
            skipped.append(("npm", name, "no exact version"))


def pypi_specs(args: List[str], found: List[Package], skipped: List[Unchecked],
               req_files: Optional[List[str]] = None) -> None:
    for spec, flag in positional(args, PIP_VALUE_FLAGS):
        if flag in ("-r", "--requirement") and req_files is not None:
            req_files.append(spec)
            continue
        if flag in ("-r", "--requirement", "-c", "--constraint"):
            skipped.append(("PyPI", spec, "requirements file not read" if flag in ("-r", "--requirement")
                            else "constraints file not read"))
            continue
        if flag is not None or NOT_A_REGISTRY_SPEC.search(spec) or "/" in spec:
            continue
        name, sep, version = spec.partition("==")
        name = re.sub(r"\[[^\]]*\]$", "", name.strip())
        version = version.strip()
        if not PYPI_NAME.match(name):
            # `name>=1`, `name~=1`: a range, not a name.
            base = re.split(r"[<>=!~;@ ]", name, 1)[0]
            if PYPI_NAME.match(base):
                skipped.append(("PyPI", base, "no exact version"))
            continue
        if sep and version.startswith("="):
            version = version[1:]  # `===` arbitrary equality
        if sep and PYPI_EXACT.match(version) and "*" not in version:
            found.append(("PyPI", name, version))
        else:
            skipped.append(("PyPI", name, "no exact version"))


def go_specs(args: List[str], found: List[Package], skipped: List[Unchecked]) -> None:
    for spec, flag in positional(args, {"-modfile", "-C"}):
        if flag is not None:
            continue
        name, _, version = spec.partition("@")
        if not GO_MODULE.match(name):
            continue
        if GO_EXACT.match(version):
            found.append(("Go", name, version))
        else:
            skipped.append(("Go", name, "no exact version"))


def cargo_specs(sub: str, args: List[str], found: List[Package], skipped: List[Unchecked]) -> None:
    pairs = positional(args, CARGO_VALUE_FLAGS)
    if sub == "install":
        version = next((v for v, f in pairs if f in ("--version", "--vers")), None)
        for name, flag in pairs:
            if flag is None and CRATE_NAME.match(name):
                if version and SEMVER_EXACT.match(version):
                    found.append(("crates.io", name, version))
                else:
                    skipped.append(("crates.io", name, "no exact version"))
        return
    for spec, flag in pairs:  # cargo add: only `name@=X.Y.Z` is exact; `name@X.Y.Z` is ^X.Y.Z
        if flag is not None:
            continue
        name, _, req = spec.partition("@")
        if not CRATE_NAME.match(name):
            continue
        if req.startswith("=") and SEMVER_EXACT.match(req[1:]):
            found.append(("crates.io", name, req[1:]))
        else:
            skipped.append(("crates.io", name, "no exact version"))


def gem_specs(args: List[str], found: List[Package], skipped: List[Unchecked]) -> None:
    pairs = positional(args, GEM_VALUE_FLAGS)
    version = next((v for v, f in pairs if f in ("-v", "--version")), None)
    for spec, flag in pairs:
        if flag is not None or NOT_A_REGISTRY_SPEC.search(spec):
            continue
        name, _, inline = spec.partition(":")
        if not GEM_NAME.match(name):
            continue
        v = inline or version
        if v and GEM_EXACT.match(v):
            found.append(("RubyGems", name, v))
        else:
            skipped.append(("RubyGems", name, "no exact version"))


def composer_specs(args: List[str], found: List[Package], skipped: List[Unchecked]) -> None:
    pairs = [s for s, f in positional(args, COMPOSER_VALUE_FLAGS) if f is None]
    i = 0
    while i < len(pairs):
        spec = pairs[i]
        name, _, version = spec.partition(":")
        if "=" in name:  # `vendor/pkg=1.2.3`
            name, _, version = name.partition("=")
        name = name.lower()
        if not COMPOSER_NAME.match(name):
            i += 1
            continue
        if not version and i + 1 < len(pairs) and "/" not in pairs[i + 1]:
            version = pairs[i + 1]  # `composer require vendor/pkg 1.2.3`
            i += 1
        m = COMPOSER_EXACT.match(version)
        if m:
            found.append(("Packagist", name, m.group(1)))
        else:
            skipped.append(("Packagist", name, "no exact version"))
        i += 1


def run_specs(args: List[str], spec_flags: set, value_flags: set) -> List[str]:
    """The package(s) a run command fetches: every --package / --from value, or,
    without one, the first positional (later positionals are the program's own
    arguments: `npx -p typescript@5.0.4 tsc --version` runs `tsc`)."""
    flagged: List[str] = []
    first: Optional[str] = None
    i = 0
    while i < len(args):
        a = args[i]
        if a == "--":
            if first is None and i + 1 < len(args):
                first = args[i + 1]
            break
        if a.startswith("-"):
            k, eq, v = a.partition("=")
            if k in spec_flags:
                if eq:
                    flagged.append(v)
                elif i + 1 < len(args):
                    flagged.append(args[i + 1])
                    i += 1
            elif k in value_flags and not eq:
                i += 1
            i += 1
            continue
        if first is None:
            first = a
        break
    return flagged or ([first] if first else [])


def uv_run_with(args: List[str]) -> Tuple[List[str], List[str], List[str]]:
    """(--with packages, --with-requirements files, --with-editable paths) of `uv run`, read up
    to the command it runs (what follows is the command's own). Values are comma-separated and
    `-w=x`, `-wx`, `--with=x` all work (measured, uv 0.9.9)."""
    out: Dict[str, List[str]] = {"--with": [], "--with-requirements": [], "--with-editable": []}
    i = 0
    while i < len(args):
        a = args[i]
        if a == "--" or a == "-" or not a.startswith("-"):
            break
        key, value = None, ""
        if a.startswith("--"):
            k, eq, v = a.partition("=")
            if k in UV_RUN_VALUE:
                key, value = k, v
                if not eq:
                    value = args[i + 1] if i + 1 < len(args) else ""
                    i += 1
        else:
            for j, c in enumerate(a[1:], 1):
                if c in UV_RUN_SHORT_VALUE:
                    key, value = ("--with" if c == "w" else c), a[j + 1:]
                    if value.startswith("="):
                        value = value[1:]
                    elif not value:
                        value = args[i + 1] if i + 1 < len(args) else ""
                        i += 1
                    break
        if key in out:
            out[key].extend(x for x in value.split(",") if x)
        i += 1
    return out["--with"], out["--with-requirements"], out["--with-editable"]


def uvx_to_pip(spec: str) -> str:
    """uvx takes `ruff@0.4.4` as well as `ruff==0.4.4`."""
    if "==" not in spec and "@" in spec and "://" not in spec:
        name, _, version = spec.partition("@")
        return f"{name}=={version}"
    return spec


# ---------------------------------------------------------------- lockfiles

def clean(value: object, limit: int) -> Optional[str]:
    """cdgate's clean(): trimmed (Go's strings.TrimSpace), non-empty, at most `limit` UTF-8
    bytes, no character below U+0020 and no U+007F."""
    if not isinstance(value, str):
        return None
    value = value.strip(GO_SPACE)
    if not value or len(value.encode("utf-8", "surrogatepass")) > limit or \
            any(c < " " or c == "\x7f" for c in value):
        return None
    return value


def read_local(base: str, name: str) -> Tuple[Optional[str], str]:
    """(text, "") or (None, reason). Read here only; never sent anywhere."""
    data, why = read_local_bytes(base, name)
    if data is None:
        return None, why
    try:
        return data.decode("utf-8-sig"), ""
    except UnicodeDecodeError:
        return None, "not UTF-8, not read"


def read_local_bytes(base: str, name: str) -> Tuple[Optional[bytes], str]:
    """(bytes, "") or (None, reason), as read_local without decoding."""
    path = name if os.path.isabs(name) else os.path.join(base, name)
    try:
        with open(path, "rb") as f:
            st = os.fstat(f.fileno())
            if not stat.S_ISREG(st.st_mode):
                return None, "not a regular file, not read"
            if st.st_size > MAX_FILE_BYTES:
                return None, f"larger than {MAX_FILE_BYTES >> 20} MiB, not read"
            data = f.read(MAX_FILE_BYTES + 1)
    except FileNotFoundError:
        return None, "file not found, not read"
    except IsADirectoryError:
        return None, "not a regular file, not read"
    except OSError:
        return None, "could not be read"
    return data, ""


def requirements_packages(text: str) -> Tuple[List[Package], int, List[str]]:
    """(pinned packages, lines without an exact version, nested -r files)."""
    out: List[Package] = []
    unpinned = 0
    nested: List[str] = []
    for raw in text.splitlines():
        line = raw.strip()
        i = line.find(" #")
        if i >= 0:
            line = line[:i].strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("-"):
            m = re.match(r"^(-r|--requirement)(?:\s+|=)(\S+)", line)
            if m:
                nested.append(m.group(2))
            continue  # -c, -e, -i, --hash continuation lines
        m = REQ_LINE.match(line)
        if m is None:
            if REQ_NAME.match(line):
                unpinned += 1
            continue
        name, version = clean(m.group(1), 214), clean(m.group(3), 100)
        if name and version:
            out.append(("PyPI", name, version))
    return out, unpinned, nested


def npm_lock_packages(text: str, include_dev: bool) -> Optional[List[Package]]:
    """package-lock.json / npm-shrinkwrap.json v1-v3 -> packages; None if it is not a lockfile."""
    try:
        lock = json.loads(text)
    except ValueError:
        return None
    if not isinstance(lock, dict):
        return None
    out: List[Package] = []
    entries = lock.get("packages")
    if isinstance(entries, dict) and entries:  # v2, v3
        for key in sorted(entries):
            e = entries[key]
            i = key.rfind("node_modules/")
            if key == "" or i < 0 or not isinstance(e, dict) or e.get("link") is True:
                continue  # the project itself, or a workspace link
            if (e.get("dev") is True or e.get("devOptional") is True) and not include_dev:
                continue
            name, version = clean(key[i + len("node_modules/"):], 214), clean(e.get("version"), 100)
            if name and version:
                out.append(("npm", name, version))
        return out

    def walk(deps: object, depth: int) -> None:  # v1: nested "dependencies"
        if not isinstance(deps, dict) or depth > 64:
            return
        for name in sorted(deps):
            e = deps[name]
            if not isinstance(e, dict) or ((e.get("dev") is True or e.get("devOptional") is True)
                                           and not include_dev):
                continue
            version = e.get("version")
            if isinstance(version, str) and not version.startswith(("file:", "link:")):
                n, v = clean(name, 214), clean(version, 100)
                if n and v:
                    out.append(("npm", n, v))
            walk(e.get("dependencies"), depth + 1)

    if not isinstance(lock.get("dependencies"), dict):
        return None
    walk(lock["dependencies"], 0)
    return out


def go_lines(text: str) -> List[str]:
    """Lines as Go's bufio.Scanner splits them: on \\n, one trailing \\r dropped."""
    return [line[:-1] if line.endswith("\r") else line for line in text.split("\n")]


def yarn_lock_packages(text: str) -> Optional[List[Package]]:
    """yarn.lock v1 and berry -> every registry package, dev included; None if it is not a yarn.lock.

    cdgate's readYarnEntries: blocks with a protocol other than npm (workspace,
    patch, file, link, git, ...) are skipped, an npm alias reports the real package.
    """
    if not YARN_LOCKFILE.search(text):
        return None
    out: List[Package] = []
    current: Optional[List[str]] = None  # [name, version]
    entries: List[List[str]] = []
    skip = False
    for raw in go_lines(text):
        if raw == "" or raw[0] == "#":
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        line = raw.strip()
        line = line[1:] if line.startswith('"') else line
        if indent == 0:
            current, skip = None, False
            if line.startswith("__metadata"):
                skip = True
                continue
            m = YARN_PATTERN.match(line.split(", ")[0])
            if m is None or (m.group(2) or "") not in ("", "npm"):
                skip = True
                continue
            name = m.group(1)
            alias = YARN_ALIAS.match("npm:" + m.group(3))
            if m.group(2) == "npm" and alias:
                name = alias.group(1)
            current = [name, ""]
            entries.append(current)
            continue
        if current is not None and not skip and indent == 2 and line.startswith("version"):
            fields = line.replace(":", " ").replace('"', " ").split()
            if len(fields) >= 2:
                current[1] = fields[1]
    for name, version in entries:
        n, v = clean(name, 214), clean(version, 100)
        if n and v:
            out.append(("npm", n, v))
    return out


def pnpm_key(key: str) -> Tuple[str, str]:
    """cdgate's pnpmKey: a `packages:`/`snapshots:` key -> (name, version), ("", "") if not a registry version.
    v5 `/lodash/4.17.21`, v6 `/lodash@4.17.21(peer@1)`, v9 `lodash@4.17.21`."""
    key = key.strip()
    key = (key[:-1] if key.endswith(":") else key).strip("'\"")
    key = key[1:] if key.startswith("/") else key
    if key.startswith("@"):
        i = key.find("/")
        if i < 0:
            return "", ""
        j = next((n for n, c in enumerate(key[i + 1:]) if c in "@/"), -1)
        if j < 0:
            return "", ""
        name, rest = key[:i + 1 + j], key[i + 1 + j:]
    else:
        j = next((n for n, c in enumerate(key) if c in "@/"), -1)
        if j <= 0:
            return "", ""
        name, rest = key[:j], key[j:]
    version = rest[1:]
    cut = next((n for n, c in enumerate(version) if c in "(_"), -1)
    if cut > 0:
        version = version[:cut]
    if not version or ":" in version or "/" in version:
        return "", ""  # tarball / git / link dependency, not a registry version
    return name, version


class YNode:
    """cdgate's ynode: a minimal block-YAML mapping; nothing is ever evaluated."""
    __slots__ = ("val", "kids", "keys")

    def __init__(self, val: str = "") -> None:
        self.val = val
        self.kids: Dict[str, "YNode"] = {}
        self.keys: List[str] = []

    def get(self, key: str) -> Optional["YNode"]:
        return self.kids.get(key)


def yaml_unquote(s: str) -> str:
    s = s.strip()
    if len(s) >= 2 and s[0] in "'\"" and s[-1] == s[0]:
        return s[1:-1]
    return s


def yaml_key(t: str) -> Optional[Tuple[str, str]]:
    if not t:
        return None
    if t[0] in "'\"":
        end = t.find(t[0], 1)
        if end < 0 or not t[end + 1:].startswith(":"):
            return None
        return t[1:end], t[end + 2:].strip()
    if t.endswith(":"):
        return t[:-1], ""
    i = t.find(": ")
    if i > 0:
        return t[:i], t[i + 2:].strip()
    return None


def read_yaml_map(text: str) -> Optional[YNode]:
    """cdgate's readYAMLMap; None if nested deeper than 64."""
    root = YNode()
    stack: List[Tuple[int, YNode]] = [(-1, root)]
    for line in go_lines(text):
        t = line.strip()
        if not t or t.startswith("#") or t == "---" or t.startswith("- ") or t == "-":
            continue
        indent = len(line) - len(line.lstrip(" "))
        kv = yaml_key(t)
        if kv is None:
            continue
        key, rest = kv
        while len(stack) > 1 and stack[-1][0] >= indent:
            stack.pop()
        parent = stack[-1][1]
        node = YNode(yaml_unquote(rest))
        if key not in parent.kids:
            parent.keys.append(key)
        parent.kids[key] = node
        if rest == "":
            stack.append((indent, node))
        if len(stack) > 64:
            return None
    return root


def trim_peers(version: str) -> str:
    i = version.find("(")
    return version[:i] if i > 0 else version


def pnpm_v9_packages(doc: YNode, include_dev: bool) -> List[Package]:
    """cdgate's parsePnpmV9 (Trivy parseV9): roots from `importers:`, the graph from
    `snapshots:`; a package not reachable from a production root is dev."""
    direct_prod, direct_dev = set(), set()
    importers = doc.get("importers")
    for ik in importers.keys if importers else []:
        im = importers.kids[ik]
        for section, target in (("devDependencies", direct_dev), ("dependencies", direct_prod)):
            deps = im.get(section)
            for name in deps.keys if deps else []:
                version = deps.kids[name].val
                vn = deps.kids[name].get("version")
                if vn is not None:
                    version = vn.val
                target.add(name + "@" + trim_peers(version))
    pkgs, snaps = doc.get("packages"), doc.get("snapshots")
    if snaps is None:
        return []
    nodes: Dict[str, dict] = {}
    for sk in snaps.keys:
        name, version = pnpm_key(sk)
        if not name:
            continue
        ident = name + "@" + version
        sn = snaps.kids[sk]
        deps: List[str] = []
        for section in ("optionalDependencies", "dependencies"):
            d = sn.get(section)
            for dn in d.keys if d else []:
                dv = d.kids[dn].val
                if pkgs is not None and pkgs.get(dn + "@" + trim_peers(dv)) is None:
                    continue  # not installed (Trivy checks the packages section)
                deps.append(dn + "@" + dv)
        nodes[sk] = {"name": name, "version": version, "deps": deps, "dev": ident not in direct_prod}
    keys = sorted(nodes)
    visited = set()
    for k in keys:  # everything reachable from a production node is production
        if nodes[k]["dev"]:
            continue
        todo = [k]
        while todo:
            cur = todo.pop()
            if cur in visited or cur not in nodes:
                continue
            visited.add(cur)
            nodes[cur]["dev"] = False
            todo.extend(nodes[cur]["deps"])
    out: List[Package] = []
    for k in keys:
        n = nodes[k]
        if n["dev"] and not include_dev:
            continue
        name, version = clean(n["name"], 214), clean(n["version"], 100)
        if name and version:
            out.append(("npm", name, version))
    return out


def pnpm_lock_packages(text: str, include_dev: bool) -> Optional[List[Package]]:
    """pnpm-lock.yaml v5, v6, v9 -> packages; None if it is not a pnpm lockfile or cannot be read."""
    if not PNPM_LOCKFILE.search(text):
        return None
    if PNPM_V9.search(text):
        doc = read_yaml_map(text)
        return None if doc is None else pnpm_v9_packages(doc, include_dev)
    out: List[Package] = []
    in_packages = False
    current: Optional[Package] = None
    dev = False
    for line in go_lines(text):  # v5, v6: keys under `packages:`, `dev: true` per package
        if line == "":
            continue
        if line[0] != " " or (line.startswith("  ") and not line.startswith("   ")
                                and in_packages and line.strip().endswith(":")):
            if current is not None and (not dev or include_dev):
                out.append(current)
            current, dev = None, False
            if line[0] != " ":
                in_packages = line.strip() == "packages:"
                continue
            name, version = pnpm_key(line)
            n, v = clean(name, 214), clean(version, 100)
            current = ("npm", n, v) if n and v else None
            continue
        if in_packages and current is not None and line.strip() == "dev: true":
            dev = True
    if current is not None and (not dev or include_dev):
        out.append(current)
    return out


class TomlError(ValueError):
    pass


class TomlReader:
    """The part of TOML 1.0 that poetry and uv write: tables, arrays of tables, single-line
    strings, decimal integers, booleans, arrays and inline tables, with TOML's rules on
    redefinition. Anything else (floats, dates, other integer bases, multi-line strings, dotted
    keys) raises TomlError: the file is then reported as not read. Used only where tomllib is
    missing (Python 3.9, 3.10)."""

    def __init__(self, text: str) -> None:
        self.s, self.i = text, 0
        self.root: dict = {}
        self.explicit: set = set()  # ids of tables opened by a header
        self.frozen: set = set()    # ids of arrays and inline tables written as values
        self.aot: set = set()       # ids of arrays made by [[header]]
        self.keep: list = []        # keeps every object alive so ids stay unique

    def fail(self) -> None:
        raise TomlError(self.i)

    def peek(self) -> str:
        return self.s[self.i] if self.i < len(self.s) else ""

    def ws(self) -> None:
        while self.peek() in (" ", "\t") and self.peek():
            self.i += 1

    def comment_eol(self) -> None:
        """Optional comment, then a newline or the end of the file."""
        self.ws()
        if self.peek() == "#":
            self.i += 1
            while self.i < len(self.s) and self.s[self.i] != "\n":
                c = self.s[self.i]
                if c == "\r" and self.s.startswith("\r\n", self.i):
                    break
                if (c < " " and c != "\t") or c == "\x7f":
                    self.fail()
                self.i += 1
        if self.s.startswith("\r\n", self.i):
            self.i += 2
        elif self.peek() == "\n":
            self.i += 1
        elif self.i < len(self.s):
            self.fail()

    def ws_newlines(self) -> None:
        while True:
            self.ws()
            if self.peek() in ("#", "\n", "\r") and self.peek():
                self.comment_eol()
            else:
                return

    def document(self) -> dict:
        table = self.root
        while True:
            self.ws()
            c = self.peek()
            if c == "":
                return self.root
            if c == "[":
                table = self.header()
            elif c not in ("#", "\n", "\r"):
                self.keyval(table)
            self.comment_eol()

    def new(self, obj, *marks: set):
        self.keep.append(obj)
        for m in marks:
            m.add(id(obj))
        return obj

    def header(self) -> dict:
        aot = self.s.startswith("[[", self.i)
        self.i += 2 if aot else 1
        self.ws()
        keys = [self.key()]
        self.ws()
        while self.peek() == ".":
            self.i += 1
            self.ws()
            keys.append(self.key())
            self.ws()
        close = "]]" if aot else "]"
        if not self.s.startswith(close, self.i):
            self.fail()
        self.i += len(close)
        t = self.root
        for k in keys[:-1]:
            v = t.get(k)
            if k not in t:
                t[k] = v = self.new({})
            elif isinstance(v, list) and id(v) in self.aot:
                v = v[-1]
            elif not isinstance(v, dict) or id(v) in self.frozen:
                self.fail()
            t = v
        last = keys[-1]
        if aot:
            if last not in t:
                t[last] = self.new([], self.aot)
            elif not (isinstance(t[last], list) and id(t[last]) in self.aot):
                self.fail()
            table = self.new({}, self.explicit)
            t[last].append(table)
            return table
        if last not in t:
            t[last] = self.new({})
        table = t[last]
        if not isinstance(table, dict) or id(table) in self.explicit or id(table) in self.frozen:
            self.fail()
        self.explicit.add(id(table))
        return table

    def keyval(self, table: dict) -> None:
        k = self.key()
        self.ws()
        if self.peek() != "=" or k in table:  # a dotted key also stops here
            self.fail()
        self.i += 1
        self.ws()
        table[k] = self.value(0)

    def key(self) -> str:
        c = self.peek()
        if c == '"':
            return self.basic_string()
        if c == "'":
            return self.literal_string()
        m = TOML_BARE_KEY.match(self.s, self.i)
        if m is None:
            self.fail()
        self.i = m.end()
        return m.group()

    def value(self, depth: int):
        if depth > TOML_MAX_DEPTH:
            self.fail()
        c = self.peek()
        if c == '"':
            return self.basic_string()
        if c == "'":
            return self.literal_string()
        if c == "[":
            return self.array(depth)
        if c == "{":
            return self.inline_table(depth)
        for word, v in (("true", True), ("false", False)):
            if self.s.startswith(word, self.i):
                self.i += len(word)
                return v
        m = TOML_INT.match(self.s, self.i)  # what follows is checked by the caller: `1.5`, `1e3`,
        if m is None:                        # `0x1`, `01` and dates fail there
            self.fail()
        self.i = m.end()
        return int(m.group().replace("_", ""))

    def basic_string(self) -> str:
        if self.s.startswith('"""', self.i):
            self.fail()
        self.i += 1
        out: List[str] = []
        while True:
            c = self.peek()
            if c == "":
                self.fail()
            if c == '"':
                self.i += 1
                return "".join(out)
            if c == "\\":
                e = self.s[self.i + 1:self.i + 2]
                if e in TOML_ESCAPES:
                    out.append(TOML_ESCAPES[e])
                    self.i += 2
                    continue
                n = {"u": 4, "U": 8}.get(e)
                h = self.s[self.i + 2:self.i + 2 + n] if n else ""
                if not n or len(h) != n or any(x not in "0123456789abcdefABCDEF" for x in h):
                    self.fail()
                cp = int(h, 16)
                if cp > 0x10FFFF or 0xD800 <= cp <= 0xDFFF:
                    self.fail()
                out.append(chr(cp))
                self.i += 2 + n
                continue
            if (c < " " and c != "\t") or c == "\x7f":
                self.fail()
            out.append(c)
            self.i += 1

    def literal_string(self) -> str:
        if self.s.startswith("'''", self.i):
            self.fail()
        j = self.i + 1
        while j < len(self.s) and self.s[j] != "'":
            if (self.s[j] < " " and self.s[j] != "\t") or self.s[j] == "\x7f":
                self.fail()
            j += 1
        if j >= len(self.s):
            self.fail()
        v, self.i = self.s[self.i + 1:j], j + 1
        return v

    def array(self, depth: int) -> list:
        self.i += 1
        out = self.new([], self.frozen)
        while True:
            self.ws_newlines()
            if self.peek() == "]":
                self.i += 1
                return out
            out.append(self.value(depth + 1))
            self.ws_newlines()
            c = self.peek()
            self.i += 1
            if c == "]":
                return out
            if c != ",":
                self.fail()

    def inline_table(self, depth: int) -> dict:
        self.i += 1
        out = self.new({}, self.frozen)
        self.ws()
        if self.peek() == "}":
            self.i += 1
            return out
        while True:
            self.ws()
            k = self.key()
            self.ws()
            if self.peek() != "=" or k in out:
                self.fail()
            self.i += 1
            self.ws()
            out[k] = self.value(depth + 1)
            self.ws()
            c = self.peek()
            self.i += 1
            if c == "}":
                return out
            if c != ",":
                self.fail()


def toml_document(text: str) -> Optional[dict]:
    """The decoded TOML document, or None when it is not valid TOML 1.0 (or, without tomllib,
    uses TOML this hook does not read)."""
    try:
        import tomllib  # type: ignore  # Python 3.11+
    except ImportError:
        tomllib = None
    try:
        return tomllib.loads(text) if tomllib is not None else TomlReader(text).document()
    except (ValueError, RecursionError):  # TOMLDecodeError and TomlError are ValueErrors
        return None


def go_fold(key: str) -> str:
    """Folds a key for comparison with an ASCII field name as Go's strings.EqualFold does:
    ASCII case, plus U+017F (long s) and U+212A (Kelvin), which fold onto s and k."""
    return "".join("s" if c == "\u017f" else "k" if c == "\u212a" else c.lower() if c < "\x80" else c
                   for c in key)


def go_struct(table: dict, fields: Tuple[str, ...]) -> Optional[dict]:
    """{field: value} as BurntSushi/toml fills a struct: a key matches a field exactly or by
    EqualFold. None when two keys fill one field (Go keeps whichever its map order reaches last)."""
    out: dict = {}
    for key, value in table.items():
        f = go_fold(key)
        if f in fields:
            if f in out:
                return None
            out[f] = value
    return out


def poetry_lock_packages(text: str) -> Optional[List[Package]]:
    """poetry.lock -> every package, as cdgate's parsePoetryLock reads it with dev included
    (groups and categories do not matter then). None if it is not a poetry lockfile."""
    doc = toml_document(text)
    if doc is None or not isinstance(doc.get("metadata"), dict):
        return None  # poetry always writes [metadata]; cdgate does not ask for it
    top = go_struct(doc, ("package",))
    entries = None if top is None else top.get("package", [])
    if not isinstance(entries, list):
        return None
    out: List[Package] = []
    for entry in entries:
        f = go_struct(entry, ("name", "version", "category", "groups", "dependencies")) \
            if isinstance(entry, dict) else None
        if f is None or any(k in f and not isinstance(f[k], str) for k in ("name", "version", "category")):
            return None  # Go: "incompatible types", the whole file fails
        groups = f.get("groups", [])
        if not isinstance(groups, list) or not all(isinstance(g, str) for g in groups):
            return None
        # A `dependencies` value that is not a table leaves Go's map empty, without an error.
        name, version = clean(f.get("name", ""), 214), clean(f.get("version", ""), 100)
        if name and version:
            out.append(("PyPI", name, version))
    return out


def uv_deps(value: object) -> Optional[List[str]]:
    """A `[{name = ...}]` list as Go decodes it into Trivy's Dependencies; None = decode error."""
    if not isinstance(value, list):
        return None
    names: List[str] = []
    for entry in value:
        f = go_struct(entry, ("name",)) if isinstance(entry, dict) else None
        if f is None or not isinstance(f.get("name", ""), str):
            return None
        names.append(f.get("name", ""))
    return names


def uv_lock_packages(text: str, include_dev: bool) -> Optional[Tuple[List[Package], int]]:
    """uv.lock -> (packages, packages from a path, git or URL source), as cdgate's parseUvLock
    reads it (Trivy's uv parser). The root package, workspace members and packages from a path,
    git or URL source are not returned: their names can be private projects. None = not read."""
    doc = toml_document(text)
    top = None if doc is None else go_struct(doc, ("manifest", "package"))
    if top is None or not isinstance(top.get("manifest", {}), dict):
        return None
    manifest = go_struct(top.get("manifest", {}), ("members",))
    members_list = None if manifest is None else manifest.get("members", [])
    entries = top.get("package", [])
    if not isinstance(members_list, list) or not all(isinstance(m, str) for m in members_list) or \
            not isinstance(entries, list):
        return None
    pkgs = []
    for entry in entries:
        f = go_struct(entry, ("name", "version", "source", "dependencies", "dev-dependencies",
                              "optional-dependencies")) if isinstance(entry, dict) else None
        if f is None or not isinstance(f.get("name", ""), str) or not isinstance(f.get("version", ""), str) \
                or not isinstance(f.get("source", {}), dict):
            return None
        src = go_struct(f.get("source", {}), ("editable", "virtual"))
        deps = uv_deps(f.get("dependencies", []))
        if src is None or any(not isinstance(v, str) for v in src.values()) or deps is None:
            return None
        groups = []  # a map field that is not a table is left empty by Go, without an error
        for field in ("optional-dependencies", "dev-dependencies"):
            value = f.get(field, {})
            for g in (value.values() if isinstance(value, dict) else []):
                names = uv_deps(g)
                if names is None:
                    return None
                if field == "optional-dependencies":
                    groups.extend(names)
        registry = isinstance(f.get("source", {}).get("registry"), str)
        pkgs.append((f.get("name", ""), f.get("version", ""), src, deps + groups, registry))
    root, members = "", set()
    for name, _, src, _, _ in pkgs:
        if src.get("editable") == "." or src.get("virtual") == ".":
            if root:
                return None  # Trivy: "uv lockfile must contain 1 root package"
            root = name
        elif name in members_list:
            members.add(name)
    by_name = {p[0]: p for p in pkgs}  # the last package of a name wins, as in Trivy's map
    prod: set = set()
    todo = ([root] if root else []) + sorted(members)
    while todo:
        name = todo.pop()
        if name in prod or name not in by_name:
            continue
        prod.add(name)
        todo.extend(by_name[name][3])
    out: List[Package] = []
    outside = 0
    for name, version, _, _, registry in pkgs:
        if name not in prod and not include_dev:
            continue
        if name == root or name in members or not registry:
            outside += name != root and name not in members
            continue
        n, v = clean(name, 214), clean(version, 100)
        if n and v:
            out.append(("PyPI", n, v))
    return out, outside


class GoObject(list):
    """A JSON object as (key, value) pairs in document order, for Go's encoding/json rules."""


def go_json(text: str) -> object:
    """Decoded JSON with objects as GoObject; raises ValueError (or RecursionError)."""
    return json.loads(text, object_pairs_hook=GoObject)


def go_json_is(value: object, kind: Optional[type]) -> bool:
    if kind is None:
        return True
    if kind is list:
        return isinstance(value, list) and not isinstance(value, GoObject)
    return isinstance(value, kind)


def go_json_struct(obj: object, fields: Dict[str, Optional[type]]) -> Optional[dict]:
    """{field: value} as encoding/json fills a struct: keys match by EqualFold and JSON null leaves
    the field as it was. None when the decode fails (the value is not an object or null, or a key
    gives a field a value of the wrong kind) and when two keys fill one field: encoding/json then
    merges maps and reuses slice elements, which this reader does not imitate."""
    if obj is None:
        return {}
    if not isinstance(obj, GoObject):
        return None
    out: dict = {}
    for key, value in obj:
        f = go_fold(key)
        if f not in fields or value is None:
            continue
        if f in out or not go_json_is(value, fields[f]):
            return None
        out[f] = value
    return out


def go_json_map(obj: object, kind: Dict[str, Optional[type]]) -> Optional[Dict[str, dict]]:
    """A JSON object decoded into Go's map[string]struct: every value is decoded (a repeated
    name: the last one wins); None when any of them fails."""
    if obj is None:
        return {}
    if not isinstance(obj, GoObject):
        return None
    out: Dict[str, dict] = {}
    for key, value in obj:
        entry = go_json_struct(value, kind)
        if entry is None:
            return None
        out[key] = entry
    return out


# bun.lock: cdgate's bun_lock.go (Trivy's JSONC filter and encoding/json/v2's rules, measured
# against trivy v0.76.2; names and versions from the identifier, bun's own key resolution).
BUN_MAX_DEPTH = 10000
BUN_TOKENS = re.compile(r'"(?:[^"\\]|\\.)*"|[\[\]{}]')


def jsonc_to_rfc8259(src: bytes) -> bytes:
    """Trivy's ToRFC8259: comments become spaces (newlines, tabs and CRs kept) and commas before a
    closing bracket are blanked."""
    dst = bytearray(src)
    state, escaped, last, pos, i = "normal", False, 0, 0, 0
    while i < len(src):
        b = src[i]
        if state == "str":
            if escaped:
                escaped = False
            elif b == 0x5C:
                escaped = True
            elif b == 0x22:
                state = "normal"
        elif state == "line":
            if b == 0x0A:
                state = "normal"
            elif b not in (0x0A, 0x09, 0x0D):
                dst[pos] = 0x20
        elif state == "block":
            if last == 0x2A and b == 0x2F:
                state = "normal"
                dst[pos] = 0x20
            elif b not in (0x0A, 0x09, 0x0D):
                dst[pos] = 0x20
        elif b == 0x22:
            state = "str"
        elif b == 0x2F:
            if i + 1 >= len(src):
                return bytes(dst)  # a lone '/' at the end stays, and fails the decode
            nxt = src[i + 1]
            if nxt in (0x2F, 0x2A):
                state = "line" if nxt == 0x2F else "block"
                dst[pos] = dst[pos + 1] = 0x20
                last, pos, i = nxt, pos + 2, i + 2
                continue
        elif b in (0x5D, 0x7D):
            for j in range(pos - 1, -1, -1):
                c = dst[j]
                if c in (0x20, 0x09, 0x0A, 0x0D):
                    continue
                if c != 0x2C:
                    break
                dst[j] = 0x20
        last, pos, i = b, pos + 1, i + 1
    return bytes(dst)


class GoInt(str):
    """A JSON integer literal, kept as text."""


class GoFloat(str):
    """A JSON number with a fraction or an exponent, kept as text."""


def bun_json(data: bytes) -> object:
    """bun.lock decoded with encoding/json/v2's well-formedness rules; raises ValueError.
    RecursionError: nested deeper than this hook reads (Go reads up to 10000 levels)."""
    text = jsonc_to_rfc8259(data).decode("utf-8")  # invalid UTF-8 fails the file
    depth = deepest = 0
    for m in BUN_TOKENS.finditer(text):
        t = m.group(0)
        if t in "[{":
            depth += 1
            deepest = max(deepest, depth)
        elif t in "]}":
            depth -= 1
    if deepest > BUN_MAX_DEPTH:
        raise ValueError("nesting too deep")
    if deepest > sys.getrecursionlimit() - 100:
        raise RecursionError("nesting too deep for this hook")

    def pairs(items: List[Tuple[str, object]]) -> dict:
        out = dict(items)
        if len(out) != len(items):
            raise ValueError("duplicate name")
        return out

    def no_constant(name: str) -> object:
        raise ValueError(name)

    doc = json.loads(text, object_pairs_hook=pairs, parse_int=GoInt, parse_float=GoFloat, parse_constant=no_constant)
    stack = [doc]
    while stack:  # a lone surrogate escape fails the file
        x = stack.pop()
        if isinstance(x, dict):
            stack.extend(x.keys())
            stack.extend(x.values())
        elif isinstance(x, list):
            stack.extend(x)
        elif isinstance(x, str) and not isinstance(x, (GoInt, GoFloat)) and \
                any("\ud800" <= c <= "\udfff" for c in x):
            raise ValueError("lone surrogate")
    return doc


def bun_any_ok(value: object) -> bool:
    """A value decoded into Go's `any`: every number must fit a float64."""
    stack = [value]
    while stack:
        x = stack.pop()
        if isinstance(x, (GoInt, GoFloat)):
            try:
                if math.isinf(float(x)):
                    return False
            except (OverflowError, ValueError):
                return False
        elif isinstance(x, dict):
            stack.extend(x.values())
        elif isinstance(x, list):
            stack.extend(x)
    return True


def bun_string_map(value: object) -> Optional[List[str]]:
    """Go's map[string]string: an object (or null) of strings (or nulls); None on a decode error."""
    if value is None:
        return []
    if not isinstance(value, dict) or any(v is not None and (not isinstance(v, str) or isinstance(v, (GoInt, GoFloat)))
                                          for v in value.values()):
        return None
    return list(value)


def is_json_string(value: object) -> bool:
    return isinstance(value, str) and not isinstance(value, (GoInt, GoFloat))


def read_bun_lock(data: bytes) -> Optional[Tuple[Dict[str, Tuple[str, Optional[dict]]], Dict[str, Tuple[str, List[str]]]]]:
    """({key: (identifier, package info)}, {workspace: (name, production dependency names)}),
    or None when Trivy fails the file."""
    try:
        doc = bun_json(data)
    except (ValueError, RecursionError):
        return None
    pkgs: Dict[str, Tuple[str, Optional[dict]]] = {}
    wss: Dict[str, Tuple[str, List[str]]] = {}
    if doc is None:
        return pkgs, wss
    if not isinstance(doc, dict):
        return None
    lv = doc.get("lockfileVersion")
    if lv is not None and (not isinstance(lv, GoInt) or not -(1 << 63) <= int(lv) < (1 << 63)):
        return None
    workspaces = doc.get("workspaces")
    if workspaces is not None:
        if not isinstance(workspaces, dict):
            return None
        for key, w in workspaces.items():
            name, prod = "", []
            if w is not None:
                if not isinstance(w, dict):
                    return None
                for f in ("name", "version"):
                    if w.get(f) is not None and not is_json_string(w[f]):
                        return None
                name = w.get("name") or ""
                for f in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
                    names = bun_string_map(w.get(f))
                    if names is None:
                        return None
                    if f != "devDependencies":
                        prod += names
            wss[key] = (name, prod)
    packages = doc.get("packages")
    if packages is not None:
        if not isinstance(packages, dict):
            return None
        for key, raw in packages.items():
            if not isinstance(raw, list) or not raw:  # Trivy's ParsedPackage: [identifier, ...]
                return None
            ident = raw[0]
            if ident is not None and not is_json_string(ident):
                return None
            meta = None
            if len(raw) > 1:
                meta = raw[2] if len(raw) > 3 else raw[1]
                if meta is not None and (not isinstance(meta, dict) or not bun_any_ok(meta)):
                    return None
            pkgs[key] = (ident or "", meta)
    return pkgs, wss


def bun_segments(key: str) -> List[str]:
    """"@babel/core/debug" -> ["@babel/core", "debug"]."""
    parts, out, i = key.split("/"), [], 0
    while i < len(parts):
        if parts[i].startswith("@") and i + 1 < len(parts):
            out.append(parts[i] + "/" + parts[i + 1])
            i += 2
        else:
            out.append(parts[i])
            i += 1
    return out


def bun_resolve(pkgs: dict, start: List[str], dep: str) -> Optional[str]:
    """The key bun installed `dep` at for a package at `start`: the nearest enclosing copy."""
    for i in range(len(start), -1, -1):
        key = "/".join(start[:i] + [dep])
        if key in pkgs:
            return key
    return None


def bun_meta_names(meta: Optional[dict], *fields: str) -> List[str]:
    return [n for f in fields if meta is not None and isinstance(meta.get(f), dict) for n in meta[f]]


def bun_prod(pkgs: dict, wss: dict) -> set:
    """The keys installed for production: bun's resolution from every workspace's production
    dependencies, plus Trivy's walk by plain names (so never fewer than Trivy)."""
    prod: set = set()
    stack: List[str] = []
    for name, deps in wss.values():
        start = bun_segments(name) if name and name in pkgs else []
        for d in deps:
            k = bun_resolve(pkgs, start, d)
            if k is not None and k not in prod:
                prod.add(k)
                stack.append(k)
    while stack:
        k = stack.pop()
        for d in bun_meta_names(pkgs[k][1], "dependencies", "optionalDependencies", "peerDependencies"):
            r = bun_resolve(pkgs, bun_segments(k), d)
            if r is not None and r not in prod:
                prod.add(r)
                stack.append(r)
    direct = {d for _, deps in wss.values() for d in deps}
    seen: set = set()
    todo = [k for k in pkgs if k in direct and k not in wss]
    while todo:
        k = todo.pop()
        if k in seen:
            continue
        seen.add(k)
        if k in pkgs:
            prod.add(k)
            todo.extend(bun_meta_names(pkgs[k][1], "dependencies"))
    return prod


def bun_lock_packages(data: bytes, include_dev: bool) -> Optional[Tuple[List[Package], int]]:
    """bun.lock -> (packages, workspace members and file/link/git/tarball packages: not sent), as
    cdgate's parseBunLock reads it. None if Trivy fails the file."""
    result = read_bun_lock(data)
    if result is None:
        return None
    pkgs, wss = result
    prod = None if include_dev else bun_prod(pkgs, wss)
    out: List[Package] = []
    local = 0
    for key in sorted(pkgs):  # Go's sort.Strings: byte order, which is code point order for UTF-8
        ident = pkgs[key][0]
        at = ident.rfind("@")
        if at <= 0:
            continue  # no "name@version"
        name, version = ident[:at], ident[at + 1:]
        if key in wss or not version or any(c in version for c in ":/#"):
            local += 1  # a workspace member, or a file/link/git/tarball package
            continue
        if prod is not None and key not in prod:
            continue
        n, v = clean(name, 214), clean(version, 100)
        if n and v:
            out.append(("npm", n, v))
    return list(dict.fromkeys(out)), local


def pipfile_lock_packages(text: str, include_dev: bool) -> Optional[Tuple[List[Package], int]]:
    """Pipfile.lock -> (packages, entries without an exact pin: git or path, not sent), as cdgate's
    parsePipfileLock reads it. None if it is not a lockfile pipenv writes."""
    try:
        doc = go_json(text)
    except (ValueError, RecursionError):
        return None
    top = go_json_struct(doc, {"default": GoObject, "develop": GoObject})
    if top is None or not any(k == "_meta" for k, _ in doc):  # top is None unless doc is an object or null
        return None  # pipenv always writes `_meta`; cdgate does not ask for it
    sections = {name: go_json_map(top.get(name), {"version": str}) for name in ("default", "develop")}
    if None in sections.values():
        return None  # Go decodes both sections before it looks at either
    out: List[Package] = []
    local = 0
    for section in ("default", "develop") if include_dev else ("default",):
        table = sections[section]
        for name in sorted(table):
            version = table[name].get("version", "")
            pin = version[2:] if version.startswith("==") else version
            if pin == version:
                local += 1  # a git or path dependency
                continue
            n, v = clean(name, 214), clean(pin, 100)
            if n and v:
                out.append(("PyPI", n, v))
    return out, local


def composer_lock_packages(text: str, include_dev: bool) -> Optional[Tuple[List[Package], int]]:
    """composer.lock -> (packages, path-repository packages: not sent), as cdgate's
    parseComposerLock reads it. None if it is not a lockfile composer writes."""
    try:
        doc = go_json(text)
    except (ValueError, RecursionError):
        return None
    top = go_json_struct(doc, {"packages": list, "packages-dev": list})
    if top is None or not any(k == "content-hash" for k, _ in doc):
        return None  # composer always writes `content-hash`
    sections = {}
    for name in ("packages", "packages-dev"):
        entries = [go_json_struct(e, {"name": str, "version": str, "dist": None}) for e in top.get(name, [])]
        if None in entries:
            return None
        sections[name] = entries
    out: List[Package] = []
    local = 0
    for section in ("packages", "packages-dev") if include_dev else ("packages",):
        for f in sections[section]:
            dist = go_json_struct(f.get("dist"), {"type": str}) if "dist" in f else None
            if dist is not None and dist.get("type") == "path":
                local += 1  # a path repository: the user's own code
                continue
            n, v = clean(f.get("name", ""), 214), clean(f.get("version", ""), 100)
            if n and v:
                out.append(("Packagist", n, v))
    return out, local


def gemfile_lock_packages(text: str) -> Optional[Tuple[List[Package], int]]:
    """Gemfile.lock -> (gems, gems from a git or path source: not sent), as cdgate's
    parseGemfileLock reads it. None if it is not a lockfile bundler writes."""
    lines = go_lines(text)
    if not any(line in ("GEM", "GIT", "PATH", "PLATFORMS", "DEPENDENCIES") for line in lines):
        return None
    out: List[Package] = []
    in_gem = in_specs = local_section = False
    local = 0
    for line in lines:
        if line in ("GEM", "GIT", "PATH"):
            in_gem, in_specs, local_section = True, False, line != "GEM"
            continue
        if line != "" and line[0] != " ":
            in_gem = in_specs = False
            continue
        if in_gem and line.strip(GO_SPACE) == "specs:":
            in_specs = True
            continue
        m = GEM_SPEC.match(line) if in_specs else None
        if m is None:
            continue
        if local_section:
            local += 1
            continue
        version = m.group(2)
        for plat in GEM_PLATFORMS:  # "nokogiri (1.15.4-x86_64-linux)" -> 1.15.4
            i = version.find(plat)
            if i > 0:
                version = version[:i]
                break
        n, v = clean(m.group(1), 214), clean(version, 100)
        if n and v:
            out.append(("RubyGems", n, v))
    return out, local


# cdgate text_locks.go tomlKV / goReq / goReplace. Go's \s is [\t\n\f\r ].
TOML_KV = re.compile(r'^([A-Za-z_-]+)[\t\n\f\r ]*=[\t\n\f\r ]*"((?:[^"\\]|\\.)*)"[\t\n\f\r ]*$')
GO_REQ = re.compile(r"^([^\t\n\f\r ]+)[\t\n\f\r ]+(v[^\t\n\f\r ]+)([\t\n\f\r ]*//[\t\n\f\r ]*indirect)?")
GO_REPLACE = re.compile(r"^([^\t\n\f\r ]+)(?:[\t\n\f\r ]+v[^\t\n\f\r ]+)?[\t\n\f\r ]*=>[\t\n\f\r ]*"
                        r"([^\t\n\f\r ]+)(?:[\t\n\f\r ]+(v[^\t\n\f\r ]+))?")


def cargo_lock_packages(text: str) -> Tuple[List[Package], int]:
    """Cargo.lock -> (crates, crates of this workspace: not sent), as cdgate's parseCargoLock
    reads it: a line reader over the `[[package]]` tables."""
    tables: List[Dict[str, str]] = []
    cur: Optional[Dict[str, str]] = None
    for line in go_lines(text):
        t = line.strip(GO_SPACE)
        if t == "[[package]]":
            cur = {}
            tables.append(cur)
            continue
        if t.startswith("["):
            cur = None  # another table ([package.dependencies], [metadata])
            continue
        m = TOML_KV.match(t) if cur is not None else None
        if m and m.group(1) in ("name", "version", "source"):
            cur[m.group(1)] = m.group(2)
    out: List[Package] = []
    local = 0
    for p in tables:
        if not p.get("source"):
            local += 1  # a crate of this workspace: its name is not sent
            continue
        n, v = clean(p.get("name", ""), 214), clean(p.get("version", ""), 100)
        if n and v:
            out.append(("crates.io", n, v))
    return out, local


def go_mod_packages(text: str) -> List[Package]:
    """go.mod -> required modules after `replace`, as cdgate's parseGoMod reads it; a module
    replaced by a local directory is left out."""
    reqs: List[Tuple[str, str]] = []
    replace: Dict[str, Tuple[str, str]] = {}
    block = ""
    for line in go_lines(text):
        t = line.strip(GO_SPACE)
        if t.startswith("//"):
            continue
        if t == ")":
            block = ""
            continue
        if t.endswith("(") and (t.startswith("require") or t.startswith("replace")):
            block = re.split("[" + GO_SPACE + "]", t, maxsplit=1)[0]  # strings.Fields(t)[0]
            continue
        if t.startswith("require "):
            t, block = t[len("require "):], "require-one"
        elif t.startswith("replace "):
            t, block = t[len("replace "):], "replace-one"
        if block in ("require", "require-one"):
            m = GO_REQ.match(t)
            if m:
                reqs.append((m.group(1), m.group(2)))
        elif block in ("replace", "replace-one"):
            m = GO_REPLACE.match(t)
            if m:
                replace[m.group(1)] = (m.group(2), m.group(3) or "")
        if block in ("require-one", "replace-one"):
            block = ""
    out: List[Package] = []
    for path, version in reqs:
        if path in replace:
            if not replace[path][1]:
                continue  # replaced by a local directory: not a module version
            path, version = replace[path]
        n, v = clean(path, 214), clean(version, 100)
        if n and v:
            out.append(("Go", n, v))
    return out


def from_requirements(base: Optional[str], files: List[str], found: List[Package],
                      skipped: List[Unchecked]) -> None:
    for name in files:
        if base is None and not os.path.isabs(name):
            skipped.append(("PyPI", name, "not read: the command changes directory first"))
            continue
        text, why = read_local(base or "/", name)
        if text is None:
            skipped.append(("PyPI", name, why))
            continue
        pkgs, unpinned, nested = requirements_packages(text)
        found.extend(pkgs)
        if unpinned:
            skipped.append(("PyPI", name, f"{unpinned} line(s) without an exact version"))
        for n in nested:
            skipped.append(("PyPI", n, f"requirements file included by {name}, not read"))


def package_args(args: List[str]) -> bool:
    """Whether an npm-style install names packages (flag values are not packages)."""
    return any(flag is None for _, flag in positional(args, NPM_VALUE_FLAGS))


NPM_LOCATION_FLAGS = {"--prefix", "-C", "--dir", "-w", "--workspace", "--workspaces", "-ws"}


def from_npm_lock(base: Optional[str], args: List[str], found: List[Package],
                  skipped: List[Unchecked]) -> None:
    """`npm install` / `npm ci` with no package argument installs the lockfile."""
    if base is None:
        skipped.append(("npm", "package-lock.json", "not read: the command changes directory first"))
        return
    if any(a.split("=", 1)[0] in NPM_LOCATION_FLAGS for a in args):
        skipped.append(("npm", "package-lock.json", "not read: another directory or a workspace is named"))
        return
    omit_dev = any(a in ("--production", "--omit=dev", "--only=prod", "--only=production")
                   for a in args) or any(a == "--omit" and n == "dev" for a, n in zip(args, args[1:]))
    for name in ("npm-shrinkwrap.json", "package-lock.json"):  # npm prefers the shrinkwrap
        text, why = read_local(base, name)
        if text is None and why == "file not found, not read":
            continue
        if text is None:
            skipped.append(("npm", name, why))
            return
        pkgs = npm_lock_packages(text, include_dev=not omit_dev)
        if pkgs is None:
            skipped.append(("npm", name, "not a lockfile npm writes, not read"))
            return
        found.extend(pkgs)
        return
    skipped.append(("npm", "package-lock.json", "no lockfile: versions are chosen at install time, not checked"))


PNPM_LOCATION_FLAGS = {"-C", "--dir", "--filter", "-F", "--filter-prod", "-g", "--global"}
YARN_LOCATION_FLAGS = {"--cwd"}


def from_pnpm_yarn_lock(prog: str, base: Optional[str], args: List[str], found: List[Package],
                        skipped: List[Unchecked]) -> None:
    """`pnpm install` and `yarn` / `yarn install` install the lockfile, dev dependencies included."""
    lockfile = "pnpm-lock.yaml" if prog == "pnpm" else "yarn.lock"
    flags = {a.split("=", 1)[0] for a in args}
    if base is None:
        skipped.append(("npm", lockfile, "not read: the command changes directory first"))
        return
    if flags & (PNPM_LOCATION_FLAGS if prog == "pnpm" else YARN_LOCATION_FLAGS):
        skipped.append(("npm", lockfile, "not read: another directory, a filter or a global install is named"))
        return
    prod_only = bool(flags & {"--prod", "-P", "--production"})
    if (prog == "pnpm" and flags & {"--dev", "-D"}) or (prog == "yarn" and prod_only):
        # yarn.lock does not mark dev packages (cdgate needs package.json and the graph);
        # pnpm --dev installs only them. Reading every package could block one that is not installed.
        skipped.append(("npm", lockfile, "not read: this install leaves part of the lockfile out"))
        return
    text, why = read_local(base, lockfile)
    if text is None:
        skipped.append(("npm", lockfile, f"no {lockfile} in this directory, not checked"
                        if why == "file not found, not read" else why))
        return
    pkgs = (pnpm_lock_packages(text, include_dev=not prod_only) if prog == "pnpm"
            else yarn_lock_packages(text))
    if pkgs is None:
        skipped.append(("npm", lockfile, f"not a lockfile {prog} writes, not read"))
        return
    found.extend(pkgs)


def poetry_option(arg: str) -> Tuple[Optional[str], bool]:
    """(kind, takes the next token) for one poetry argument; kind is "location" (another
    project directory), "part" (only some groups) or None."""
    if arg.startswith("--"):
        name, eq, _ = arg[2:].partition("=")
        if not name or name in POETRY_LONG_OPTIONS:
            return None, False
        for kind, names in (("location", POETRY_LOCATION), ("part", POETRY_PART)):
            if any(n.startswith(name) for n in names):  # an exact name or a prefix poetry accepts
                return kind, kind == "location" and not eq
        return None, False
    if arg.startswith("-"):
        for j, c in enumerate(arg[1:], 1):  # -C, -P and -E take a value: the rest, or the next token
            if c in "CPE":
                return ("location" if c != "E" else None), j == len(arg) - 1
    return None, False


def from_poetry_lock(base: Optional[str], args: List[str], found: List[Package],
                     skipped: List[Unchecked]) -> None:
    """`poetry install` / `poetry sync` install poetry.lock. Every package in it is checked,
    optional groups and extras included (cdgate with dev dependencies)."""
    kinds = {poetry_option(a)[0] for a in args}
    if base is None:
        skipped.append(("PyPI", "poetry.lock", "not read: the command changes directory first"))
        return
    if "location" in kinds:
        skipped.append(("PyPI", "poetry.lock", "not read: another project directory is named"))
        return
    if "part" in kinds:
        # cdgate's dev split needs pyproject.toml and the graph, and --without/--only follow groups.
        skipped.append(("PyPI", "poetry.lock", "not read: this install leaves part of the lockfile out"))
        return
    text, why = read_local(base, "poetry.lock")
    if text is None:
        skipped.append(("PyPI", "poetry.lock", "no poetry.lock: versions are chosen at install time, not checked"
                        if why == "file not found, not read" else why))
        return
    pkgs = poetry_lock_packages(text)
    if pkgs is None:
        skipped.append(("PyPI", "poetry.lock", "not a lockfile poetry writes, or TOML this hook does not read"))
        return
    found.extend(pkgs)


def env_true(value: Optional[str]) -> bool:
    return value is not None and value.strip().lower() in ("1", "true")


def from_uv_lock(base: Optional[str], args: List[str], env: Dict[str, str], found: List[Package],
                 skipped: List[Unchecked]) -> None:
    """`uv sync` installs uv.lock. Every package is checked, dev groups and extras included."""
    flags = {a.split("=", 1)[0] for a in args if a.startswith("--")}
    shorts: set = set()
    for a in args:
        if a.startswith("-") and not a.startswith("--"):
            for c in a[1:]:
                shorts.add(c)
                if c in UV_SHORT_VALUE:
                    break  # the rest of the token is the value
    if base is None:
        why = "not read: the command changes directory first"
    elif flags & UV_LOCATION_FLAGS or set(env) & UV_LOCATION_ENV:
        why = "not read: another project directory is named"
    elif "--script" in flags:
        why = "not read: --script syncs a script's dependencies, not uv.lock"
    elif flags & {"--upgrade", "--upgrade-package"} or shorts & {"U", "P"}:
        why = "not read: --upgrade resolves new versions before installing, not checked"
    elif flags & UV_PART_FLAGS or set(env) & UV_PART_ENV:
        why = "not read: this install leaves part of the lockfile out"
    else:
        why = ""
    if why:
        skipped.append(("PyPI", "uv.lock", why))
        return
    text, why = read_local(base, "uv.lock")
    if text is None:
        skipped.append(("PyPI", "uv.lock", "no uv.lock: versions are chosen at install time, not checked"
                        if why == "file not found, not read" else why))
        return
    result = uv_lock_packages(text, include_dev=True)
    if result is None:
        skipped.append(("PyPI", "uv.lock", "not a lockfile uv writes, or TOML this hook does not read"))
        return
    pkgs, outside = result
    found.extend(pkgs)
    if outside:
        skipped.append(("PyPI", "uv.lock", f"{outside} package(s) from a path, git or URL source: not sent, not checked"))
    if not (flags & {"--locked", "--frozen"} or env_true(env.get("UV_LOCKED")) or env_true(env.get("UV_FROZEN"))):
        skipped.append(("PyPI", "uv.lock", "without --locked or --frozen, uv sync may update uv.lock first: "
                        "packages added since it was written are not checked"))


def uv_hoist(rest: List[str]) -> Tuple[List[str], List[str]]:
    """`uv --directory x pip install a` -> (["pip", "install", "a"], ["--directory", "x"]):
    the global options before the first uv subcommand are taken out."""
    for i, tok in enumerate(rest):
        if tok in UV_SUBCOMMANDS:
            return rest[i:], rest[:i]
    return rest, []


def from_pipenv_lock(sub: str, base: Optional[str], args: List[str], env: Dict[str, str],
                     found: List[Package], skipped: List[Unchecked]) -> None:
    """`pipenv sync` and `pipenv install` without packages install Pipfile.lock: the default
    packages, and the develop ones with --dev."""
    flags = {a.split("=", 1)[0] for a in args if a.startswith("--")}
    shorts = short_letters(args, "eri")
    if base is None:
        why = "not read: the command changes directory first"
    elif "PIPENV_PIPFILE" in env:
        why = "not read: another Pipfile is named"
    elif not os.path.isfile(os.path.join(base, "Pipfile")):
        why = "no Pipfile in this directory: pipenv looks in parent directories, not read"
    elif "--skip-lock" in flags or "PIPENV_SKIP_LOCK" in env:
        why = "not read: --skip-lock resolves versions at install time, not checked"
    elif "--categories" in flags or "PIPENV_CATEGORIES" in env:
        why = "not read: this install leaves part of the lockfile out"
    else:
        why = ""
    if why:
        skipped.append(("PyPI", "Pipfile.lock", why))
        return
    text, why = read_local(base, "Pipfile.lock")
    if text is None:
        skipped.append(("PyPI", "Pipfile.lock", "no Pipfile.lock: versions are chosen at install time, not checked"
                        if why == "file not found, not read" else why))
        return
    result = pipfile_lock_packages(text, include_dev="--dev" in flags or "d" in shorts or "PIPENV_DEV" in env)
    if result is None:
        skipped.append(("PyPI", "Pipfile.lock", "not a lockfile pipenv writes, not read"))
        return
    found.extend(result[0])
    if result[1]:
        skipped.append(("PyPI", "Pipfile.lock", f"{result[1]} package(s) from a git or path source: not sent, not checked"))
    if sub == "install" and not (flags & {"--deploy", "--ignore-pipfile"} or env_true(env.get("PIPENV_DEPLOY"))
                                 or env_true(env.get("PIPENV_IGNORE_PIPFILE"))):
        skipped.append(("PyPI", "Pipfile.lock", "without --deploy or --ignore-pipfile, pipenv install may re-lock "
                        "first: packages added since Pipfile.lock was written are not checked"))


def composer_elsewhere(base: Optional[str], args: List[str], env: Dict[str, str]) -> str:
    """Why composer.lock in `base` may not be the one the command uses ("" when it is)."""
    flags = {a.split("=", 1)[0] for a in args if a.startswith("--")}
    if base is None:
        return "not read: the command changes directory first"
    if "--working-dir" in flags or "d" in short_letters(args, "d") or "COMPOSER" in env:
        return "not read: another project directory or composer.json is named"
    if not os.path.isfile(os.path.join(base, "composer.json")):
        return "no composer.json in this directory: composer looks in parent directories, not read"
    return ""


def from_composer_lock(base: Optional[str], args: List[str], env: Dict[str, str], found: List[Package],
                       skipped: List[Unchecked]) -> None:
    """`composer install` installs composer.lock (also when composer.json has changed since:
    composer warns and keeps the lock), require-dev unless --no-dev."""
    flags = {a.split("=", 1)[0] for a in args if a.startswith("--")}
    why = composer_elsewhere(base, args, env)
    if why or base is None:
        skipped.append(("Packagist", "composer.lock", why))
        return
    text, why = read_local(base, "composer.lock")
    if text is None:
        skipped.append(("Packagist", "composer.lock", "no composer.lock: versions are chosen at install time, not checked"
                        if why == "file not found, not read" else why))
        return
    # COMPOSER_NO_DEV=1 was measured; another value counts as unset (more is checked, never less).
    result = composer_lock_packages(text, include_dev="--no-dev" not in flags and env.get("COMPOSER_NO_DEV") != "1")
    if result is None:
        skipped.append(("Packagist", "composer.lock", "not a lockfile composer writes, not read"))
        return
    found.extend(result[0])
    if result[1]:
        skipped.append(("Packagist", "composer.lock",
                        f"{result[1]} package(s) from a path repository: not sent, not checked"))


def from_bun_lock(base: Optional[str], args: List[str], found: List[Package], skipped: List[Unchecked]) -> None:
    """`bun install` installs bun.lock, devDependencies unless -p/--production/--omit=dev
    (flags from `bun install --help`, bun 1.4.5)."""
    flags = {a.split("=", 1)[0] for a in args}
    if base is None:
        why = "not read: the command changes directory first"
    elif flags & BUN_LOCATION_FLAGS:
        why = "not read: another directory, a global install or a workspace filter is named"
    elif not os.path.isfile(os.path.join(base, "package.json")):
        why = "no package.json in this directory: not read"
    else:
        why = ""
    if why:
        skipped.append(("npm", "bun.lock", why))
        return
    data, why = read_local_bytes(base, "bun.lock")
    if data is None:
        binary = os.path.isfile(os.path.join(base, "bun.lockb"))
        skipped.append(("npm", "bun.lock", "only the binary bun.lockb is here, not read: `bun install "
                        "--save-text-lockfile` writes bun.lock" if binary else
                        "no bun.lock in this directory, not checked" if why == "file not found, not read" else why))
        return
    omit = {a.split("=", 1)[1] for a in args if a.startswith("--omit=")}  # the form bun's help shows
    result = bun_lock_packages(data, include_dev=not (flags & {"-p", "--production"} or "dev" in omit))
    if result is None:
        skipped.append(("npm", "bun.lock", "not a lockfile bun writes, not read"))
        return
    found.extend(result[0])
    if result[1]:
        skipped.append(("npm", "bun.lock", f"{result[1]} workspace or file/link/git/tarball package(s): "
                        "not sent, not checked"))
    if "--frozen-lockfile" not in flags:
        skipped.append(("npm", "bun.lock", "without --frozen-lockfile, bun install may update bun.lock first: "
                        "packages added since it was written are not checked"))


def bundle_config(base: str) -> str:
    """The project's and the user's bundler settings this hook reads (BUNDLE_CONFIG_LINE), nothing else."""
    lines: List[str] = []
    for path in (os.path.join(base, ".bundle", "config"), os.path.join(os.path.expanduser("~"), ".bundle", "config")):
        t, _ = read_local("/", path)
        lines.extend(m.group(0) for m in BUNDLE_CONFIG_LINE.finditer(t or ""))
    return "\n".join(lines) + "\n"


def tool_env(set_here: Dict[str, str]) -> Dict[str, str]:
    """ENV_NAMES from the hook's environment and from assignments earlier in the command line."""
    env = {k: v for k, v in environ_settings().items() if v is not None}
    env.update((k, v) for k, v in set_here.items() if k in ENV_NAMES)
    return env


def bundle_elsewhere(base: Optional[str], args: List[str], env: Dict[str, str], config: str) -> str:
    """Why Gemfile.lock in `base` may not be the one the command uses ("" when it is)."""
    flags = {a.split("=", 1)[0] for a in args if a.startswith("--")}
    if base is None:
        return "not read: the command changes directory first"
    if "--gemfile" in flags or env.keys() & {"BUNDLE_GEMFILE", "BUNDLE_APP_CONFIG"} or \
            re.search(r"^BUNDLE_GEMFILE:", config, re.MULTILINE):
        return "not read: another Gemfile is named"
    if not os.path.isfile(os.path.join(base, "Gemfile")):
        return "no Gemfile in this directory: bundler looks in parent directories, not read"
    return ""


def from_bundle_lock(base: Optional[str], args: List[str], env: Dict[str, str], found: List[Package],
                     skipped: List[Unchecked]) -> None:
    """`bundle` / `bundle install` install Gemfile.lock. It does not mark groups, so every gem is checked."""
    flags = {a.split("=", 1)[0] for a in args if a.startswith("--")}
    config = bundle_config(base) if base is not None else ""
    why = bundle_elsewhere(base, args, env, config)
    if not why and ("--without" in flags or "BUNDLE_WITHOUT" in env):
        why = "not read: this install leaves part of the lockfile out"
    if why or base is None:
        skipped.append(("RubyGems", "Gemfile.lock", why))
        return
    text, why = read_local(base, "Gemfile.lock")
    if text is None:
        skipped.append(("RubyGems", "Gemfile.lock", "no Gemfile.lock: versions are chosen at install time, not checked"
                        if why == "file not found, not read" else why))
        return
    result = gemfile_lock_packages(text)
    if result is None:
        skipped.append(("RubyGems", "Gemfile.lock", "not a lockfile bundler writes, not read"))
        return
    found.extend(result[0])
    if result[1]:
        skipped.append(("RubyGems", "Gemfile.lock", f"{result[1]} gem(s) from a git or path source: not sent, not checked"))
    frozen = flags & {"--frozen", "--deployment"} or any(env_true(env.get(k)) for k in ("BUNDLE_FROZEN", "BUNDLE_DEPLOYMENT")) \
        or re.search(r'^BUNDLE_(FROZEN|DEPLOYMENT): "?true"?[\t ]*$', config, re.MULTILINE)
    if not frozen:
        skipped.append(("RubyGems", "Gemfile.lock", "without --frozen or --deployment, bundle install may re-resolve "
                        "first: gems added to the Gemfile since Gemfile.lock was written are not checked"))


def short_letters(args: List[str], value_letters: str) -> set:
    """The letters of bundled short options (`-qU` -> {q, U}); a letter that takes a value ends
    the token (`-p3.12` -> {p})."""
    out: set = set()
    for a in args:
        if a.startswith("-") and not a.startswith("--"):
            for c in a[1:]:
                out.add(c)
                if c in value_letters:
                    break
    return out


def composer_takes_value(arg: str) -> bool:
    return arg in COMPOSER_GLOBAL_VALUE


def hoist_subcommand(rest: List[str], poetry: bool = False, composer: bool = False) -> List[str]:
    """`pnpm -C dir install x` -> `install -C dir x`: global flags move after the subcommand."""
    lead: List[str] = []
    i = 0
    while i < len(rest) and rest[i].startswith("-"):
        takes = poetry_option(rest[i])[1] if poetry else composer_takes_value(rest[i]) if composer \
            else rest[i] in LEADING_VALUE_FLAGS
        take = 2 if takes else 1
        lead.extend(rest[i:i + take])
        i += take
    return rest[i:i + 1] + lead + rest[i + 1:] if i < len(rest) else [""] + lead


def install_targets(command: str, cwd: Optional[str] = None,
                    versionless: Optional[List["Versionless"]] = None) -> Tuple[List[Package], List[Unchecked], bool]:
    """(packages to query, packages not checked, whether an install was seen).
    `cwd` is the directory relative file names are read from (Claude Code's `cwd`).
    `versionless`, when given, receives the installs that named a package without an exact
    version, with what the check after the install needs to find the version it got."""
    found: List[Package] = []
    skipped: List[Unchecked] = []
    base: Optional[str] = cwd if isinstance(cwd, str) and os.path.isabs(cwd) else os.getcwd()
    if not INSTALL_HINT.search(command):
        return found, skipped, False
    commands = simple_commands(command)
    if commands is None:
        return found, [("", "the command", "could not be parsed")], True
    seen = False
    shell_vars: Dict[str, str] = {}  # set earlier in this command line (`export UV_PROJECT=x; ...`)
    for raw in commands:
        tokens = strip_prefixes(raw)
        assigned = dict(t.split("=", 1) for t in raw[:len(raw) - len(tokens)] if ASSIGNMENT.match(t))
        if not tokens or tokens[0] == "export":
            shell_vars.update(assigned)
            shell_vars.update(t.split("=", 1) for t in tokens[1:] if ASSIGNMENT.match(t))
            continue
        env = tool_env({**shell_vars, **assigned})
        prog = os.path.basename(tokens[0])
        rest = tokens[1:]
        if prog in CHDIR:
            base = None  # later relative file names point somewhere this hook cannot be sure of
            continue
        if re.fullmatch(r"python[0-9.]*", prog) and rest[:2] == ["-m", "pip"]:
            prog, rest = "pip", rest[2:]
        uv_dir = False
        if prog == "uv":
            rest, lead = uv_hoist(rest)
            uv_dir = any(t.split("=", 1)[0] in UV_LOCATION_FLAGS for t in lead + rest) or \
                bool(set(env) & UV_LOCATION_ENV)
            if rest[:1] == ["sync"]:
                rest = rest + lead  # the location check reads them
        uv_pip = prog == "uv" and rest[:1] == ["pip"]
        if uv_pip:
            prog, rest = "pip", rest[1:]
        if prog in ("pnpm", "yarn", "poetry", "composer"):
            rest = hoist_subcommand(rest, poetry=prog == "poetry", composer=prog == "composer")
        if prog == "bundle" and (not rest or rest[0].startswith("-")):
            if set(rest) & BUNDLE_NOT_INSTALL:
                continue  # `bundle --version`
            rest = [""] + rest  # Thor's default command is install
        sub = rest[0] if rest else ""
        args = rest[1:]
        before = len(skipped)
        if prog == "npm" and (sub == "ci" or (sub in ("install", "i", "in") and not package_args(args))):
            seen = True
            from_npm_lock(base, args, found, skipped)
        elif (prog == "pnpm" and sub in ("install", "i") and not package_args(args)) or \
                (prog == "yarn" and sub in ("", "install")):
            seen = True
            from_pnpm_yarn_lock(prog, base, args, found, skipped)
        elif prog == "poetry" and sub in ("install", "sync"):
            seen = True
            from_poetry_lock(base, args, found, skipped)
        elif prog == "uv" and sub == "sync":
            seen = True
            from_uv_lock(base, args, env, found, skipped)
        elif prog == "pipenv" and (sub == "sync" or (sub == "install" and not any(
                f is None or f in ("-r", "--requirements", "-e", "--editable")
                for _, f in positional(args, PIPENV_VALUE_FLAGS)))):
            seen = True
            from_pipenv_lock(sub, base, args, env, found, skipped)
        elif prog == "pipenv" and sub == "install":
            seen = True  # named packages or a requirements file: pipenv adds them and re-locks
            named = positional(args, PIPENV_VALUE_FLAGS)
            pypi_specs([x for x, f in named if f is None], found, skipped)
            from_requirements(base, [x for x, f in named if f in ("-r", "--requirements")], found, skipped)
            for x, f in named:
                if f in ("-e", "--editable"):
                    skipped.append(("PyPI", x, "editable package, not checked"))
        elif prog == "composer" and (sub == "i" or (len(sub) >= 3 and "install".startswith(sub))):
            seen = True
            from_composer_lock(base, args, env, found, skipped)
        elif prog == "bundle" and (sub in ("", "i") or (len(sub) >= 3 and "install".startswith(sub))):
            seen = True
            from_bundle_lock(base, args, env, found, skipped)
        elif (prog == "composer" and (sub == "u" or (len(sub) >= 2 and ("update".startswith(sub) or
                                                                       "upgrade".startswith(sub))))) or \
                (prog == "bundle" and sub and "update".startswith(sub)):  # measured: composer u/up/upd/upg, bundle u/up
            seen = True
            skipped.append(("Packagist", "composer.lock", UPDATE_NOTE) if prog == "composer"
                           else ("RubyGems", "Gemfile.lock", UPDATE_NOTE))
        elif uv_pip and sub == "sync":
            seen = True
            files = [x for x, f in positional(args, UV_PIP_SYNC_VALUE) if f is None]
            for x in files:
                if x == "-" or x.endswith((".toml", ".py", ".cfg")):
                    skipped.append(("PyPI", x, "not a requirements file, not read"))
            from_requirements(None if uv_dir else base,
                              [x for x in files if x != "-" and not x.endswith((".toml", ".py", ".cfg"))],
                              found, skipped)
        elif prog == "uv" and sub == "run":
            specs, req_files, editable = uv_run_with(args)
            if specs or req_files or editable:
                seen = True
                pypi_specs(specs, found, skipped)
                from_requirements(None if uv_dir else base, req_files, found, skipped)
                skipped.extend(("PyPI", x, "editable package, not checked") for x in editable)
        elif prog == "bun" and sub in ("install", "i") and not package_args(args):
            seen = True
            from_bun_lock(base, args, found, skipped)
        elif prog in ("npm", "pnpm", "bun") and sub in ("install", "i", "add", "in", "a"):
            seen = True
            npm_specs(args, found, skipped)
        elif prog == "yarn" and (sub == "add" or (sub == "global" and args[:1] == ["add"])):
            seen = True
            npm_specs(args[1:] if sub == "global" else args, found, skipped)
        elif re.fullmatch(r"pip[0-9.]*", prog) and sub == "install":
            seen = True
            req_files: List[str] = []
            pypi_specs(args, found, skipped, req_files)
            from_requirements(None if uv_dir else base, req_files, found, skipped)  # uv --directory
        elif (prog in ("uv", "poetry") and sub == "add") or (prog == "pipx" and sub == "install"):
            seen = True
            pypi_specs(args, found, skipped)
        elif prog == "go" and sub in ("get", "install"):
            seen = True
            go_specs(args, found, skipped)
        elif prog == "cargo" and sub in ("add", "install"):
            seen = True
            cargo_specs(sub, args, found, skipped)
        elif prog == "gem" and sub == "install":
            seen = True
            gem_specs(args, found, skipped)
        elif prog == "composer" and sub == "require":
            seen = True
            composer_specs(args, found, skipped)
        elif prog in ("npx", "bunx") or (prog == "npm" and sub in ("exec", "x")) or \
                (prog in ("pnpm", "yarn") and sub == "dlx") or (prog == "bun" and sub == "x"):
            seen = True
            npm_specs(run_specs(rest if prog in ("npx", "bunx") else args, NPX_SPEC_FLAGS, NPX_VALUE_FLAGS),
                      found, skipped)
        elif prog == "uvx" or (prog == "uv" and sub == "tool" and args[:1] == ["run"]) or \
                (prog == "pipx" and sub == "run"):
            seen = True
            run_args = rest if prog == "uvx" else (args[1:] if prog == "uv" else args)
            pypi_specs([uvx_to_pip(x) for x in run_specs(run_args, UVX_SPEC_FLAGS, UVX_VALUE_FLAGS)],
                       found, skipped)
        elif prog == "uv" and sub == "tool" and args[:1] == ["install"]:
            seen = True
            pypi_specs([uvx_to_pip(x) for x in args[1:]], found, skipped)
        if versionless is not None:
            # A name of "" stands for everything the command installs: unpinned requirement
            # lines, or a lockfile an update rewrites.
            versionless.extend(Versionless(prog, sub, base, args, env, eco, name if why == "no exact version" else "")
                               for eco, name, why in skipped[before:]
                               if why in ("no exact version", UPDATE_NOTE) or
                               why.endswith("line(s) without an exact version"))
    unique = list(dict.fromkeys(found))
    return unique, list(dict.fromkeys(skipped)), seen


# ---------------------------------------------------------------- API

class CheckError(Exception):
    """The check did not run; the message is safe to show (no key, no input). `advice`, when
    set, is one sentence for Claude on what to do about it (said once per command)."""

    def __init__(self, message: str, advice: Optional[str] = None) -> None:
        super().__init__(message)
        self.advice = advice


def limit_error(exc: urllib.error.HTTPError, keyed: bool) -> CheckError:
    """HTTP 429: the hourly limit. The API's Retry-After says when the next slot frees."""
    wait = str(exc.headers.get("Retry-After") or "").strip() if exc.headers is not None else ""
    when = ""
    if wait.isascii() and wait.isdigit() and len(wait) <= 6:
        minutes = max(1, -(-int(wait) // 60))
        when = f" The next check is possible in about {minutes} minute{'s' if minutes != 1 else ''}."
    if keyed:
        return CheckError("the hourly limit of this API key was reached",
                          "CyberDetails: the hourly limit of the API key in the api_key option was reached, so installs "
                          "are not checked until it frees up." + when + " Tell the user.")
    return CheckError("the hourly check limit for this IP address was reached",
                      "CyberDetails: the anonymous hourly limit for this IP address was reached, so installs are "
                      "not checked until it frees up." + when + f" A free API key has its own, higher limit: "
                      f"write to {CONTACT} to ask for one, then set it in the plugin's api_key option "
                      "(`claude plugin configure cdguard@cyberdetails`). "
                      "Tell the user.")


def api_base() -> str:
    """HTTPS required; plain HTTP only to loopback (local development)."""
    raw = os.environ.get("CD_API_URL", "").strip() or DEFAULT_API
    p = urlsplit(raw)
    if p.scheme not in ("https", "http") or not p.hostname or p.username or p.password \
            or p.query or p.fragment:
        raise CheckError("CD_API_URL is not a valid API base URL")
    if p.scheme == "http":
        try:
            local = p.hostname == "localhost" or ipaddress.ip_address(p.hostname).is_loopback
        except ValueError:
            local = False
        if not local:
            raise CheckError("CD_API_URL must use https (plain http only for localhost)")
    return f"{p.scheme}://{p.netloc}{p.path.rstrip('/')}"


def headers() -> Dict[str, str]:
    h = {"Content-Type": "application/json", "Accept": "application/json",
         "User-Agent": f"cdguard/{VERSION}"}
    # The plugin's api_key option (userConfig, sensitive): Claude Code exports it to the hook.
    key = os.environ.get("CLAUDE_PLUGIN_OPTION_API_KEY", "").strip()  # KEY_ENV, written out
    if key:
        if len(key) > 200 or any(ord(c) < 0x21 or ord(c) > 0x7e for c in key):
            raise CheckError("the api_key option is not a valid key (value not shown)")
        h["CD-API-KEY"] = key
    return h


def query(base: str, packages: List[Package], timeout: float = TIMEOUT_SECONDS) -> dict:
    body = json.dumps({"packages": [{"ecosystem": e, "name": n, "version": v} for e, n, v in packages],
                       "block_at": "known_exploited", "block_unknown": False}).encode("utf-8")
    h = headers()
    req = urllib.request.Request(base + QUERY_PATH, data=body, method="POST", headers=h)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read(MAX_RESPONSE_BYTES).decode("utf-8"))
    except urllib.error.HTTPError as exc:
        if exc.code == 429:
            raise limit_error(exc, "CD-API-KEY" in h) from None
        if exc.code == 401 and "CD-API-KEY" in h:  # the key is wrong; the next batches would be refused too
            raise CheckError("the API key in the api_key option was refused",
                             "CyberDetails: the API refused the key in the plugin's api_key option (HTTP 401), so "
                             "installs are not checked. Tell the user to correct it with `claude plugin configure "
                             f"cdguard@cyberdetails`, or to write to {CONTACT} for a new one.") from None
        raise CheckError(f"the CyberDetails API answered HTTP {exc.code}") from None
    except (urllib.error.URLError, TimeoutError, OSError):
        raise CheckError("the CyberDetails API could not be reached") from None
    except (UnicodeDecodeError, ValueError):
        raise CheckError("the CyberDetails API returned a response that is not JSON") from None
    if not isinstance(data, dict) or not isinstance(data.get("packages"), list):
        raise CheckError("the CyberDetails API response has no package list")
    return data


def plain(value: object, limit: int = 100) -> Optional[str]:
    """Server text -> one printable line: control and format characters (ANSI
    escapes, bidi overrides) removed."""
    if not isinstance(value, str):
        return None
    text = "".join(ch for ch in value if unicodedata.category(ch) not in ("Cc", "Cf", "Zl", "Zp"))
    text = " ".join(text.split())[:limit]
    return text or None


# ---------------------------------------------------------------- decision

def label(pkg: Package) -> str:
    eco, name, version = pkg
    sep = "==" if eco == "PyPI" else "@"
    return f"{name}{sep}{version} ({eco})"


def summarise(base: str, pkg: Package, row: dict, cause: str) -> str:
    """One line per package. `cause` names the findings that decided it:
    "blocked" (known exploited / malicious) or "high"."""
    findings = [f for f in row.get("findings") or [] if isinstance(f, dict)]
    deciding = [f for f in findings if (f.get("blocked") is True if cause == "blocked"
                                        else f.get("urgency") == "high")]
    ids, pages = [], []
    for f in deciding:
        fid = next((c for c in (f.get("cves") or []) if isinstance(c, str) and CVE_ID.match(c)), None) \
            or (f.get("id") if isinstance(f.get("id"), str) and ADVISORY_ID.match(f["id"]) else None)
        if fid and fid not in ids:
            ids.append(fid)
        page = f.get("path")
        if isinstance(page, str) and CVE_PAGE.match(page) and len(pages) < 2:
            pages.append(base + page)
    total = row.get("findings_total") if isinstance(row.get("findings_total"), int) else len(findings)
    text = label(pkg) + ": "
    if row.get("remove") is True:
        text += "known malicious package"
    elif any(f.get("urgency") == "malicious_package" for f in deciding):
        text += "compromised release (shipped malware)"
    elif cause == "blocked":
        text += "known exploited"
    else:
        text += "high risk"
    if ids:
        text += " " + ", ".join(ids[:3]) + (f" and {len(ids) - 3} more" if len(ids) > 3 else "")
    text += f" ({total} finding{'s' if total != 1 else ''} in total)"
    if row.get("remove") is True:
        text += ". Remove it; do not install any version"
    else:
        target = plain(row.get("upgrade_to"))
        if target:
            text += f". Use {target} or later"
        elif row.get("unfixed"):
            text += ". No fixed version is published"
    if pages:
        text += ". Details: " + " ".join(pages)
    return text


MAX_LISTED = 10  # findings named in one reason; the rest are counted


def listed(lines: List[str]) -> List[str]:
    return lines[:MAX_LISTED] + ([f"and {len(lines) - MAX_LISTED} more package(s)"] if len(lines) > MAX_LISTED else [])


def check(packages: List[Package], notes: List[str]) -> Tuple[List[str], List[str]]:
    """Asks the API about `packages`: (blocked lines, high-risk lines); what could not be
    checked is appended to `notes`."""
    over = packages[MAX_PACKAGES:]
    packages = packages[:MAX_PACKAGES]
    if over:
        notes.append(f"{len(over)} package(s) over the per-command limit of {MAX_PACKAGES}, not checked")
    blocked: List[str] = []
    high: List[str] = []
    if packages:
        rows: Dict[Tuple[object, object], dict] = {}
        failed: List[Package] = []
        advice: Optional[str] = None
        started = time.monotonic()
        base = DEFAULT_API
        for i in range(0, len(packages), BATCH):
            chunk = packages[i:i + BATCH]
            left = DEADLINE_SECONDS - (time.monotonic() - started)
            try:
                if left < 1:
                    raise CheckError("the time limit for the check ran out")
                base = api_base()
                data = query(base, chunk, min(TIMEOUT_SECONDS, left))
            except CheckError as exc:
                reason, advice = str(exc), exc.advice or advice
                if exc.advice:  # the hourly limit: the next batches would be refused too
                    failed += packages[i:]
                    break
                failed += chunk
                continue
            for r in data["packages"]:
                if isinstance(r, dict):
                    rows[(r.get("name"), r.get("version"))] = r
        unchecked = [f"{label(p)}: not checked, {reason}" for p in failed]
        failed_set = set(failed)
        for pkg in packages:
            if pkg in failed_set:
                continue
            row = rows.get((pkg[1], pkg[2]))
            if row is None:
                unchecked.append(f"{label(pkg)}: missing from the API answer, not checked")
                continue
            findings = [f for f in row.get("findings") or [] if isinstance(f, dict)]
            if row.get("remove") is True or any(f.get("blocked") is True for f in findings):
                blocked.append(summarise(base, pkg, row, "blocked"))
            elif any(f.get("urgency") == "high" for f in findings):
                high.append(summarise(base, pkg, row, "high"))
            elif row.get("status") in ("unverified", "not_checked"):
                unchecked.append(f"{label(pkg)}: the version could not be compared, not verified")
        notes += listed(unchecked)
        if advice:
            notes.append(advice)
    return blocked, high


def decide(command: str, cwd: Optional[str] = None) -> Optional[dict]:
    """Hook output for one Bash command, or None to stay silent."""
    packages, skipped, seen = install_targets(command, cwd)
    if not seen:
        return None
    notes = [f"{n} ({e}): {r}" if e else f"{n}: {r}" for e, n, r in skipped]
    blocked, high = check(packages, notes)
    context = None
    if notes:
        context = ("cdguard did not check everything: " + "; ".join(notes)
                   + ". An unchecked package is not a clean result; `cdgate scan` on the lockfile "
                     "checks the full dependency tree.")
        if any(why == "no exact version" or why.endswith("line(s) without an exact version")
               for _, _, why in skipped):
            context += " A package without an exact version is checked right after the install, at the version it got."
    if blocked:
        reason = ("CyberDetails blocked this install. " + " | ".join(listed(blocked))
                  + (" | Also high risk: " + " | ".join(listed(high)) if high else ""))
        decision = {"permissionDecision": "deny", "permissionDecisionReason": reason}
    elif high:
        reason = "CyberDetails: high-risk vulnerabilities. " + " | ".join(listed(high)) + ". Install anyway?"
        decision = {"permissionDecision": "ask", "permissionDecisionReason": reason}
    elif context:
        decision = {}
    else:
        return None
    out = {"hookEventName": "PreToolUse", **decision}
    if context:
        out["additionalContext"] = context
    return {"hookSpecificOutput": out}


# ---------------------------------------------------------------- after the install

class Versionless(NamedTuple):
    """An install that named a package without an exact version (`npm install express`)."""
    prog: str
    sub: str
    base: Optional[str]
    args: List[str]
    env: Dict[str, str]
    eco: str
    name: str


ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
# Output lines measured in disposable containers: pip 24, uv 0.9.9, poetry 2.1.3, pipx, pnpm 9.15,
# yarn 1.22, bun 1.1 (2026-12-11); go 1.27, cargo 1.100, gem 3.5 (Ruby 3.3), composer 2 (2026-12-13).
# Each lists packages this install put in place.
PIP_INSTALLED = re.compile(r"^Successfully installed (.+)$")  # gem writes the same words, one gem per line
PIP_SATISFIED = re.compile(r"^Requirement already satisfied: ([A-Za-z0-9][A-Za-z0-9._-]*) in .* \(([^\s()]+)\)$")
UV_INSTALLED = re.compile(r"^ \+ ([A-Za-z0-9][A-Za-z0-9._-]*)==([^\s]+)$")
POETRY_INSTALLED = re.compile(r"^\s*- (?:Installing|Updating|Downgrading) ([A-Za-z0-9][A-Za-z0-9._-]*) "
                              r"\((?:[^()]* -> )?([^\s()]+)\)$")
PIPX_INSTALLED = re.compile(r"^\s*installed package ([A-Za-z0-9][A-Za-z0-9._-]*) ([^\s,]+),")
PNPM_ADDED = re.compile(r"^\+ ((?:@[^/\s]+/)?[^@\s]+) ([^\s]+)(?: \(.*\))?$")
YARN_ADDED = re.compile(r"^(?:info )?[\u2514\u251c]\u2500 ((?:@[^/\s]+/)?[^@\s]+)@([^\s]+)$")
BUN_ADDED = re.compile(r"^installed ((?:@[^/\s]+/)?[^@\s]+)@([^\s]+)")
GO_GOT = re.compile(r"^go: (?:added|upgraded|downgraded) ([^\s]+) (?:v[^\s]+ => )?(v[^\s]+)$")
CARGO_LOCKED = re.compile(r"^\s+(?:Adding|Updating|Downgrading) ([A-Za-z][A-Za-z0-9_-]*) v([^\s]+)(?: -> v([^\s]+))?$")
CARGO_INSTALLED = re.compile(r"^\s*(?:(?:Installed|Ignored) package `|Replaced package `[^`]*` with `)"
                             r"([A-Za-z][A-Za-z0-9_-]*) v([^\s`]+)`")
COMPOSER_LOCKED = re.compile(r"^\s*- (?:Locking|Installing|Upgrading|Downgrading) ([^\s()]+) "
                             r"\((?:[^()]* => )?([^\s()]+)\)")
NPM_LOCATION_POST = NPM_LOCATION_FLAGS | {"-g", "--global", "--location"}


def canonical(name: str) -> str:
    """PEP 503 name: `Flask_Cors` and `flask-cors` are one project."""
    return re.sub(r"[-_.]+", "-", name).lower()


def same_package(eco: str, wanted: str, got: str) -> bool:
    """Whether `got` (from a lockfile or the tool's output) is the package the command named."""
    if eco == "PyPI":
        return canonical(wanted) == canonical(got)
    if eco == "crates.io":  # crates.io: case and -/_ do not tell two crates apart
        return wanted.lower().replace("-", "_") == got.lower().replace("-", "_")
    if eco == "Go":  # `go get example.com/m/sub` names a package of module example.com/m
        return wanted == got or wanted.startswith(got + "/")
    if eco == "Packagist":
        return wanted.lower() == got.lower()
    return wanted == got


def gem_token(token: str) -> Optional[Tuple[str, str]]:
    """`nokogiri-1.19.7-aarch64-linux-gnu` -> (nokogiri, 1.19.7): the first dash-separated part
    that is a version ends the name; a platform may follow it."""
    parts = token.split("-")
    for i in range(1, len(parts)):
        if GEM_EXACT.match(parts[i]):
            name = "-".join(parts[:i])
            return (name, parts[i]) if GEM_NAME.match(name) else None
    return None


def installed_from_output(output: str) -> Tuple[List[Package], List[Package]]:
    """(packages the output says were installed, packages it says were already there)."""
    new: List[Package] = []
    present: List[Package] = []
    valid = {"PyPI": lambda n, v: PYPI_NAME.match(n) and PYPI_EXACT.match(v),
             "npm": lambda n, v: NPM_NAME.match(n) and NPM_EXACT.match(v),
             "Go": lambda n, v: GO_MODULE.match(n) and GO_EXACT.match(v),
             "crates.io": lambda n, v: CRATE_NAME.match(n) and SEMVER_EXACT.match(v),
             "Packagist": lambda n, v: COMPOSER_NAME.match(n) and COMPOSER_EXACT.match(v)}
    for line in go_lines(ANSI.sub("", output)):
        m = PIP_INSTALLED.match(line)
        if m:
            tokens = m.group(1).split()
            for token in tokens:
                name, _, version = token.rpartition("-")
                if valid["PyPI"](name, version):
                    new.append(("PyPI", name, version))
            gem = gem_token(tokens[0]) if len(tokens) == 1 else None
            if gem:
                new.append(("RubyGems",) + gem)
            continue
        m = PIP_SATISFIED.match(line)
        if m:
            present.append(("PyPI", m.group(1), m.group(2)))
            continue
        for rx, eco in ((UV_INSTALLED, "PyPI"), (POETRY_INSTALLED, "PyPI"), (PIPX_INSTALLED, "PyPI"),
                        (PNPM_ADDED, "npm"), (YARN_ADDED, "npm"), (BUN_ADDED, "npm"), (GO_GOT, "Go"),
                        (CARGO_LOCKED, "crates.io"), (CARGO_INSTALLED, "crates.io"), (COMPOSER_LOCKED, "Packagist")):
            m = rx.match(line)
            if m is None:
                continue
            name, version = m.group(1), (m.group(3) if rx is CARGO_LOCKED and m.group(3) else m.group(2))
            if valid[eco](name, version):
                new.append((eco, name, version.lstrip("v") if eco == "npm" else version))
            break
    return new, present


def locked_versions(v: Versionless) -> Optional[List[Package]]:
    """The named package's versions (every package when no name is given) in the project's
    lockfile after the install; None when no lockfile applies (another directory, a global
    install, no lockfile)."""
    if v.base is None:
        return None
    flags = {a.split("=", 1)[0] for a in v.args}

    def mine(pkgs: Optional[List[Package]]) -> Optional[List[Package]]:
        if pkgs is None:
            return None
        hits = [p for p in pkgs if not v.name or same_package(v.eco, v.name, p[1])]
        if v.eco == "Go" and v.name and hits:  # the longest module path is the one that holds the package
            longest = max(len(p[1]) for p in hits)
            hits = [p for p in hits if len(p[1]) == longest]
        return hits

    if v.eco == "npm":
        if flags & NPM_LOCATION_POST or (v.prog == "pnpm" and flags & PNPM_LOCATION_FLAGS) or \
                (v.prog == "yarn" and (flags & YARN_LOCATION_FLAGS or v.sub == "global")):
            return None
        if v.prog == "bun":
            if flags & BUN_LOCATION_FLAGS:
                return None
            data, _ = read_local_bytes(v.base, "bun.lock")
            result = bun_lock_packages(data, True) if data is not None else None
            return None if result is None else mine(result[0])
        files = {"npm": ("npm-shrinkwrap.json", "package-lock.json"), "pnpm": ("pnpm-lock.yaml",),
                 "yarn": ("yarn.lock",)}.get(v.prog, ())
        for name in files:
            text, _ = read_local(v.base, name)
            if text is None:
                continue
            return mine(npm_lock_packages(text, True) if v.prog == "npm" else
                        pnpm_lock_packages(text, True) if v.prog == "pnpm" else yarn_lock_packages(text))
        return None
    if (v.prog, v.sub) == ("cargo", "add"):
        if "--manifest-path" in flags:
            return None
        text, _ = read_local(v.base, "Cargo.lock")
        return None if text is None else mine(cargo_lock_packages(text)[0])
    if (v.prog, v.sub) == ("go", "get"):
        if flags & {"-C", "-modfile"} or "-modfile" in v.env.get("GOFLAGS", ""):
            return None
        text, _ = read_local(v.base, "go.mod")
        return None if text is None else mine(go_mod_packages(text))
    if v.prog == "composer":  # `require` and the update forms
        if composer_elsewhere(v.base, v.args, v.env) or "--no-update" in flags:
            return None
        text, _ = read_local(v.base, "composer.lock")
        dev = v.sub == "require" or ("--no-dev" not in flags and v.env.get("COMPOSER_NO_DEV") != "1")
        result = composer_lock_packages(text, dev) if text is not None else None
        return None if result is None else mine(result[0])
    if v.prog == "bundle":
        if bundle_elsewhere(v.base, v.args, v.env, bundle_config(v.base)):
            return None
        text, _ = read_local(v.base, "Gemfile.lock")
        result = gemfile_lock_packages(text) if text is not None else None
        return None if result is None else mine(result[0])
    readers = {("uv", "add"): ("uv.lock", lambda t: (uv_lock_packages(t, True) or (None,))[0]),
               ("poetry", "add"): ("poetry.lock", poetry_lock_packages),
               ("pipenv", "install"): ("Pipfile.lock", lambda t: (pipfile_lock_packages(t, True) or (None,))[0])}
    entry = readers.get((v.prog, v.sub))
    if entry is None or flags & UV_LOCATION_FLAGS or set(v.env) & (UV_LOCATION_ENV | {"PIPENV_PIPFILE"}) or \
            any(poetry_option(a)[0] == "location" for a in v.args if v.prog == "poetry"):
        return None
    text, _ = read_local(v.base, entry[0])
    return mine(entry[1](text)) if text is not None else None


def after_install(command: str, cwd: Optional[str], output: str, event: str) -> Optional[dict]:
    """After a Bash command ran: the versions its versionless installs put in place, checked."""
    versionless: List[Versionless] = []
    checked_before, _, seen = install_targets(command, cwd, versionless)
    if not seen or not versionless:
        return None
    ecosystems = {v.eco for v in versionless}  # `Successfully installed x-1.0` is pip's and gem's line
    new, present = installed_from_output(output)
    new = [p for p in new if p[0] in ecosystems]
    present = [p for p in present if p[0] in ecosystems]
    found: List[Package] = list(new)
    notes: List[str] = []
    for v in versionless:
        mine = [p for p in new + present if p[0] == v.eco and (not v.name or same_package(v.eco, v.name, p[1]))]
        locked = locked_versions(v) or []
        if not mine and not locked:
            notes.append(f"{v.name} ({v.eco}): the installed version could not be determined "
                         "(no lockfile here and no version in the output), not checked" if v.name else
                         f"{v.eco}: the versions this command installed could not be determined "
                         "(no lockfile here and no versions in the output), not checked")
        found += mine + locked
    found = [p for p in dict.fromkeys(found) if p not in set(checked_before)]
    blocked, high = check(found, notes) if found else ([], [])
    lines = []
    if blocked:
        lines.append("CyberDetails: the install that just ran put in place " + " | ".join(listed(blocked))
                     + ". It is installed now: replace it with the fixed version (or remove it) before going on, "
                       "and tell the user.")
    if high:
        lines.append("CyberDetails: high-risk versions were installed: " + " | ".join(listed(high))
                     + ". Tell the user.")
    if notes:
        lines.append("CyberDetails could not check everything after the install: " + "; ".join(notes) + ".")
    if not lines:
        return None
    out: dict = {}
    if blocked and event == "PostToolUse":
        out["decision"] = "block"  # shown to Claude beside the result; the context then carries the rest
        out["reason"] = lines.pop(0)
    if lines:
        out["hookSpecificOutput"] = {"hookEventName": event, "additionalContext": " ".join(lines)}
    return out


def main() -> int:
    try:
        event = json.load(sys.stdin)
    except (ValueError, UnicodeDecodeError):
        return 0
    if not isinstance(event, dict) or event.get("tool_name") != "Bash":
        return 0
    command = (event.get("tool_input") or {}).get("command")
    if not isinstance(command, str):
        return 0
    cwd = event.get("cwd")
    cwd = cwd if isinstance(cwd, str) else None
    name = event.get("hook_event_name")
    if name in ("PostToolUse", "PostToolUseFailure"):
        response = event.get("tool_response")
        output = event.get("error") if name == "PostToolUseFailure" else \
            (response.get("stdout") if isinstance(response, dict) else None)
        result = after_install(command, cwd, output if isinstance(output, str) else "", name)
    else:
        result = decide(command, cwd)
    if result is not None:
        json.dump(result, sys.stdout)
    return 0


if __name__ == "__main__":
    sys.exit(main())
