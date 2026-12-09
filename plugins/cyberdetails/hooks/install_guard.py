#!/usr/bin/env python3
"""CyberDetails install guard: a Claude Code PreToolUse hook for Bash.

Before Claude runs a package install that names an exact version
(`npm install lodash@4.17.20`, `pip install requests==2.19.0`,
`go get example.com/mod@v1.2.3`, ...), the hook asks the public CyberDetails
API whether that version has a known vulnerability. Only ecosystem, package
name and version leave the machine: never the command, a path, file contents
or the environment.

- Known-exploited vulnerability or known malicious package: the call is
  denied and Claude is told why and which version to use instead.
- High-urgency vulnerability: the user is asked to confirm.
- Anything else runs. Packages that were not checked (no exact version, a
  requirements file, an API that could not be reached) are listed for Claude,
  so a missing check never reads as a clean one.

The hook fails open: a crash or a timeout lets the command run, as Claude Code
does for any hook that exits with a code other than 0 or 2. Standard library
only; nothing is written to disk.
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import shlex
import sys
import unicodedata
import urllib.error
import urllib.request
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlsplit

VERSION = "0.1.0"
DEFAULT_API = "https://cyberdetails.org"
QUERY_PATH = "/api/v1/sca/query"
TIMEOUT_SECONDS = 8
MAX_PACKAGES = 50
MAX_RESPONSE_BYTES = 4 * 1024 * 1024

# Cheap pre-check: commands that cannot be an install never reach the parser.
INSTALL_HINT = re.compile(r"\b(npm|npx|pnpm|yarn|bun|bunx|pip[0-9.]*|uv|uvx|poetry|pipx|go|cargo|gem|composer)\b")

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

# Server text that is echoed back to Claude or the user.
CVE_ID = re.compile(r"^CVE-\d{4}-\d{4,}$")
ADVISORY_ID = re.compile(r"^[A-Z][A-Z0-9]{1,15}-[A-Za-z0-9._-]{1,48}$")  # GHSA-, PYSEC-, GO-, MAL-, ...
CVE_PAGE = re.compile(r"^/cve/CVE-\d{4}-\d{4,}$")

NPM_VALUE_FLAGS = {"--prefix", "--registry", "--tag", "-w", "--workspace", "--filter", "-C", "--dir",
                   "--cache", "--userconfig", "--omit", "--include", "--install-strategy"}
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


def pypi_specs(args: List[str], found: List[Package], skipped: List[Unchecked]) -> None:
    for spec, flag in positional(args, PIP_VALUE_FLAGS):
        if flag in ("-r", "--requirement", "-c", "--constraint"):
            skipped.append(("PyPI", spec, "requirements file not read"))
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


def uvx_to_pip(spec: str) -> str:
    """uvx takes `ruff@0.4.4` as well as `ruff==0.4.4`."""
    if "==" not in spec and "@" in spec and "://" not in spec:
        name, _, version = spec.partition("@")
        return f"{name}=={version}"
    return spec


def install_targets(command: str) -> Tuple[List[Package], List[Unchecked], bool]:
    """(packages to query, packages not checked, whether an install was seen)."""
    found: List[Package] = []
    skipped: List[Unchecked] = []
    if not INSTALL_HINT.search(command):
        return found, skipped, False
    commands = simple_commands(command)
    if commands is None:
        return found, [("", "the command", "could not be parsed")], True
    seen = False
    for raw in commands:
        tokens = strip_prefixes(raw)
        if not tokens:
            continue
        prog = os.path.basename(tokens[0])
        rest = tokens[1:]
        if re.fullmatch(r"python[0-9.]*", prog) and rest[:2] == ["-m", "pip"]:
            prog, rest = "pip", rest[2:]
        if prog == "uv" and rest[:1] == ["pip"]:
            prog, rest = "pip", rest[1:]
        sub = rest[0] if rest else ""
        args = rest[1:]
        if prog in ("npm", "pnpm", "bun") and sub in ("install", "i", "add", "in", "a"):
            seen = True
            npm_specs(args, found, skipped)
        elif prog == "yarn" and (sub == "add" or (sub == "global" and args[:1] == ["add"])):
            seen = True
            npm_specs(args[1:] if sub == "global" else args, found, skipped)
        elif re.fullmatch(r"pip[0-9.]*", prog) and sub == "install":
            seen = True
            pypi_specs(args, found, skipped)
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
    unique = list(dict.fromkeys(found))
    return unique, list(dict.fromkeys(skipped)), seen


# ---------------------------------------------------------------- API

class CheckError(Exception):
    """The check did not run; the message is safe to show (no key, no input)."""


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
         "User-Agent": f"cyberdetails-claude-plugin/{VERSION}"}
    key = os.environ.get("CD_API_KEY", "").strip()
    if key:
        if len(key) > 200 or any(ord(c) < 0x21 or ord(c) > 0x7e for c in key):
            raise CheckError("CD_API_KEY is not a valid key (value not shown)")
        h["CD-API-KEY"] = key
    return h


def query(base: str, packages: List[Package]) -> dict:
    body = json.dumps({"packages": [{"ecosystem": e, "name": n, "version": v} for e, n, v in packages],
                       "block_at": "known_exploited", "block_unknown": False}).encode("utf-8")
    req = urllib.request.Request(base + QUERY_PATH, data=body, method="POST", headers=headers())
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT_SECONDS) as resp:
            data = json.loads(resp.read(MAX_RESPONSE_BYTES).decode("utf-8"))
    except urllib.error.HTTPError as exc:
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


def decide(command: str) -> Optional[dict]:
    """Hook output for one Bash command, or None to stay silent."""
    packages, skipped, seen = install_targets(command)
    if not seen:
        return None
    notes = [f"{n} ({e}): {r}" if e else f"{n}: {r}" for e, n, r in skipped]
    over = packages[MAX_PACKAGES:]
    packages = packages[:MAX_PACKAGES]
    notes += [f"{label(p)}: over the per-command limit of {MAX_PACKAGES}" for p in over]
    blocked: List[str] = []
    high: List[str] = []
    if packages:
        try:
            base = api_base()
            data = query(base, packages)
        except CheckError as exc:
            notes += [f"{label(p)}: not checked, {exc}" for p in packages]
        else:
            rows = {}
            for r in data["packages"]:
                if isinstance(r, dict):
                    rows[(r.get("name"), r.get("version"))] = r
            for pkg in packages:
                row = rows.get((pkg[1], pkg[2]))
                if row is None:
                    notes.append(f"{label(pkg)}: missing from the API answer, not checked")
                    continue
                findings = [f for f in row.get("findings") or [] if isinstance(f, dict)]
                if row.get("remove") is True or any(f.get("blocked") is True for f in findings):
                    blocked.append(summarise(base, pkg, row, "blocked"))
                elif any(f.get("urgency") == "high" for f in findings):
                    high.append(summarise(base, pkg, row, "high"))
                elif row.get("status") in ("unverified", "not_checked"):
                    notes.append(f"{label(pkg)}: the version could not be compared, not verified")
    context = None
    if notes:
        context = ("CyberDetails install guard did not check everything: " + "; ".join(notes)
                   + ". An unchecked package is not a clean result; `cdgate scan` on the lockfile "
                     "checks the full dependency tree.")
    if blocked:
        reason = ("CyberDetails blocked this install. " + " | ".join(blocked)
                  + (" | Also high risk: " + " | ".join(high) if high else ""))
        decision = {"permissionDecision": "deny", "permissionDecisionReason": reason}
    elif high:
        reason = "CyberDetails: high-risk vulnerabilities. " + " | ".join(high) + ". Install anyway?"
        decision = {"permissionDecision": "ask", "permissionDecisionReason": reason}
    elif context:
        decision = {}
    else:
        return None
    out = {"hookEventName": "PreToolUse", **decision}
    if context:
        out["additionalContext"] = context
    return {"hookSpecificOutput": out}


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
    result = decide(command)
    if result is not None:
        json.dump(result, sys.stdout)
    return 0


if __name__ == "__main__":
    sys.exit(main())
