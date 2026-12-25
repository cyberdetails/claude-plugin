# cdguard: CyberDetails plugin for Claude Code

Stops Claude from installing a package version with a known-exploited
vulnerability, checks the project's existing dependencies on request, and gives
Claude the public CyberDetails vulnerability database as an MCP connector.

## Install

In Claude Code 2.1.275 or later:

```
/plugin install cdguard --marketplace cyberdetails/claude-plugin
```

On older versions:

```
/plugin marketplace add cyberdetails/claude-plugin
/plugin install cdguard@cyberdetails
```

Until version 0.9.0 the plugin was named `cyberdetails`. An install under that
name becomes `cdguard` by itself: run `/plugin marketplace update cyberdetails`
and start Claude Code again. If it then says the plugin is not cached, run
`/reload-plugins`.

## What it does

**Install guard** (a `PreToolUse` hook on Bash). Before Claude runs an install,
the hook asks the CyberDetails API about every exact package version it is
about to install, whether named on the command line or read from a file:

| Result | What happens |
|---|---|
| Known-exploited vulnerability (CISA / VulnCheck KEV, active exploitation), a malicious package, or a compromised release that shipped malware | The command is blocked. Claude is told the advisory and the version to use instead (for a malicious package: remove it). |
| High-urgency vulnerability | You are asked to confirm. |
| Lower urgency, or no known vulnerability | The command runs. |
| Not checked (a lockfile the hook does not read, the API could not be reached) | The command runs, and Claude is told what was not checked. |
| No exact version (`npm install express`) | The command runs; the version it got is checked right after it (see below). |

Recognised installs: `npm`/`pnpm`/`bun install|add`, `yarn add`, `pip install`
(also `python -m pip`, `uv pip`), `uv add`, `poetry add`, `pipx install`,
`go get|install`, `cargo add|install`, `gem install`, `composer require`,
`uv run --with`, and packages run without installing: `npx`, `npm exec`,
`pnpm dlx`, `yarn dlx`, `bunx`, `bun x`, `uvx`, `uv tool run|install`,
`pipx run`. `composer update` and `bundle update` are checked right after they
run (see below).
Installs from a file are read on your machine with the same rules as cdgate:

- `pip install -r requirements.txt` and `uv pip sync requirements.txt`: every
  pinned line (`name==1.2.3`). Lines without an exact version are checked after
  the install, at the versions it printed; nested `-r` files and other source
  files (`pyproject.toml`, `setup.py`) are reported as not checked.
- `npm install` / `npm ci` without a package name: `npm-shrinkwrap.json` or
  `package-lock.json` (v1-v3), development dependencies included unless
  `--omit=dev` or `--production` is given.
- `pnpm install` without a package name: `pnpm-lock.yaml` (lockfile v5, v6 and
  v9), development dependencies included unless `--prod` is given.
- `yarn` / `yarn install`: `yarn.lock` (v1 and Berry). Every registry package
  in the file is checked; `workspace:`, `patch:`, `file:` and git entries are
  not registry packages and are skipped.
- `poetry install` / `poetry sync`: `poetry.lock` (lock format 1.1, 2.0 and
  2.1). Every package in the file is checked, including development and
  optional groups and extras.
- `uv sync`: `uv.lock`. Every package from a package index is checked,
  development groups and extras included. The project itself, workspace
  members and packages from a path, git or URL source are not sent (their
  names can be private); Claude is told how many there are. Without
  `--locked` or `--frozen`, uv may update the lockfile before installing, so
  Claude is told that packages added since it was written are not checked.
  `--upgrade`, `--script`, `--no-dev`, `--only-group`, `--package` and
  `UV_PROJECT` / `UV_NO_DEV` are reported as not read.
- Optional dependencies are always included. A lockfile is not read, and Claude
  is told so, when the command changes directory first, names another
  directory or a filter (`-C`, `--filter`, `--cwd`, `poetry --directory`,
  `--project`, `uv --directory`), or installs only part of the file (`pnpm install --dev`,
  `yarn install --production`, `poetry install --without`/`--only`).
- On Python 3.9 and 3.10, which have no TOML reader, `poetry.lock` and
  `uv.lock` are read with a small reader for the TOML they write; a file using
  other TOML (floats, dates, multi-line strings, dotted keys) is reported as
  not read.
- `pipenv sync` / `pipenv install` without a package: `Pipfile.lock`, develop
  packages with `--dev`. `composer install`: `composer.lock`, `require-dev`
  unless `--no-dev` (or `COMPOSER_NO_DEV=1`). `bundle` / `bundle install`:
  `Gemfile.lock`, every gem (the file does not mark groups). Packages from a
  path, git or URL source are not sent; Claude is told how many there are.
  `pipenv install` without `--deploy` / `--ignore-pipfile` and `bundle install`
  without `--frozen` / `--deployment` may update the lockfile first, and Claude
  is told so. Another project (`PIPENV_PIPFILE`, `composer -d`, `COMPOSER`,
  `--gemfile`, `BUNDLE_GEMFILE`), `--skip-lock`, `--categories`, `--without` and
  a directory without the manifest (these tools look in parent directories)
  are reported as not read.
- `bun install`: `bun.lock`, development dependencies included unless
  `-p` / `--production` / `--omit=dev`; nested copies and aliases are read as
  the packages they are. Workspace members and `file:`, `link:`, git and
  tarball packages are not sent. Without `--frozen-lockfile` Claude is told bun
  may update the lockfile first; `--cwd`, `-g` and `--filter` are reported as not
  read, and so is the binary `bun.lockb`.

Up to 1,000 packages per command are checked, in requests of 500. Before the
install, only exact versions are checked (`lodash@4.17.20`, `requests==2.19.0`,
`mod@v1.2.3`, `serde@=1.0.100`): a range or a tag (`express`, `^4.17.0`,
`latest`) is chosen by the package manager when it runs, and asking a public
registry first could send the name of a private package there.

**After an install without an exact version** (a `PostToolUse` hook, and
`PostToolUseFailure` for a command that failed later, as in
`npm install x && npm test`), the version it got is read on your machine and
checked:

- `npm` from `package-lock.json`, `pnpm` from `pnpm-lock.yaml` and its output,
  `yarn` from `yarn.lock` and its output, `bun` from `bun.lock` and its output;
- `pip` and `uv pip` from their output (`Successfully installed ...`,
  ` + name==version`), which also lists what the install pulled in; `uv add`,
  `poetry add` and `pipenv install` from their lockfile and output; `pipx` from
  its output;
- `go get` from its output (`go: added ...`) and `go.mod`; `cargo add` from
  `Cargo.lock` and its output, `cargo install` from its output; `gem install`
  from its output; `composer require` from `composer.lock` and its output;
- `composer update` and `bundle update`: every package in the lockfile they
  rewrote (own packages are not sent).

A known-exploited or malicious version is reported to Claude as blocking: it is
installed by then, so Claude is told to replace or remove it before going on
and to tell you. High-risk versions are reported to Claude. When the version
cannot be found (`pip install -q`, a global npm install, another directory),
Claude is told it was not checked (`go install x@latest` and `uv run --with x`
print no version). Output is read only after a command the hook recognised as
such an install. The lines read were measured in containers with each tool.

**Dependency check** (the `check-dependencies` skill). Ask Claude to check the
project's dependencies: it runs `cdgate scan`, CyberDetails' open-source
scanner, over the project's lockfiles and reports blocked and high-risk
versions with the upgrade that clears them. cdgate has no binary release;
Claude asks before installing it with `go install`.

**MCP connector** (`.mcp.json`). Search vulnerabilities, check product versions
and dependency lists, read advisory details. Read-only public data.

## What leaves your machine

For each checked package: ecosystem, name and version, sent to
`https://cyberdetails.org/api/v1/sca/query`. Never the command, a path, file
contents or environment variables. A requirements file or lockfile is read
locally and only those three fields of each package are sent. The hook writes
nothing to disk.
Privacy policy: https://cyberdetails.org/privacy

## Failure behaviour

The guard fails open. If Python 3 is missing, the API is down, or the check
takes longer than 15 seconds, the command runs. Claude is told when a package
was not checked, so a missing check is never reported as a clean one.

## Requirements and settings

- Python 3.9 or newer (`python3`). No packages to install.
- API key (optional), the plugin's `api_key` option: a free key gives a higher
  hourly limit than the anonymous 100 checks per hour per IP address (ask by
  e-mail at contact@cyberdetails.org). Claude Code asks for it when the plugin
  is enabled, or later with `claude plugin configure cdguard@cyberdetails`, and
  keeps it in its credential store; the hook reads nothing else from your
  environment for it. The key is never printed, and a key the API refuses is
  reported as such. An empty value is not saved: to remove a key, uninstall and
  reinstall the plugin. When the hourly limit is
  reached, installs run unchecked and Claude is told so, how long until the next
  check, and how to get a key.
- `CD_API_URL` (optional, for development): another API base URL. HTTPS only,
  plain HTTP only to localhost.

## Try it locally

```
claude --plugin-dir /path/to/claude-code
```

Then ask Claude to run `npm install lodash@4.17.20` in a scratch folder.

## Tests

The tests are kept out of the installed plugin. From the repository root:

```
python3 -m unittest discover -s tests
```

No network: a loopback stub stands in for the API.

## License

Apache-2.0
