<p align="center">
  <img src="docs/banner-en.png" alt="cdguard: stops Claude Code from installing exploited packages" width="100%">
</p>

<p align="center">
  <b>English</b> · <a href="README.tr.md">Türkçe</a>
</p>

<p align="center">
  <a href="https://github.com/cyberdetails/claude-plugin/actions/workflows/ci.yml"><img src="https://github.com/cyberdetails/claude-plugin/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-c6dd74" alt="License: Apache-2.0"></a>
  <img src="https://img.shields.io/badge/Claude%20Code-plugin-c6dd74" alt="Claude Code plugin">
  <img src="https://img.shields.io/badge/account-not%20required-c6dd74" alt="No account required">
</p>

> This repository is generated from the CyberDetails source tree. Issues and
> suggestions are welcome here; changes are made upstream and exported.

AI coding assistants install packages, but they cannot know from memory which
versions are being exploited right now. **cdguard** checks every package version
before Claude Code installs it, against the public
[CyberDetails](https://cyberdetails.org) vulnerability database.

- **Exploited:** the install is blocked, and Claude is told the advisory and the version to use instead.
- **High risk:** you are asked to confirm first.
- **Not checked:** the command runs, and Claude is told what was not checked. An unchecked package is never reported as clean.

It also adds a dependency check you can ask for, and the CyberDetails MCP
connector so Claude can look vulnerabilities up while it works.

<p align="center"><img src="docs/rules-en.png" alt="What happens to an install: blocked, asks you, not checked" width="100%"></p>

## Contents

- [Install](#install)
- [See it in action](#see-it-in-action)
- [Try it](#try-it)
- [What it checks](#what-it-checks)
- [Dependency check and MCP connector](#dependency-check-and-mcp-connector)
- [Privacy](#privacy)
- [Limits and failure behaviour](#limits-and-failure-behaviour)
- [FAQ](#faq)
- [More](#more)

## Install

In Claude Code **2.1.275 or later**:

```
/plugin install cdguard --marketplace cyberdetails/claude-plugin
```

On older versions:

```
/plugin marketplace add cyberdetails/claude-plugin
/plugin install cdguard@cyberdetails
```

Requirements: Python 3.9 or newer as `python3` (macOS and most Linux
distributions already have it). Nothing else to install, no account, no API key.

| To | Run in Claude Code |
|---|---|
| Update | `/plugin marketplace update cyberdetails`, then `/reload-plugins` |
| See it installed | `/plugin` |
| Remove | `/plugin`, then uninstall cdguard |

Until version 0.9.0 the plugin was named `cyberdetails`. An install under that
name becomes `cdguard` by itself: run `/plugin marketplace update cyberdetails`
and start Claude Code again. If it then says the plugin is not cached, run
`/reload-plugins`.

## See it in action

**A known-exploited version is blocked.** The command does not run; Claude gets
the CVE and the version that fixes it, so it can switch to that version.

<p align="center"><img src="docs/blocked.png" alt="npm install lodash@4.17.20 blocked: known exploited CVE-2021-23337, use 4.18.0 or later" width="100%"></p>

**A high-risk version asks you first.** You decide in Claude Code's own
permission prompt.

<p align="center"><img src="docs/ask.png" alt="pip install Django==3.2.0: high-risk vulnerabilities, install anyway?" width="100%"></p>

**Nothing is called clean without a check.** An install without an exact version
runs, Claude is told it was not checked, and the version it got is checked right
after the install.

<p align="center"><img src="docs/note.png" alt="npm install express: not checked, no exact version; checked after the install" width="100%"></p>

The messages in these images are cdguard 0.9.7's actual output for these
commands (27 December 2026). The frame around them is illustrative; results
follow the live data and change as advisories do.

## Try it

Open Claude Code in an empty scratch folder and ask:

| Ask Claude | What you should see |
|---|---|
| `Run npm install lodash@4.17.20` | Blocked: known exploited CVE-2021-23337, use 4.18.0 or later |
| `Run pip install Django==3.2.0` | A prompt asking whether to install anyway |
| `Run npm install express` | It runs; Claude is told the version is checked after the install |
| `Check this project's dependencies for vulnerabilities` | The dependency check (see below) |
| `Is CVE-2021-44228 exploited, and how do I detect it?` | An answer from the MCP connector, with the CyberDetails link |

## What it checks

**Before the install**, every exact version on the command line or in a file:

| Ecosystem | Commands |
|---|---|
| npm | `npm install` / `add`, `npm ci`, `pnpm install` / `add`, `yarn` / `yarn add`, `bun install` / `add`, `npx`, `npm exec`, `pnpm dlx`, `yarn dlx`, `bunx` |
| PyPI | `pip install` (also `python -m pip`, `-r requirements.txt`), `uv pip install` / `sync`, `uv add`, `uv sync`, `uv run --with`, `uvx`, `poetry add` / `install`, `pipenv install` / `sync`, `pipx install` / `run` |
| Go | `go get`, `go install` |
| crates.io | `cargo add`, `cargo install` |
| RubyGems | `gem install`, `bundle install` |
| Packagist | `composer require`, `composer install` |

Lockfiles read on your machine: `package-lock.json`, `npm-shrinkwrap.json`,
`pnpm-lock.yaml`, `yarn.lock`, `bun.lock`, `requirements.txt`, `poetry.lock`,
`uv.lock`, `Pipfile.lock`, `composer.lock`, `Gemfile.lock`, `go.mod`,
`Cargo.lock`.

**After an install without an exact version** (`npm install express`,
`pip install "x<2"`, `go get x`), the version it actually got is read from the
lockfile or the tool's own output and checked. A known-exploited version found
then is reported to Claude as blocking, with the instruction to replace or
remove it and tell you. `composer update` and `bundle update` are checked the
same way.

Only exact versions are checked before an install: a range or a tag (`^4.17.0`,
`latest`) is chosen by the package manager when it runs, and asking a public
registry first could leak the name of a private package.

The full rules, including every flag that makes a lockfile unreadable, are in
the [plugin reference](plugins/cdguard/README.md).

## Dependency check and MCP connector

**Dependency check.** Ask Claude to check the project's dependencies. It runs
[`cdgate`](https://github.com/cyberdetails/cdgate), CyberDetails' open-source
scanner, over the project's lockfiles and reports blocked and high-risk
versions with the upgrade that clears them. If cdgate is not installed, Claude
asks before installing it with `go install`.

**MCP connector.** The plugin adds the read-only CyberDetails MCP server
(`https://cyberdetails.org/mcp`). Claude can search vulnerabilities, read an
advisory with its KEV status, EPSS, fixed versions and SIEM detection queries,
and check a product version or a list of up to 25 packages.

## Privacy

For each checked package, three fields are sent to
`https://cyberdetails.org/api/v1/sca/query`: **ecosystem, name and version.**

Never sent: the command, file paths, file contents, environment variables,
your project's own package names (workspace members, path, git and URL
packages are counted, not sent), or any credential. The hook writes nothing to
disk. Privacy policy: <https://cyberdetails.org/privacy>.

## Limits and failure behaviour

- **Rate limit:** 100 checks per hour per IP address, without an account. When
  it is reached, installs run unchecked and Claude is told so and how long until
  the next check.
- **Size:** up to 1,000 packages per command, in requests of 500.
- **Time:** all requests for one command stay under 12 seconds.
- **Fails open:** if Python is missing, the API is down or a check takes too
  long, the command runs. Claude is told what was not checked, so a missing
  check never looks like a clean one.

## FAQ

**Does it replace a scanner in CI?** No. cdguard guards the moment Claude
installs something. For CI, use [cdgate](https://github.com/cyberdetails/cdgate)
or the [CyberDetails Gate](https://cyberdetails.org/sca), which fail a build on
known-exploited dependencies.

**Why does a vulnerable version sometimes install without a prompt?** Only
known-exploited versions are blocked and only high-risk ones ask. Lower-urgency
findings do not interrupt you; the dependency check lists them.

**What counts as "known exploited"?** A vulnerability listed in CISA KEV or
VulnCheck KEV, or with reported active exploitation, plus malicious packages and
compromised releases that shipped malware.

**Does it work offline?** The check needs the API. Offline, installs run and
Claude is told they were not checked.

**Can I point it at another API?** `CD_API_URL` sets another base URL, for
development. HTTPS only; plain HTTP only to localhost.

## More

- Full reference: [plugins/cdguard/README.md](plugins/cdguard/README.md)
- CyberDetails: <https://cyberdetails.org>
- MCP setup for other clients: <https://cyberdetails.org/mcp-guide>
- Issues and suggestions: <https://github.com/cyberdetails/claude-plugin/issues>

### Tests

The tests live outside the installed plugin. From the repository root:

```
python3 -m unittest discover -s tests
```

No network: a loopback stub stands in for the API.

## License

Apache-2.0
