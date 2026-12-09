# CyberDetails plugin for Claude Code

Stops Claude from installing a package version with a known-exploited
vulnerability, and gives Claude the public CyberDetails vulnerability database
as an MCP connector.

## What it does

**Install guard** (a `PreToolUse` hook on Bash). Before Claude runs an install
that names an exact version, the hook asks the CyberDetails API about that
version:

| Result | What happens |
|---|---|
| Known-exploited vulnerability (CISA / VulnCheck KEV, active exploitation), a malicious package, or a compromised release that shipped malware | The command is blocked. Claude is told the advisory and the version to use instead (for a malicious package: remove it). |
| High-urgency vulnerability | You are asked to confirm. |
| Lower urgency, or no known vulnerability | The command runs. |
| Not checked (no exact version, a requirements file, the API could not be reached) | The command runs, and Claude is told what was not checked. |

Recognised installs: `npm`/`pnpm`/`bun install|add`, `yarn add`, `pip install`
(also `python -m pip`, `uv pip`), `uv add`, `poetry add`, `pipx install`,
`go get|install`, `cargo add|install`, `gem install`, `composer require`, and
packages run without installing: `npx`, `npm exec`, `pnpm dlx`, `yarn dlx`,
`bunx`, `bun x`, `uvx`, `uv tool run|install`, `pipx run`.
Only exact versions are checked (`lodash@4.17.20`, `requests==2.19.0`,
`mod@v1.2.3`, `serde@=1.0.100`). A range or a tag (`^4.17.0`, `latest`) cannot be
looked up before the package manager resolves it; check the lockfile afterwards
with [cdgate](https://github.com/cyberdetails/cdgate).

**MCP connector** (`.mcp.json`). Search vulnerabilities, check product versions
and dependency lists, read advisory details. Read-only public data.

## What leaves your machine

For each checked package: ecosystem, name and version, sent to
`https://cyberdetails.org/api/v1/sca/query`. Never the command, a path, file
contents or environment variables. The hook writes nothing to disk.
Privacy policy: https://cyberdetails.org/privacy

## Failure behaviour

The guard fails open. If Python 3 is missing, the API is down, or the check
takes longer than 15 seconds, the command runs. Claude is told when a package
was not checked, so a missing check is never reported as a clean one.

## Requirements and settings

- Python 3.9 or newer (`python3`). No packages to install.
- `CD_API_KEY` (optional): a free key gives a higher hourly limit than the
  anonymous 60 checks per hour (ask at contact@cyberdetails.org). The key is
  never printed.
- `CD_API_URL` (optional, for development): another API base URL. HTTPS only,
  plain HTTP only to localhost.

## Try it locally

```
claude --plugin-dir /path/to/claude-code
```

Then ask Claude to run `npm install lodash@4.17.20` in a scratch folder.

## Tests

```
python3 -m unittest discover -s tests
```

No network: a loopback stub stands in for the API.

## License

Apache-2.0
