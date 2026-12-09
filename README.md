# CyberDetails plugin for Claude Code

> This repository is generated from the CyberDetails source tree. Issues and
> suggestions are welcome here; changes are made upstream and exported.

Stops Claude from installing a package version with a known-exploited
vulnerability, and gives Claude the public CyberDetails vulnerability database
as an MCP connector. Details: [plugins/cyberdetails/README.md](plugins/cyberdetails/README.md).

## Install

In Claude Code:

```
/plugin marketplace add cyberdetails/claude-plugin
/plugin install cyberdetails@cyberdetails
```

## Tests

```
python3 -m unittest discover -s plugins/cyberdetails/tests
```

## License

Apache-2.0
