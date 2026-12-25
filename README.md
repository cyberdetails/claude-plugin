# cdguard: CyberDetails plugin for Claude Code

> This repository is generated from the CyberDetails source tree. Issues and
> suggestions are welcome here; changes are made upstream and exported.

Stops Claude from installing a package version with a known-exploited
vulnerability, and gives Claude the public CyberDetails vulnerability database
as an MCP connector. Details: [plugins/cdguard/README.md](plugins/cdguard/README.md).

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
name keeps working and updates to this plugin. To switch to the new name
(do not keep both, or every install is checked twice):

```
/plugin uninstall cyberdetails@cyberdetails
/plugin marketplace update cyberdetails
/plugin install cdguard@cyberdetails
```

## Tests

```
python3 -m unittest discover -s plugins/cdguard/tests
```

## License

Apache-2.0
