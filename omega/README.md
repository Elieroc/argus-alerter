# omega

The Argus Alerter detection and hunting content, for Linux, Windows, web and firewall logs.

- [`rules/`](rules/README.md): detection rules (`omega-rule-<pack>-<what>-<how>`), run by the daemon.
- [`hunting/`](hunting/README.md): threat hunts (`omega-hunt-<pack>-<what>-<how>`), run on demand by an analyst.

Packs are `linux` (`lnx`), `windows` (`win`), `web` and `firewall` (`fw`). Tests and conventions: `tests/omega/`.
