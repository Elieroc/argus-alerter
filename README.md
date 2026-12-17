<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/logo-horizontal-dark.png">
    <img src="docs/assets/logo-horizontal-light.png" alt="Argus Alerter: alerting for Elasticsearch" width="100%">
  </picture>
</p>

<p align="center">
  <a href="https://elastalert3.neopipe.fr"><img src="https://img.shields.io/badge/docs-elastalert3.neopipe.fr-2980b9" alt="Documentation"></a>
  <img src="https://img.shields.io/badge/version-0.7.0-e5484d" alt="Version 0.7.0">
  <img src="https://img.shields.io/badge/status-beta-orange" alt="Status: beta">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-blue" alt="License: Apache-2.0"></a>
  <img src="https://img.shields.io/badge/rust-1.88%2B%20%C2%B7%20edition%202024-dea584?logo=rust" alt="Rust 1.88+, edition 2024">
  <img src="https://img.shields.io/badge/Elasticsearch-7.x%20%7C%208.x-005571?logo=elasticsearch" alt="Elasticsearch 7.x | 8.x">
  <img src="https://img.shields.io/badge/OpenSearch-2.x-005eb8?logo=opensearch" alt="OpenSearch 2.x">
  <img src="https://img.shields.io/badge/ElastAlert%202-drop--in%20compatible-2ec4b6" alt="ElastAlert 2 drop-in compatible">
</p>

# Argus Alerter

An alerting daemon for Elasticsearch and OpenSearch, written in Rust. It started as a rewrite of
[ElastAlert 2](https://github.com/jertel/elastalert2), runs **existing ElastAlert 2 `config.yaml` and rule files unchanged**,
writes the same writeback documents, and adds features of its own. Custom Python code (enhancements, rule types, alerters) does not run.
It was called elastalert-rs, then elastalert3: the old versions 3.y.z are now 0.y.z.
It is an independent project, not affiliated with or endorsed by Yelp or the ElastAlert 2 maintainers.

**Documentation: https://elastalert3.neopipe.fr**: the ElastAlert 2 documentation, with every difference marked.
Read [Differences from ElastAlert 2](https://elastalert3.neopipe.fr/differences.html) before replacing a production ElastAlert 2.

> **Status: beta.** Alerts are checked against Python ElastAlert 2.31.0 by replaying the same data through both
> (931 + 203 alerts, identical). Nobody runs it in production yet, and TLS, client certificates and degraded clusters
> have never been exercised. Run it next to your current setup with `--debug` first.

## Quick start

```sh
cargo build --release                                        # target/release/argus (Rust 1.88+)
argus --config config.yaml create-index                      # once
argus --config config.yaml validate                          # every rule loads? no Elasticsearch needed
argus --config config.yaml test-rule rules/x.yaml --days 1
argus --config config.yaml                                   # run
```

Docker:

```sh
docker build -t argus .
docker run -d --name argus \
  -v $PWD/config.yaml:/opt/argus/config.yaml:ro \
  -v $PWD/rules:/opt/argus/rules:ro \
  argus
```

See [Getting Started](https://elastalert3.neopipe.fr/running_elastalert.html).

## What is new

- [REST API](https://elastalert3.neopipe.fr/api.html) in the daemon (`web_api_listen`): rules, alerts, silences, statistics, dry runs, LLM triage.
- [Web interface](https://elastalert3.neopipe.fr/web_ui.html) (`web-ui/`, its own container): dashboard, alerts, rule editing with dry run and history, silences, ATT&CK coverage, Sigma workbench, configuration.
- [Android app](https://elastalert3.neopipe.fr/mobile.html) (`mobile/`): a notification for every alert, and the web interface.
- [`correlation`](https://elastalert3.neopipe.fr/ruletypes.html#correlation) rule type: events of several searches on the same machine, IP or user within a window, including a missing step.
- [`geo_velocity`](https://elastalert3.neopipe.fr/ruletypes.html#geo-velocity) rule type: impossible travel, an event too far from the previous one of the same user for the time between them.
- [`beacon`](https://elastalert3.neopipe.fr/ruletypes.html#beacon) rule type: events of the same key at regular intervals, like malware calling home.
- [`baseline`](https://elastalert3.neopipe.fr/ruletypes.html#baseline) rule type: an event count abnormal for this hour of the week, learned from the history.
- [`log_loss`](https://elastalert3.neopipe.fr/ruletypes.html#log-loss) rule type: a source silent for longer than it usually is at this time of the week, with self-learned thresholds, and mass loss per group.
- [`outlier`](https://elastalert3.neopipe.fr/ruletypes.html#outlier) rule type: an entity far above the median of its peers, like a user sending 50 times more data than the others, optionally compared only within its group (`peer_field`).
- [`risk`](https://elastalert3.neopipe.fr/ruletypes.html#risk) rule type: behavioural alerts, when the `risk_score` of the alerts of a host or a user adds up to a limit.
- [`new_term` with `max_occurrences`](https://elastalert3.neopipe.fr/ruletypes.html#new-term): alert on rare terms, not only never-seen ones.
- [`active_hours`](https://elastalert3.neopipe.fr/ruletypes.html#active-hours): ignore matches outside time windows.
- [`run_every_by_type`](https://elastalert3.neopipe.fr/configuration.html#run-every-by-type) in `config.yaml`: a default `run_every` per rule type (`baseline: {hours: 1}`); a rule's own `run_every` wins, then the global one.
- [`exceptions`](https://elastalert3.neopipe.fr/ruletypes.html#exceptions): named documents a rule ignores (a Sigma selection or a Query DSL query, with an optional expiry), excluded in the query.
- [`ingest_timestamp_field`](https://elastalert3.neopipe.fr/ruletypes.html#ingest-timestamp-field): late documents found exactly once.
- [Sigma rules](https://elastalert3.neopipe.fr/sigma.html) compiled natively into the rule filter (`sigma`, `sigma_folders`, correlation rules, `sigma-convert`).
- [Match enhancements in Rust](https://elastalert3.neopipe.fr/enhancements.html) (`rust.add_field`, `rust.drop_if`, `rust.lookup`).
- [`omega/rules/`](omega/rules/README.md): a detection pack shipped with the project (Linux and Windows: 245 rules from blacklists and behaviours to thresholds, rarity, sequences, anomalies and risk), tested against positive and benign events.
- About 11 times faster, with less than half the memory, on a 400,000-document frequency rule.

Every built-in rule type and all 44 alerters of ElastAlert 2 are supported. Not supported: Python plugins (custom rule
types, alerters, loaders, enhancements, Jinja filters), per-rule Elasticsearch connections, AWS SigV4 signing of
Elasticsearch requests, `notify_alert`, statsd. A rule needing an unsupported option is rejected at load, never run
differently.

## Testing

```sh
cargo test
```

`tests/parity/` replays deterministic data through ElastAlert 2 and Argus Alerter and diffs the alerts (needs a throwaway
Elasticsearch), `tests/alerters/` is a local SMTP + HTTP sink, `bench/` holds the performance dataset.

## License

Apache License 2.0, see [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE).
