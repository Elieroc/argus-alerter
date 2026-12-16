# omega/hunting

Threat hunting pack shipped with elastalert3, next to the detection pack `omega/rules/`. One folder per pack: `windows/`,
`linux/`, `web/`, `firewall/`. A hunt is an ordinary elastalert3 rule file run on demand over a long range, not by the daemon:

```sh
elastalert --config config.yaml test-rule omega/hunting/linux/omega-hunt-lnx-<what>.yaml --days 30 --formatted-output
```

Do not put `omega/hunting/` in the daemon's `rules_folder`: hunts are wide nets, tuned for an analyst reading the results, not
for alerting. Put it in `hunts_folder` instead (`hunts_folder: omega/hunting` in `config.yaml`): the daemon ignores it, and the web
interface lists the hunts on its Threat hunting page (filters by pack and method, run one, edit it, launch a campaign with a journal).

## Hunt files

- Name: `omega-hunt-<pack>-<what>-<how>.yaml` (`lnx`, `win`, `web`, `fw`). The file name without `.yaml` is the rule `name`.
- Same conventions as `omega/rules` (ECS fields, self-contained `index`, base filter and `exceptions`, `priority`, `mitre_attack`),
  plus:
  - `alert: []`: a hunt never notifies, and it adds no risk (no `risk_score` / `risk_objects`), so its results never feed
    the `risk` rules of `omega/rules`.
  - the rule type that answers the hunt's question: stack counting and low prevalence (`outlier`, `new_term` with
    `max_occurrences`), sequences (`correlation`, `eql`), periodicity (`beacon`), volumes and ratios (`cardinality`,
    `metric_aggregation`, `percentage_match`, `spike`, `baseline`), travel (`geo_velocity`), lists (`blacklist`,
    `whitelist`), or `any` with an `esql` filter when the hunt is a `STATS` that no rule type expresses.
- `omega:` block (ignored by the engine, checked by `tests/omega/lint.py`):

  ```yaml
  omega:
    tier: H
    method: hypothesis          # hypothesis | cti | data
    hypothesis: An attacker keeps access through a systemd unit whose ExecStart points to a user-writable path.
    description: Systemd units created or changed outside package managers, stacked by unit path across the fleet.
    source: [file]              # process | file | network | dns | registry | auth | powershell | web | proxy | firewall ...
    lookback: {days: 30}        # range the hunt is meant to run over (test-rule --days)
    entities: {host: host.name, user: user.name}   # fields an analyst pivots on (a campaign turns them into alert entities)
    investigation:              # what to do with each result, in order
    - Read the unit file content (file.path) and check the binary its ExecStart runs.
    - Compare with the same unit on hosts of the same role.
    false_positives: Configuration management (Ansible, Puppet) writing units; exclude their process.name in exceptions.
    related: [omega-rule-lnx-crontab-command-persistence]   # omega/rules detection rules on the same behaviour, if any
    references: ['elastic-hunt: 9f2f1a2e-...', 'https://attack.mitre.org/techniques/T1543/002/']
  ```

## Sources and licences

Hunts are derived from the Elastic detection-rules `hunting/` folder (ELv2: logic rewritten, the hunt `uuid` cited as
`elastic-hunt: <uuid>`, no text copied), Sigma and SigmaHQ `rules-threat-hunting` (DRL 1.1: keep the author and the
reference), Microsoft Sentinel hunting queries (MIT), Splunk security_content (Apache 2.0), the OTRF ThreatHunter-Playbook
(MIT) and the other public sources cited in each hunt's `references`.

## Tests

Every hunt has `tests/omega/cases/<name>.yaml`, run by the same tools as `omega/rules` (see `omega/rules/README.md`):

```sh
python3 tests/omega/lint.py --strict
python3 tests/omega/run.py http://127.0.0.1:19200 omega-hunt-lnx-<what>
```
