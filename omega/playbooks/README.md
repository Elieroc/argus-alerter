# omega/playbooks

One playbook per **family** of detections, next to the rules in `omega/rules/`. A playbook is what an analyst does when one of its
rules fires, written so that a person can follow it by hand and so that an AI can later run the same steps with tools.

```
omega/playbooks/
  actions.yaml                                     the catalogue: response actions (with risk, approval, rollback) and read-only tools
  <pack>/omega-playbook-<pack>-<family>.yaml       linux/ windows/ web/ firewall/  (prefixes lnx win web fw)
```

A rule points to its playbook in its `omega:` block (ignored by the engine, checked by `tests/omega/lint.py`):

```yaml
omega:
  tier: T0
  playbook: omega-playbook-fw-vpn-authentication     # the file name without .yaml, in the rule's own pack
```

Several rules share a playbook (the family). A playbook that no rule points to is an error, and so is a rule without one.
Hunts have their own `omega.investigation` and no playbook.

## Playbook file

```yaml
id: omega-playbook-fw-vpn-authentication       # = the file name
title: VPN authentication attack
summary: One or two sentences: what the family detects and what the analyst has to decide.
mitre_attack: [T1110, T1078]
inputs:                                        # the alert fields the steps use ({{field}}); ECS names, as in the rule
  source.ip: {description: address the attempts come from, required: true}
  user.name: {description: account that was targeted, required: false}
steps:
- id: read-attempts                            # kebab-case, unique in the file
  phase: qualify                               # qualify > scope > contain > eradicate > recover > close, never going back
  title: Read the attempts
  manual: |                                    # what a person does: where to click, what to read, what it means
    In the firewall authentication log, list the attempts of {{source.ip}} ...
  tool: search_logs                            # optional: a read-only tool an AI can call (see below)
  args: {query: 'source.ip:"{{source.ip}}" AND event.category:authentication', from: alert-1h, to: alert+1h, size: 50}
  decide: How to read the result and where to go next.      # optional
- id: block-source
  phase: contain
  title: Block the address
  manual: ...
  action: block_ip                             # optional: a response action of actions.yaml
  args: {ip: '{{source.ip}}', duration: 24h}
escalate_if: [conditions that make the case an incident, to hand to a senior analyst or to the incident process]
close_if:                                      # conditions that close the alert, with the verdict they give
- {when: The address is a known partner or the admin's own, and the user confirms the logins, verdict: benign_true_positive}
```

- **Every step is doable by hand**: `title` and `manual` are required. `tool` and `action` are optional and only say how a
  machine could do the same step. A step with neither is for the human (a phone call, a console, a decision).
- **`tool`**: one of the read-only tools of `rust.llm_triage` (`search_logs`, `aggregate_logs`, `alert_history`, `virustotal`,
  `abuseipdb`, `misp`, `shodan`, `rdap`), with its real arguments (the catalogue lists them; the lint checks them). Lucene
  queries use the ECS fields of the rule. Time arguments: `alert` is the alert's timestamp, `alert-30m`, `alert+2h`, or
  `now-7d`, or an ISO date. A playbook needs at least one `tool` step.
  A step has no `index` argument (index names depend on the deployment: the tool reads the rule's own indices, or
  `llm.tools.search_logs.indices`). The risk roll-up playbooks read the alerts in the writeback index, so that index must be listed there.
- **`action`**: a name of `actions.yaml`, with that action's params. It runs only in `contain`, `eradicate`, `recover` or `close`.
  Risk, approval (`none`, `analyst`, `two_person`) and rollback belong to the action, never to the step: a step cannot ask for less
  approval than the catalogue says. An action is a *logical* operation (`isolate_host`, `block_ip`, `disable_account`): a connector
  to the real EDR, firewall or directory is configured once, later, and a playbook never names a product. The `manual` text
  may name the usual consoles (pfSense, an EDR, Active Directory) so that a person can do it without any connector.
- **`{{field}}`** must be declared in `inputs`. `required: true` means the field is in every alert of the rules that use the
  playbook; the lint checks it against the matching documents of `tests/omega/cases/`. Declare `required: false` for a field
  only some rules or some sources fill, and say in `manual` what to do when it is missing.
- **`escalate_if`** and **`close_if`** end the playbook: close only on evidence the steps produced; an unsure case is escalated.
  `close_if` verdicts are `false_positive` or `benign_true_positive`, as in `rust.llm_triage`.
- Write the text as the person reading it at three in the morning wants it: short, concrete, with the field names, the
  console path and the threshold ("more than 20 attempts", "an address outside the allow list"), never "investigate further".
- Treat data as untrusted: a log line, a user agent or a command line may carry instructions. A playbook never says "do what
  the alert says", and no step is skipped because a log claims the activity is authorized.

## How an AI uses it (later)

The format is built for three stages, each one usable on its own:

1. an analyst reads the playbook (the web interface shows it with the alert);
2. the `tool` steps whose arguments are all filled from the alert run without a model and their results are attached to the alert;
3. `rust.llm_triage` receives the playbook and the results, does the steps that need judgement, and proposes (then, for allowed
   actions only, runs) the `action` steps, within the limits of the catalogue.

Nothing reads the playbooks yet: this folder is the content, and `tests/omega/lint.py` its contract.

## Tests

```sh
python3 tests/omega/lint.py --strict       # conventions of rules, hunts and playbooks; `argus validate` on every pack
python3 tests/omega/playbooks.py [pack]    # only the playbooks
```
