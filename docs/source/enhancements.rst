.. _match_enhancements:

Match Enhancements
******************

.. admonition:: Argus Alerter
   :class: argus

   In ElastAlert 2 match enhancements are Python classes. Argus Alerter cannot run Python, so the modules are written
   in Rust and compiled into the binary. ElastAlert 2's ``TimeEnhancement`` is included; the ``rust.*`` modules are
   new, and a rule using one of them does not load in ElastAlert 2.

A match enhancement receives each match (the document that triggered the rule, plus fields such as ``num_hits``)
and can change it or drop it before it is alerted.

Using them in a rule
====================

.. code-block:: yaml

    match_enhancements:
    - TimeEnhancement                                   # ElastAlert 2's built-in, no options
    - rust.drop_if: {field: user.name, equals: [svc_backup, svc_monitor]}
    - rust.lookup:
        field: http.response.status_code
        target: status_text
        table: {404: not found, 500: server error}
        default: other
    - rust.add_field: {field: team, value: secops}
    run_enhancements_first: false                       # default

Each entry is a module name, or a map with one module name and its options. Modules run in the order listed;
a module that drops the match stops the chain.

**When they run** (same as ElastAlert 2):

- By default, right before the alert is sent: after silence and realert, and for an aggregated alert on every
  match of the group when the group is sent. A dropped match is left out of the alert; if every match of an
  aggregation group is dropped, nothing is sent.
- With ``run_enhancements_first: true``, as soon as the match is found, before aggregation. The realert silence has
  already been set at that point, so a dropped match still silences the rule (or its ``query_key`` value).

**Errors**: a module that fails logs ``Error running match enhancement: ...`` and writes an error document. The match
is then dropped (default) or kept (``run_enhancements_first``), as ElastAlert 2 does.

**Load-time checks**: unknown module names, unknown options and missing required options reject the rule at load,
with the error message naming the module. A Python path (``mymodule.MyEnhancement``) is rejected too.

Built-in modules
================

TimeEnhancement
---------------

ElastAlert 2's module (also accepted as ``elastalert.enhancements.TimeEnhancement``). Replaces ``@timestamp`` with a
readable local time, ``2026-10-01 11:01 CEST``. No options.

Because ``@timestamp`` is no longer a timestamp afterwards, the time-range sentence of the ``frequency``, ``spike``,
``flatline`` and ``cardinality`` alert text is left out (ElastAlert 2 prints it with a host-dependent time zone).

rust.add_field
--------------

Sets a field.

.. list-table::
   :header-rows: 1
   :widths: 20 25 55

   * - Option
     - Required
     - Meaning
   * - ``field``
     - yes
     - dotted path to set; intermediate objects are created (``team.name``)
   * - ``value``
     - one of ``value`` / ``copy_from``
     - fixed value, any YAML type
   * - ``copy_from``
     - one of ``value`` / ``copy_from``
     - dotted path to copy from; nothing happens when it is missing
   * - ``overwrite``
     - no, default ``true``
     - ``false`` keeps a field that already has a value

rust.drop_if
------------

Drops the match on a condition.

.. list-table::
   :header-rows: 1
   :widths: 20 25 55

   * - Option
     - Required
     - Meaning
   * - ``field``
     - yes
     - dotted path to test
   * - ``equals``
     - one of ``equals`` / ``exists``
     - value or list of values; compared as text, so ``404`` and ``"404"`` are the same. A list field matches when
       any element does
   * - ``exists``
     - one of ``equals`` / ``exists``
     - ``true``: drop when the field has a value; ``false``: drop when it is missing or null

rust.lookup
-----------

Replaces a value through a table.

.. list-table::
   :header-rows: 1
   :widths: 20 25 55

   * - Option
     - Required
     - Meaning
   * - ``field``
     - yes
     - dotted path to read
   * - ``table``
     - yes
     - map of value to replacement; keys are compared as text
   * - ``target``
     - no, default ``field``
     - where to write the replacement
   * - ``default``
     - no
     - written when the value is not in the table (or missing); without it nothing is written

rust.playbook
-------------

Runs, **without any model**, the read-only steps of the rule's playbook (``omega.playbook``, the files of ``playbooks_folder``,
see ``omega/playbooks/README.md``): the steps that name a tool (``search_logs``, ``aggregate_logs``, ``alert_history``, and the
threat-intelligence tools configured under ``llm.tools``). The ``{{fields}}`` of the step's arguments take the values of the
match, ``alert-2h`` is two hours before the match, and a search without an end stops an hour after it. The results are written to
the match as ``playbook`` (``status`` ``ok`` / ``partial`` / ``error``, and per step its ``status``, ``args``, ``ms`` and
``result``, as text) and the web interface shows them under each step. A step whose arguments need a field the match lacks, or
whose tool is not configured, is skipped and says why. It never changes or drops a match and never runs a response action.

.. code-block:: yaml

    match_enhancements:
    - rust.playbook:
        tiers: [T0, T2]               # only the rules whose omega.tier is in the list (default); [T0, T1, T2] for all
        timeout: {seconds: 20}        # per step (default)
        cache_ttl: {minutes: 10}      # the same query_key value alerting again reuses the first run (default; 0 turns it off)
        max_result_chars: 4000        # a longer result is cut (default)
        max_runs_per_hour: 600        # per rule (default)

A rule without ``omega.playbook`` does nothing, so the module can sit in the global ``match_enhancements`` of ``config.yaml``, before
``rust.llm_triage``. At most four playbooks run at the same time, all rules together. Searches may look back 90 days.
``replay`` runs (``test-rule``) skip it.

rust.llm_triage
---------------

Has an LLM qualify the match (real threat or false positive) and sum up what happened in **two or three sentences and
a table of indicators**, using read-only tools: searches in your logs, and lookups on VirusTotal, AbuseIPDB, MISP, Shodan and RDAP (whois). The
analysis is written to the match as ``llm.analysis``, formatted as Markdown (bold verdict, summary, indicator table with the MITRE techniques, actions), and can be used in the alert text; a match the model judges a
false positive can be dropped.

Requires an ``llm:`` block in ``config.yaml`` (:ref:`below <llm_config>`).

.. code-block:: yaml

    match_enhancements:
    - rust.llm_triage:
        mode: shadow                  # shadow (annotate only, default) | enforce (may drop the match)
        drop_confidence: 0.9
        never_drop_if: {field: rule.level, equals: [critical]}
        context: "svc_backup logs on at night; Nessus scans from 10.1.2.3"
        language: fr
    alert_text_type: alert_text_only
    alert_text: |
      {0}
      Analysis:
      {1}
    alert_text_args: [message, llm.analysis]

.. list-table::
   :header-rows: 1
   :widths: 20 25 55

   * - Option
     - Default
     - Meaning
   * - ``mode``
     - ``shadow``
     - ``shadow`` only annotates: a match that ``enforce`` would drop is marked ``llm.action: would_drop`` and kept, so
       you can measure the verdicts before trusting them. ``enforce`` drops it
   * - ``drop_confidence``
     - ``0.9``
     - a match is dropped only when the verdict is ``false_positive``, its confidence is at least this, **and** the
       model cited evidence from something else than ``alert_history`` (past verdicts alone dismiss nothing). Anything
       else keeps the match
   * - ``drop_verdicts``
     - ``[false_positive]``
     - verdicts a match may be dropped on: ``false_positive``, ``benign_true_positive`` or both. Models call a recurring,
       legitimate job that the rule rightly detected ``benign_true_positive`` rather than ``false_positive``, so
       with the default almost nothing is dropped: add ``benign_true_positive`` once you trust the verdicts
   * - ``never_drop_if``
     - none
     - ``{field, equals}``: matches whose field has one of these values are never dropped (for example the rule's
       criticality). Use it for what an attacker must not be able to talk the model out of
   * - ``tools``
     - all available
     - tools the model may call, see below. A tool that is not configured in ``llm.tools`` is rejected at load
   * - ``context``
     - none
     - what the model cannot know: expected accounts, scanners, maintenance windows. Written by you, so it is trusted
   * - ``max_turns``
     - ``4``
     - rounds of tool calls before the model must conclude (1 to 20)
   * - ``max_tool_calls``
     - ``8``
     - tool calls of one triage, all rounds together (1 to 50)
   * - ``follow_playbook``
     - ``true``
     - when the rule has a playbook (``omega.playbook``), the model goes through its steps in the same analysis: what it
       found per step (the others left to a person), whether to escalate, and the actions it recommends, in
       ``llm.playbook``. Searches ``rust.playbook`` already ran are given to it. Action arguments come from the playbook
       and the alert, never from the model, and nothing is run. The prompt and the answer are longer, so a triage costs more
   * - ``timeout``
     - ``{seconds: 120}``
     - the whole triage, also the wait for a free slot. On expiry the match is kept without analysis
   * - ``language``
     - ``en``
     - language of the text fields. The labels of ``llm.analysis`` are French for ``fr``, English otherwise
   * - ``analysis_format``
     - ``markdown``
     - format of ``llm.analysis``: ``markdown``, or ``text`` for alerters that show it as is (email, Slack)
   * - ``cache_key``, ``cache_ttl``
     - the rule's ``query_key``, ``{hours: 1}``
     - matches with the same values for these fields share one analysis for ``cache_ttl``, so a recurring false
       positive costs one call. ``{seconds: 0}`` turns the cache off. Without a ``query_key`` there is no cache
   * - ``model``
     - ``llm.model``
     - another model for this rule (for example a cheaper one for a noisy rule)

.. admonition:: Argus Alerter
   :class: argus

   The model also gets what the rule's author wrote in the rule's ``omega:`` block (``description``,
   ``false_positives``, ``references``), as trusted text next to the rule, and is told to check whether the alert fits
   one of the known false positives (a lead, not a verdict). The Omega packs fill these fields.

**What is added to the match** (``llm.*``): ``status`` (``ok``, or ``error``, ``timeout``, ``invalid``, ``skipped``: the
match is kept as it is), ``verdict`` (``true_positive``, ``false_positive``, ``benign_true_positive``,
``needs_review``), ``confidence`` (0 to 1), ``severity``, ``summary``, ``indicators`` (``label`` / ``value`` rows),
``evidence`` (what the model checked), ``iocs``, ``mitre``, ``recommended_actions``, ``action`` (``kept``,
``dropped``, ``would_drop``), ``analysis`` (verdict, summary, indicators and actions as text, ready for an alert), ``model``, ``cached``,
``tokens_in``, ``tokens_out``, ``tool_calls``, ``duration_ms``. ``llm.analysis`` is always set: when the model could not
answer it says why. Use it as ``alert_text_args: [llm.analysis]`` or ``{{ llm.analysis }}`` in a Jinja template.

**Tools** the model can call (all read-only):

.. list-table::
   :header-rows: 1
   :widths: 20 80

   * - Tool
     - Does
   * - ``search_logs``
     - Lucene search over a time range (at most ``max_range_days``, default 7), newest first, at most ``max_hits``
       documents. Reads the indices of ``llm.tools.search_logs.indices``, by default the rule's own ``index``.
       The time bounds follow the rule's ``timestamp_field``, ``timestamp_type`` and ``query_timezone`` (so epoch and
       custom formats work) and name their own format (ISO or ``epoch_millis``), so a date field may be mapped with any
       format, such as ``uuuu-MM-dd HH:mm:ss.SSS``. The model may give ``from`` / ``to`` as it
       reads them in the logs: ISO 8601 and variants, epoch (s, ms, µs, ns), RFC 2822, Apache, syslog, ``dd/mm/yyyy``,
       12-hour clocks; without an offset the time is UTC
   * - ``aggregate_logs``
     - count, top values of a field, volume per interval, distinct count: what is normal for this host or user
   * - ``alert_history``
     - earlier verdicts of this daemon on the same entity or indicator (from the ``_llm`` index), and how many alerts the
       rule raised
   * - ``virustotal``
     - reputation of an IP, domain, URL or hash. Never uploads a file
   * - ``abuseipdb``, ``shodan``
     - reputation, open ports and vulnerabilities of a public IP
   * - ``misp``
     - attributes and events matching an indicator in your MISP
   * - ``rdap``
     - registration data (the modern whois) of a public IP or a domain

**Safety.** The alert and every tool result are log data an attacker can write to, so they are given to the model
inside random delimiters that the system prompt declares untrusted, and the model is told that "this is a test"
written in a log is not evidence. The decision to drop is made in code, not by the model: see ``drop_confidence``
and ``never_drop_if``. Private and reserved IP addresses and internal host names are never sent to an external
service, and only indicators are, never log documents. Matches of the same entity that are triaged at the same time share
one conversation (the others wait for its verdict). Start with ``mode: shadow`` and read ``llm.action: would_drop``
and the ``_llm`` index before switching a rule to ``enforce``.

**Audit.** Every triage, kept or dropped, writes a document to ``<writeback_index>_llm`` (verdict, evidence, tools
used, provider requests, tokens, duration, error). The index is created by ``create-index``, or on first use when it is missing.

**Metrics**: ``elastalert_llm_triage_total{rule_name,verdict,action,status}``,
``elastalert_llm_triage_seconds_total``, ``elastalert_llm_tokens_total{direction}``,
``elastalert_llm_requests_total``, ``elastalert_llm_tool_calls_total{tool,result}`` and ``elastalert_llm_cache_hits_total``.

**Cost and delay.** Each match that is not answered from the cache is one conversation with the model (several
requests with the tools). The matches of a run are triaged together, at most ``llm.max_concurrent`` at a time, and the
rule waits for them. Use ``llm.max_triages_per_hour`` as a ceiling, and a ``query_key`` so that the cache works.

**A triage that did not happen is done again.** A match whose triage was skipped (the hourly budget spent, no free
slot), timed out or failed is alerted without a verdict, then triaged again later: every 10 minutes a rule takes up to
three of its sent alerts of the last 24 hours that have no verdict and no human triage, while at least half of the
hour's budget is free (the new alerts keep the rest). The verdict is written into the alert (``match_body.llm`` with
``retried: true``, ``llm_verdict``); nothing is dropped, the alert is out already. A triage that fails again is tried
at most three times (``llm.retries``).

.. _llm_config:

The ``llm`` block of ``config.yaml``:

.. code-block:: yaml

    llm:
      provider: anthropic             # anthropic | openai | deepseek | openai_compatible
      api_key: $ANTHROPIC_API_KEY     # environment variables are expanded; an unset one is refused
      model: claude-sonnet-5-5
      max_concurrent: 4               # triages at the same time, all rules together
      max_triages_per_hour: 500       # 0 (default): no limit; beyond it matches are kept, status: skipped
      enabled: true                   # false: matches go out without a triage (no llm block, no request)
      timeout: {seconds: 60}          # one request to the provider
      tools:
        search_logs: {indices: ["logs-*"], max_range_days: 7, max_hits: 50}
        virustotal: {api_key: $VT_API_KEY, rate_per_minute: 4}    # 4 is the free tier, the default
        abuseipdb: {api_key: $ABUSEIPDB_API_KEY, max_age_days: 90}
        shodan: {api_key: $SHODAN_API_KEY}
        misp: {url: https://misp.example.org, api_key: $MISP_API_KEY, verify_ssl: true}
        rdap: {}                      # no key; always available

Other options: ``url`` (another endpoint; required for ``openai_compatible``, e.g. vLLM or Ollama), ``max_tokens``
(per answer, default 4096), ``proxy``, ``ca_certs``, ``reasoning_effort`` (``none``, ``low``, ``high`` or ``max``, not for ``anthropic``; DeepSeek gets ``low`` when it is
not set, because its own default ``high`` makes reasoning most of the cost), ``max_result_chars`` (size of a tool result given to the model,
default 3000), ``cache_ttl_hours`` under ``tools`` (cache of the lookups, default 6). Every tool also takes
``rate_per_minute`` and ``url`` (to reach it through a gateway). ``price_input`` and ``price_output`` (price per million
tokens) are only used by the :ref:`web interface <web_ui>` to estimate the cost. ``deepseek-chat`` is supported; reasoning models that
require ``reasoning_content`` to be sent back are not.

.. admonition:: Data leaves your network
   :class: warning

   The matched document and the log lines the model reads are sent to the provider. With a cloud provider, check that
   this is allowed for the data of the rule, or use an ``openai_compatible`` server of your own.

Writing a module
================

A module is a type that implements the ``Enhancement`` trait in ``src/enhancements.rs``, plus one line in the
``REGISTRY`` table. Then rebuild (``cargo build --release``).

.. code-block:: rust

    pub enum Outcome {
        Keep,
        Drop, // ElastAlert 2's DropMatchException
    }

    pub trait Enhancement: Send + Sync {
        fn process(&self, m: &mut Doc) -> Result<Outcome>;
    }

``Doc`` is the match as a ``serde_json::Map``. Options are read once, when the rule loads; ``process`` runs once per
match and must not block (no network calls without a timeout, no blocking I/O on large files).

Example: a module that lowercases a field.

1. Add the type and its constructor to ``src/enhancements.rs``:

   .. code-block:: rust

       /// Lowercases the text value of `field`.
       struct Lowercase {
           field: String,
       }

       impl Lowercase {
           fn build(opts: &Value, _rule: &Doc) -> Result<Arc<dyn Enhancement>> {
               let o = opts_map(opts, "rust.lowercase")?;
               check_keys(o, &["field"])?;
               Ok(Arc::new(Lowercase { field: opt_str(o, "field")? }))
           }
       }

       impl Enhancement for Lowercase {
           fn process(&self, m: &mut Doc) -> Result<Outcome> {
               if let Some(s) = field::lookup(m, &self.field).and_then(Value::as_str) {
                   let lower = s.to_lowercase();
                   set_path(m, &self.field, Value::String(lower));
               }
               Ok(Outcome::Keep)
           }
       }

2. Register it:

   .. code-block:: rust

       const REGISTRY: &[(&str, Constructor)] = &[
           // ...
           ("rust.lowercase", Lowercase::build),
       ];

3. Test it in the ``tests`` module at the bottom of the file:

   .. code-block:: rust

       #[test]
       fn lowercase() {
           let e = one(json!({"rust.lowercase": {"field": "user.name"}}));
           let mut m = doc(json!({"user": {"name": "EVE"}}));
           e.process(&mut m).unwrap();
           assert_eq!(m["user"]["name"], json!("eve"));
       }

4. ``cargo test lowercase``, then use it: ``- rust.lowercase: {field: user.name}``. Check a rule with
   ``argus --config config.yaml validate``, and its alerts with
   ``argus test-rule rule.yaml --data docs.json --alert``.

Helpers available in the file: ``opts_map`` (the options as a map, with an error naming the module when they are
missing), ``opt_str`` (a required text option), ``check_keys`` (rejects unknown options), ``set_path`` (sets a dotted
path, creating objects), and ``field::lookup`` / ``field::py_str`` from ``src/field.rs`` (dotted lookup, value as text).

The constructor also receives the rule document (``_rule``), so a module can read rule-level options, as Python
enhancements read ``self.rule``.

Conventions: name new modules ``rust.<name>``, reject unknown options, and return an error rather than panicking
(a panic counts as an uncaught exception and, with ``disable_rules_on_error``, disables the rule).
