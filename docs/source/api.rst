.. _api:

REST API
========

.. admonition:: Argus Alerter
   :class: argus

   The REST API is new in Argus Alerter. ElastAlert 2 has no equivalent.

The daemon serves a JSON API under ``/api/v1``. It manages the rule files, reads what the daemon writes (alerts, runs,
errors, silences, LLM triages) and reports the state of the daemon. The :ref:`web interface <web_ui>` is built on it.

Enabling it
-----------

``web_api_listen``: Address the API listens on, for example ``127.0.0.1:3030``. A bare number is a port on
``127.0.0.1``. Without this option the API is off. (Optional, string or number, no default)

``web_api_token``: The token that may do everything, at least 16 characters. The ``ARGUS_WEB_API_TOKEN``
environment variable overrides it; prefer the variable. Required when ``web_api_listen`` is set.

``web_api_read_token``: A second token that reads and tests but changes nothing, at least 16 characters, different
from ``web_api_token``. The ``ARGUS_WEB_API_READ_TOKEN`` environment variable overrides it. (Optional)

``hunts_folder``: Folder (or list of folders) of threat hunts: rule files that the daemon never loads as rules. The API
lists, edits and runs them, and the web interface shows them on its Threat hunting page. A folder per pack (``linux``,
``windows``...) gives the pack of a hunt. (Optional, string or list, no default)

``playbooks_folder``: Folder (or list of folders) of playbooks: a folder per pack (``linux``, ``windows``...) of playbook files,
and ``actions.yaml``, the catalogue of response actions, at the root (the ``omega/playbooks`` folder of the repository). The
rules point to a playbook with ``omega.playbook``; the web interface shows it in the rule and in its alerts. The
web interface and the API edit them like rules: checked before they are written, every version kept in the history.
``actions.yaml`` is edited on disk only.

``web_api_history``: Folder of the previous versions of the rules the API writes, of the trash and of the backups of
``config.yaml``. (Optional, string, default ``.argus-history`` next to ``config.yaml``)

The API is not started with ``--end``. With ``--pin_rules`` the rules are read-only through the API. Every rule written
through it is first loaded and checked like at startup, then written atomically; the daemon reloads it at once and
keeps its state. It only writes inside ``rules_folder``, ``sigma_folders`` and ``hunts_folder``.

.. warning::

   A rule can run a command (``command`` alerter), so ``web_api_token`` is shell access to the daemon. Keep the API on
   ``127.0.0.1`` or on a private network, use long random tokens (``openssl rand -hex 32``) and put TLS in front of it
   before exposing it.

Conventions
-----------

Every request carries ``Authorization: Bearer <token>``; a missing or unknown token answers ``401``, a change with the
read token ``403``. Errors are ``{"error": "<message>"}``. Every request that is not a ``GET`` is logged, with the
account named by the ``X-ARGUS-User`` header when there is one. A rule is designated by the path of its file, as
``GET /rules`` gives it, in the ``path`` query parameter or body field.

To read the API from a script without the daemon token, use a :ref:`service account <web_ui_service_accounts>` of the web
interface: a permanent read-only key sent to the interface's own ``/api/v1`` (``Authorization: Bearer argus_...`` or
``X-API-Key: argus_...``), which forwards the call to the daemon.

.. code-block:: sh

   api() { curl -sS -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' "$@"; }
   api http://127.0.0.1:3030/api/v1/rules

In the tables below, *read* marks what the read token may call.

State of the daemon
-------------------

===================================== ==== ==========================================================================
Endpoint                              read
===================================== ==== ==========================================================================
``GET /health``                       yes  Version, uptime, cluster, writeback index, rules by state, ``detection``
``GET /metrics``                      yes  Per rule counters, CPU time and ``memory_bytes``; Elasticsearch latencies
``GET /stats?range=&tz=``             yes  Alerts, runs and errors over ``1h``, ``24h``, ``7d`` or ``30d``
``GET /events``                       yes  Server-sent events: every document the daemon writes back
``GET /config``                       yes  ``config.yaml``. With the read token, only the loaded values, secrets masked
``POST /config/validate``             no   ``{"content"}``: would this file load?
``PUT /config``                       no   ``{"content"}``: write it (applies at the next restart, except
                                           ``llm.enabled`` and ``detection_enabled``)
===================================== ==== ==========================================================================

Rules
-----

===================================== ==== ==========================================================================
Endpoint                              read
===================================== ==== ==========================================================================
``GET /rules``                        yes  Every rule file with its summary, state, error and counters
``GET /rule?path=``                   yes  The YAML of one rule, its summary and imports
``POST /rule``                        no   ``{"path", "content"}``: create
``PUT /rule``                         no   ``{"path", "content"}``: replace
``DELETE /rule?path=``                no   Move to the trash
``POST /rule/validate``               yes  ``{"content", "path"?}``: would it load? With the line of a YAML error
``POST /rule/test``                   yes  Dry run, nothing is sent or written: ``{"path" | "content", "start"?, "end"?, "hours"?}``
``POST /rule/test-alert``             no   ``{"path", "doc"?}``: one sample alert through the rule's alerters
``POST /rule/generate``               no   ``{"description", "path"?, "current"?, "lang"?, "hunt"?, "alert"?}``: the LLM of ``llm:`` writes a rule, or with ``"hunt": true`` a threat hunt
                                           (in ``hunts_folder``, with its ``omega:`` guide checked) (job, ``{"id"}``). With ``"alert": <id>`` it writes an
                                           ``exceptions`` entry of that alert's rule instead (``content`` is the entry; ``description`` may be empty, ``current`` is the entry to change)
``POST /rule/exception``              no   ``{"path", "exception"}``: adds the YAML entry to the ``exceptions`` of the rule file (text edit, comments kept), loaded first
``GET /rule/generate?id=``            yes  The job: ``steps``, ``done``, ``content``, ``explanation``, ``error``, tokens (kept an hour)
``GET /rule/history?path=``           yes  Versions of a rule
``GET /rule/state?path=``             yes  The running rule's state after its last run: for ``risk``, the entities that carry risk
                                           (``score``, ``alerts``, contributing ``rules``, ``first``/``last``, ``usual``,
                                           ``tactics``, top 300), with ``threshold``, ``min_distinct_rules`` and ``ratio``;
                                           ``null`` for other types
``GET /rule/version?path=&id=``       yes  One version
``POST /rule/restore``                no   ``{"path", "id"}``
``GET /trash``                        yes  Deleted rules
``POST /rules/enable``                no   ``{"paths", "enabled"}``
``POST /rules/delete``                no   ``{"paths"}``
``POST /rules/import``                no   ``{"files": [{"name", "content"}], "folder"?, "overwrite"?, "alert"?, "index"?}``
``POST /reload``                      no   Reload the rule files now
``GET /rule-types``                   yes  The rule types with their summary
``GET /rule-types/{type}``            yes  The options of a type, as ``argus rule-types`` prints them
===================================== ==== ==========================================================================

Threat hunts and campaigns
--------------------------

A *hunt* is a rule file in ``hunts_folder``, which the daemon never runs. It is read, validated, written, tested and
versioned with the ``/rule`` routes above (they accept the files of ``hunts_folder`` too; the name of a hunt only has to
differ from the other hunts). A *campaign* runs a list of hunts one after the other, each over its own ``omega.lookback``
(or a common range), and keeps a journal: one JSON file per campaign in ``<web_api_history>/campaigns``.

===================================== ==== ==========================================================================
Endpoint                              read
===================================== ==== ==========================================================================
``GET /playbooks``                    yes  ``{"folders", "playbooks"}``: every playbook of ``playbooks_folder`` with its ``id``, ``pack``, ``title``, ``summary``,
                                           ``mitre_attack`` and number of ``steps``
``GET /playbook?id=``                 yes  ``{"pack", "playbook", "actions", "content", "path"}``: the playbook file as JSON, and what the response actions its steps name
                                           risk and need (``risk``, ``approval``, ``rollback``, ``protected``) from ``actions.yaml``. 404 when the id is unknown
``PUT /playbook``                     no   ``{"id", "content"}``: write a playbook file, after checking it (``id`` is the file name; steps, phases,
                                           tools and actions of ``actions.yaml``)
``POST /playbook``                    no   ``{"pack", "id", "content"}``: a new playbook, ``<first playbooks_folder>/<pack>/<id>.yaml``
``DELETE /playbook?id=``              no   Delete it (the text stays in the history)
``POST /playbook/validate``           yes  ``{"id", "content"}`` (with ``pack`` for a new one): ``{"ok", "view"}`` or ``{"ok": false, "error"}``
``POST /playbook/restore``            no   ``{"path", "id"}``: write back a version of ``GET /rule/history?path=``
``POST /alert/playbook``               no   ``{"id"}`` (an alert): runs the read-only steps of the playbook of its rule now, over the alert's own
                                           data, keeps the result in the alert (``match_body.playbook``) and returns it. Changes nothing else
``POST /alert/playbook/ai``           no   ``{"id"}``: the same, then the LLM goes through the playbook (``llm.playbook``); its analysis replaces the
                                           alert's (``match_body.llm``, ``llm_verdict``). ``{"playbook", "llm"}``; counts in ``max_triages_per_hour``
``GET /hunts``                        yes  Every hunt with its summary, its ``pack`` (its folder under ``hunts_folder``, else the prefix of
                                           its name) and its ``lookback`` in seconds
``GET /campaigns``                    yes  The journals without their runs, newest first, with ``totals``
``POST /campaigns``                   no   ``{"paths", "name"?, "start"?, "end"?, "days"?, "ai"?, "lang"?}``: start a campaign (at most 500 hunts), answers ``{"id"}``;
                                           ``"ai": true`` has the LLM investigate the results (see below)
``GET /campaign?id=``                 yes  One journal: ``status`` (``running``, ``done``, ``cancelled``, ``interrupted`` after a restart),
                                           ``runs`` (``state``, ``hits``, ``matches``, ``error``, ``seconds``, ``alerts``, ``sample``, and with the AI
                                           ``ai_state``, ``ai``, ``ai_live``) and ``totals``
``POST /campaign/cancel``             no   ``{"id"}``: the hunts not started yet are skipped
``DELETE /campaign?id=``              no   Delete the journal of a campaign that is not running
===================================== ==== ==========================================================================

*Scheduled campaigns.* A schedule starts a campaign (the options of ``POST /campaigns``, with or without the AI) once, or
every N hours, days or weeks, by itself: one JSON file per schedule in ``<web_api_history>/schedules``, looked at every
20 seconds. The campaigns it starts carry ``schedule: {id, name}`` in their journal. A repeated schedule keeps the rhythm
of its first run (it does not follow a daylight-saving change) and runs once, not once per run, after the daemon was down;
a one-off schedule that is more than a day late when the daemon comes back is given up (``last_error: missed``).

===================================== ==== ==========================================================================
Endpoint                              read
===================================== ==== ==========================================================================
``GET /schedules``                    yes  Every schedule, the next to run first: ``enabled``, ``kind`` (``once``, ``repeat``), ``at``, ``every``,
                                           ``next_run``, ``last_run``, ``last_campaign``, ``last_error``, ``runs``
``POST /schedules``                   no   ``{"paths", "kind", "at", "every"?: {"n", "unit"}, "name"?, "days"?, "ai"?, "lang"?}``: ``at`` is
                                           an ISO 8601 UTC time in the future, ``unit`` is ``hours``, ``days`` or ``weeks`` (1 hour at least)
``POST /schedule/enable``             no   ``{"id", "enabled"}``: pause or resume
``POST /schedule/run``                no   ``{"id"}``: start the campaign now, the planning does not change; answers ``{"id"}`` of the campaign
``DELETE /schedule?id=``              no   Delete a schedule
===================================== ==== ==========================================================================

A campaign started with ``"ai": true`` (it needs the ``llm:`` block of ``config.yaml``) is *piloted by the LLM*. Once the
hunts have run, the LLM investigates the ones that returned hits or matches (up to 40, the ones with most matches first,
three at a time). For each it reads the hunt (its filter, its ``omega`` guide), the matches and a sample, then queries the
logs like an analyst: the hits of the hunt itself (``hunt_hits``: counts by field, distinct values, documents), ``search_logs``
and ``aggregate_logs`` on the indices of the hunt, ``list_fields`` and the threat-intel tools of ``llm.tools``. It ends with a
verdict of the same shape as the one of ``rust.llm_triage`` (``verdict``, ``confidence``, ``severity``, ``summary``,
``indicators``, ``evidence``, ``iocs``, ``mitre``, ``recommended_actions``) plus the ``steps`` it took (tool, input, number of
documents). A last call writes ``ai.report`` (``headline``, ``risk``, ``findings``, ``next_steps``). The journal shows the
steps while they run (``ai_live``). Every query is read-only and capped like the tools of the triage (``llm.tools.search_logs``);
the tokens are spent on the provider of ``llm:`` and the hourly budget of the triages is not used.

Alerts, silences and errors
---------------------------

===================================== ==== ==========================================================================
Endpoint                              read
===================================== ==== ==========================================================================
``GET /alerts``                       yes  ``from``, ``to``, ``rule``, ``sent`` (``false``: pending), ``triage`` (``new``: not triaged, not judged ``false_positive`` or ``benign_true_positive`` by the LLM unless ``verdict`` is set, and not a repeat (same rule and subject) of an alert triaged ``false_positive`` in the last 30 days),
                                           ``verdict`` (LLM, ``none``: no triage), ``case`` (``none``, ``any`` or an id), ``technique``,
                                           ``entity`` (risk value), ``q``, ``size``, ``offset``; comma-separated lists for ``triage`` and
                                           ``verdict``. Also counts per rule, triage, verdict and technique
``POST /alerts/triage``               no   ``{"ids", "status", "note"?}``: ``new`` (clears), ``acknowledged``, ``true_positive``,
                                           ``false_positive``, ``benign_true_positive``
``GET /alert?id=``                    yes  One alert and the alerts aggregated with it
``GET /runs``                         yes  One document per rule run: ``rule``, ``from``, ``size``, ``offset``
``GET /errors``                       yes  The ``_error`` index: ``q``, ``size``, ``offset``
``GET /silences``                     yes  Active and recently expired silences
``POST /silences``                    no   ``{"path", "minutes", "query_key_value"?}``
``POST /silences/lift``               no   ``{"rule_name"}``: end a silence now (see :doc:`elastalert_status`)
===================================== ==== ==========================================================================

Cases
-----

Cases group alerts into one investigation, in ``<writeback_index>_case`` (see :doc:`elastalert_status`). An alert is in
one case at most: adding it to a case takes it out of the other.

===================================== ==== ==========================================================================
Endpoint                              read
===================================== ==== ==========================================================================
``GET /cases``                        yes  ``status`` (comma-separated), ``severity``, ``q``, ``alert`` (cases holding it), ``size``,
                                           ``offset``; counts per status and severity
``POST /cases``                       no   ``{"title", "description"?, "severity"?, "assignee"?, "tags"?, "alert_ids"?}``
``GET /case?id=``                     yes  The case and its alerts
``PUT /case``                         no   ``{"id", "title"?, "description"?, "status"?, "severity"?, "verdict"?, "assignee"?,
                                           "tags"?}``; closing a case with a verdict gives it to all its alerts as their triage
``DELETE /case?id=``                  no   The alerts stay, without a case
``POST /case/comment``                no   ``{"id", "text"}``
``POST /case/alerts``                 no   ``{"id", "add"?, "remove"?}``: alert ids
``POST /case/observables``            no   ``{"id", "add"?, "remove"?}``: ``{"type", "value"}`` added or removed by hand
===================================== ==== ==========================================================================

Detection engineering
---------------------

===================================== ==== ==========================================================================
Endpoint                              read
===================================== ==== ==========================================================================
``GET /mitre``                        yes  ATT&CK techniques covered by the rules
``POST /sigma/convert``               yes  ``{"content", "pipelines"?}``: options and Query DSL of a Sigma rule
``GET /indices?pattern=``             yes  Indices, document count and size
``GET /indices/{pattern}/fields``     yes  Fields and types: ``q``, ``limit``
``POST /indices/{pattern}/search``    yes  Read-only Query DSL search, to try a filter: no scripts, 100 hits at most
===================================== ==== ==========================================================================

LLM triage
----------

For :ref:`rust.llm_triage <match_enhancements>`.

===================================== ==== ==========================================================================
Endpoint                              read
===================================== ==== ==========================================================================
``GET /llm``                          yes  Provider, model, tools and the rules that use the triage (no key)
``GET /llm/stats?range=&tz=``         yes  Verdicts, actions, provider requests, tokens, estimated cost, failures
``GET /llm/triages``                  yes  ``from``, ``rule``, ``verdict``, ``status``, ``action``, ``size``, ``offset``
``POST /llm/test``                    no   ``{"content"?}``: one request to the provider of that ``config.yaml``
===================================== ==== ==========================================================================
