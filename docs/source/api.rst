.. _api:

REST API
========

.. admonition:: ElastAlert 3
   :class: ea3

   The REST API is new in ElastAlert 3. ElastAlert 2 has no equivalent.

The API serves JSON under ``/api/v1``, with a Swagger UI at ``/swagger-ui/`` and the OpenAPI specification at
``/api-docs/openapi.json``. It manages the rule files, reads what the daemon writes (alerts, runs, errors, silences, LLM
triages) and reports the state of the daemon. The :ref:`web interface <web_ui>` is built on it.

It is a program of its own, ``elastalert-api`` (``api/`` in the repository), run next to the daemon, which listens on
no port for it. The two share:

- ``config.yaml`` and the rule folders: the API writes the rules, the daemon reloads changed files at its next
  ``run_every`` and keeps their state. Every rule is first loaded and checked with the daemon's own code, then written
  atomically. The API only writes inside ``rules_folder``, ``sigma_folders`` and ``config.yaml``.
- the writeback indices: alerts, runs, errors, silences and triages are read from them. A silence created or lifted
  through the API is picked up by the daemon at its next ``run_every``.
- the daemon's Prometheus metrics (``--prometheus_port``): counters, CPU, memory, lag, parked rules, Elasticsearch
  latencies and the start time of the daemon.

Running the API
---------------

``api/compose.yaml`` starts the daemon and the API. The shared folder must be writable by the container user
(uid 10001).

.. code-block:: sh

   cd api && mkdir -p data/rules                   # put config.yaml in data/
   export API_WRITE_TOKEN=$(openssl rand -hex 32)
   docker compose up --build                       # http://127.0.0.1:3030/swagger-ui/

The image is built from the repository root: ``docker build -f api/Dockerfile -t elastalert3-api .``. Without Docker,
``cargo run --release`` in ``api/`` with the variables below.

=========================== =============================================== ==================================================================
Variable                    Default                                         Meaning
=========================== =============================================== ==================================================================
``API_WRITE_TOKEN``         required                                        The token that may do everything, at least 16 characters
``API_READ_TOKEN``          none                                            A second token that reads and tests but changes nothing, different
``API_LISTEN``              ``127.0.0.1:3030`` (``0.0.0.0:3030`` in image)  Listen address
``ELASTALERT_CONFIG``       ``config.yaml``                                 The daemon's ``config.yaml``; Elasticsearch is read from it
``ELASTALERT_WORKDIR``      folder of ``ELASTALERT_CONFIG``                 Where the relative folders of the config are read from
``ELASTALERT_METRICS_URL``  unset                                           The daemon's metrics, e.g. ``http://elastalert:9100/metrics``
``ELASTALERT_PIN_RULES``    unset                                           ``1`` when the daemon runs with ``--pin_rules``: rules read-only
``API_HISTORY``             ``web_api_history`` of the config, else         Previous versions of the rules, trash, backups of ``config.yaml``
                            ``.elastalert3-history`` next to it
``API_LOG_LEVEL``           ``info``                                        ``error``, ``warn``, ``info``, ``debug`` or ``trace``
=========================== =============================================== ==================================================================

``POST /rule/test/jobs``              yes  The same dry run in the background, for long periods (4 at once)
``GET /jobs`` / ``GET /jobs/{id}``    yes  Background tests; ``DELETE /jobs/{id}`` cancels one
``POST /rule/test-alert`` and ``POST /llm/test`` run in the API: give its container the same secret environment
variables as the daemon (alerter keys, LLM keys). Without ``ELASTALERT_METRICS_URL`` the counters are empty and
``/health`` answers ``"daemon": false``. ``web_api_listen``, ``web_api_token`` and ``web_api_read_token``, the options
of the API when it was part of the daemon (3.6 development versions), are ignored.

.. warning::

   A rule can run a command (``command`` alerter), so the write token is shell access to the daemon. Keep the API on
   ``127.0.0.1`` or on a private network, use long random tokens (``openssl rand -hex 32``) and put TLS in front of it
   before exposing it.

Conventions
-----------

Every request carries ``Authorization: Bearer <token>``; a missing or unknown token answers ``401``, a change with the
read token ``403``. Errors are ``{"error": "<message>"}``. Every request that is not a ``GET``, and every refusal, is logged as a JSON
line, with the account named by the ``X-EA3-User`` header when there is one. A rule is designated by the path of its file, as
``GET /rules`` gives it, in the ``path`` query parameter or body field.

.. code-block:: sh

   api() { curl -sS -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' "$@"; }
   api http://127.0.0.1:3030/api/v1/rules

In the tables below, *read* marks what the read token may call.

State of the daemon
-------------------

===================================== ==== ==========================================================================
Endpoint                              read
===================================== ==== ==========================================================================
``GET /health``                       yes  Version, uptime, cluster, writeback index, rules by state
``GET /metrics``                      yes  Per rule counters, CPU time and ``memory_bytes``; Elasticsearch latencies
``GET /stats?range=&tz=``             yes  Alerts, runs and errors over ``1h``, ``24h``, ``7d`` or ``30d``
``GET /events``                       yes  Server-sent events: the documents the daemon writes back (polled every 2 s)
``GET /status``                       yes  Rules loaded, errors, maximum lag, last run, pending alerts
``GET /rules/stats?sort=&limit=``     yes  Rules by cost: ``cpu_seconds``, ``memory_bytes``, ``time_taken``, ``lag``
``GET /config``                       yes  ``config.yaml``. With the read token, only the loaded values, secrets masked
``POST /config/validate``             no   ``{"content"}``: would this file load?
``PUT /config``                       no   ``{"content"}``: write it (applies at the next restart of both)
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
``GET /rule/history?path=``           yes  Versions of a rule
``GET /rule/version?path=&id=``       yes  One version
``POST /rule/restore``                no   ``{"path", "id"}``
``GET /trash``                        yes  Deleted rules
``POST /rules/enable``                no   ``{"paths", "enabled"}``
``POST /rules/delete``                no   ``{"paths"}``
``POST /rules/import``                no   ``{"files": [{"name", "content"}], "folder"?, "overwrite"?, "alert"?, "index"?}``
``POST /reload``                      no   Nothing to do: the daemon reloads changed files by itself
``GET /rule-types``                   yes  The rule types with their summary
``GET /rule-types/{type}``            yes  The options of a type, as ``elastalert rule-types`` prints them
===================================== ==== ==========================================================================

Alerts, silences and errors
---------------------------

===================================== ==== ==========================================================================
Endpoint                              read
===================================== ==== ==========================================================================
``GET /alerts``                       yes  ``from``, ``to``, ``rule``, ``sent`` (``false``: pending), ``q``, ``size``, ``offset``
``GET /alert?id=``                    yes  One alert and the alerts aggregated with it
``GET /runs``                         yes  One document per rule run: ``rule``, ``from``, ``size``, ``offset``
``GET /errors``                       yes  The ``_error`` index: ``q``, ``size``, ``offset``
``GET /silences``                     yes  Active and recently expired silences
``POST /silences``                    no   ``{"path", "minutes", "query_key_value"?}``
``POST /silences/lift``               no   ``{"rule_name"}``: end a silence now (see :doc:`elastalert_status`)
===================================== ==== ==========================================================================

Detection engineering
---------------------

===================================== ==== ==========================================================================
Endpoint                              read
===================================== ==== ==========================================================================
``GET /mitre``                        yes  ATT&CK techniques covered by the rules
``GET /mitre/layer``                  yes  The ATT&CK Navigator layer: ``name``, ``include_disabled``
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
