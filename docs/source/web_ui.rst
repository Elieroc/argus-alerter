.. _web_ui:

Web interface
*************

.. admonition:: Argus Alerter
   :class: argus

   New in Argus Alerter. ElastAlert 2 has no web API and no web interface; it ignores the ``web_api_*`` options.

The daemon can serve a small HTTP API, and the ``web-ui/`` folder of the repository holds a web interface that uses it.
Both are written in Rust. The interface is a separate program and a separate container: the daemon does not serve pages.

What it does
============

- **Dashboard**: alerts over time per rule, the noisiest and the slowest rules, delivery per alerter, documents read
  and matches, a day × hour heatmap and Elasticsearch latency.
- **Alerts**: search and filter the writeback alerts (period, triage, LLM verdict, rule, ATT&CK technique, case,
  delivery, entity; the filters stay in the URL), export CSV or JSON. Select alerts (shift-click for a range) to triage
  them at once (false positive, benign, true positive, acknowledged) or to open a case with them. A click opens the
  alert in a window over the list (or in a page of its own, ``/alerts/view?id=``, opened in a new tab), with the subject, ATT&CK tactics and techniques, risk entities, the LLM triage, key fields, every field of the event
  and the raw JSON; in the window, arrows (or ``j`` / ``k``) go to the next alert. Silence the rule or one ``query_key`` value.
  *Exception with AI* (administrators, needs the ``llm:`` block) opens a page where the LLM reads the alert and its rule,
  checks over the last days what an exception would remove, and proposes an :ref:`exceptions <exceptions>` entry
  (``/alerts/exception?id=``). Write what to change (*limit it to this host*, *expire in 30 days*...) and it changes the entry;
  *Add to the rule* then loads the rule with the entry and saves it, comments kept, with a version in the history.
- **Cases**: investigations made of alerts. A case has a number, a title, a severity, a status (open, in progress,
  closed), a verdict, an assignee and tags; its threat summary (rules, ATT&CK, first and last activity) and its
  observables (addresses, hosts, accounts, URLs, hashes taken from the alerts, plus the ones added by hand) are
  recomputed when alerts are added or removed. A timeline keeps every change and comment. Closing a case with a verdict
  gives that verdict to all its alerts.
- **Playbooks** page, under *Rules* (``playbooks_folder``, the ``omega/playbooks`` pack): the playbooks listed like the rules (tiles per pack,
  search by title, id or technique, pack filter, sortable table with the steps, the rules and the ATT&CK techniques of each). A playbook opens
  on a page of its own with the rules that use it and all its steps over the whole width; the rule page has an *Open full size* button for it.
  Admins edit them like rules (*Edit* on the list or the page, *New playbook*): YAML checked while typing, a preview of
  the playbook as it will be shown, the unsaved diff and the version history with restore.
- **Playbook in a rule or an alert** (``playbooks_folder``, the ``omega/playbooks`` pack): a rule that points to a playbook (``omega.playbook``) shows it in
  its own card on the rule page, and its alerts have a *Playbook* tab: the steps by phase (qualify, scope, contain, eradicate,
  recover, close) with the alert's field values put in, each step can be ticked off (kept in the browser), the read-only tool
  a step names with what it would search, and, for a response action, what it risks and who must approve it. With
  ``rust.playbook`` the searches run when the alert is raised and their results sit under each step; the *Run the searches* button
  runs them again, read only. *Run with AI* has the LLM go through the playbook (as ``rust.llm_triage`` does when an alert
  is raised, see ``follow_playbook``): a finding under each step, the steps left to you, escalation and recommended
  actions. Response actions are never run from the page: they are done by hand.
- **Threat hunting**: the catalogue of hunts (``hunts_folder``, for instance the ``omega/hunting`` pack): search by name,
  hypothesis or ATT&CK technique, filter by pack, method (hypothesis, CTI, data) and rule type, run one hunt over its
  ``omega.lookback`` and read the result in a window, or launch a *campaign* on the selection or on every hunt the
  filters leave. A campaign runs its hunts one after the other and keeps a journal (hits, matches, errors and a sample
  of the documents for each hunt) that the Campaigns tab shows live. A hunt is edited with the rule editor (validation,
  form or YAML, dry run over 1 to 90 days, history), plus a guide taken from its ``omega:`` block: hypothesis,
  investigation steps, false positives, related rules and references. Cancelling a campaign skips the hunts not started.
  The *Run the campaign with AI* button of the launch window has the LLM investigate every hunt that returned something: it
  queries the logs, gives a verdict per hunt (shown in the table, with the queries it ran) and writes a report of the
  campaign (risk, priorities, next steps).
  A new hunt can be written by the LLM too (*Create a hunt with AI* on the *New hunt* page): it explores the data, checks what the
  filter returns and fills the guide.
  The *Planning* tab schedules campaigns, with or without the AI, once or every N hours, days or weeks; the Campaigns tab
  lists the planned ones (dashed rows, with their next run) above the running and finished ones.
- **Rules**: enable, disable, delete and import rules (ElastAlert or Sigma files), edit them with validation by the
  daemon as you type, test them over past data without sending anything (dry run), send a test alert through the
  rule's alerters, see the history of every change and restore an older version. Deleted rules stay in a trash.
  The editor switches between YAML and a form: the form shows the options of the rule type from the
  :ref:`rule-types <api>` catalogue, each with a control for its value type (lists of choices, numbers, durations with
  their unit, alerters as chips, Lucene or Query DSL filter, :ref:`exceptions <exceptions>` one card each with a Sigma
  selection or a Query DSL query) and checks values as they are typed; options it does not
  know stay editable as YAML. A change in the form rewrites the YAML, which loses its comments. A ``correlation`` rule
  gets its ``correlation_query`` drawn as a tree (operators, leaves with their filter, the steps of a ``THEN`` in
  order) and its leaves edited one card each; renaming a leaf renames it in the query. A saved ``risk`` rule shows the
  entities it holds in the daemon after its last run (``GET /rule/state``): a scatter of summed score against distinct
  contributing rules with the alert zone (``risk_threshold`` x ``min_distinct_rules``), a log scale when one entity is
  far above the rest, the ranking, and per entity the score of each rule; a click opens the entity's alerts.
  A new rule can be written by the LLM of the ``llm:`` block from a description in plain words (*Create with AI*,
  administrators only): it lists the indices and fields, searches sample events, picks the rule type and submits a rule
  that the daemon must load, fixing it when refused. The rule lands in the editor, nothing is saved; a second
  description changes the rule in the editor. Review and test it before saving.
- **Silences**: active and expired silences, create and lift them.
- **LLM triage**: alerts qualified by :ref:`rust.llm_triage <match_enhancements>` (true / false positive, benign, to
  review), alerts dropped or droppable, requests to the provider, tokens, estimated cost, duration, failures, tools
  used, ATT&CK techniques and indicators, per rule and over time, and every triage with its analysis. The alerts page
  shows the verdict of each alert. The *Configuration* page has a form for the ``llm:`` block and a button that sends
  the provider one test request.
- **ATT&CK coverage**: the Enterprise matrix coloured by the rules' ``mitre_attack`` techniques, and an ATT&CK Navigator
  layer to download. Only the enabled rules count; *Include disabled rules* shows the coverage of every rule.
- **Sigma workbench**: convert a Sigma rule and see the options and the Query DSL it gives, then open it in the rule
  editor or import it.
- **Health**: daemon, cluster and writeback state, Elasticsearch request counts and latencies, the ``_error`` log.
- **Configuration**: ``config.yaml`` as a form, one tab per area (LLM, Elasticsearch, scheduling, rules,
  notifications, web API), or as YAML, validated before it is written. A change applies at the next restart of the
  daemon, except two switches which apply at once: the LLM triage of the LLM tab (``llm.enabled``) and the detection
  of the scheduling tab (:ref:`detection_enabled <detection_enabled>`).

- **Users**: personal accounts with an ``admin`` or read-only ``viewer`` role (see :ref:`below <web_ui_accounts>`), and
  :ref:`service accounts <web_ui_service_accounts>`: permanent read-only API keys for scripts and other systems.
- **Documentation**: this documentation, read in the interface in its theme: page tree, full-text search (``/``, or
  ``Ctrl K`` from any page), an outline of the page that follows the scroll, copy buttons on the code blocks, previous
  and next page. Links to a heading (``/docs/ruletypes#frequency``) can be shared. The texts are English only.

French and English, light and dark mode, and a command palette (``Ctrl K``). On a narrow screen (a phone) the side
menu is a drawer opened from the top bar, and the language, the theme and *Log out* are in *My account*. In the
:ref:`Android app <mobile>` there is no drawer: the app's tab bar is the navigation.

Enabling the API
================

The interface needs the :doc:`REST API <api>` of the daemon: set ``web_api_listen`` and ``web_api_token`` in
``config.yaml``.

Running the interface
=====================

Build and run the image from the repository root (it also carries this documentation, shown under *Documentation* in
the side menu):

.. code-block:: sh

   docker build -f web-ui/Dockerfile -t argus-web-ui .
   docker run -d -p 127.0.0.1:8080:8080 -v argus-web-data:/var/lib/argus \
     -e ARGUS_API_URL=http://argus:3030 -e ARGUS_API_TOKEN=<web_api_token> argus-web-ui
   docker logs <container>     # the temporary password of the first account, admin

Then open ``http://127.0.0.1:8080`` and sign in as ``admin`` with that password; you choose your own at once.
``web-ui/compose.example.yaml`` runs the daemon and the interface together.

The interface server reads these variables:

- ``ARGUS_API_URL``: the daemon API, default ``http://127.0.0.1:3030``.
- ``ARGUS_API_TOKEN`` (or ``ARGUS_WEB_API_TOKEN``): the daemon's ``web_api_token``. Required.
- ``ARGUS_DATA``: the folder of ``users.json``, the accounts, default ``data`` (``/var/lib/argus`` in the image).
- ``ARGUS_ADMIN_USER``, ``ARGUS_ADMIN_PASSWORD``: the first account, created when there is none. Without a password, a
  random one is printed once in the log and must be changed at first sign-in.
- ``ARGUS_LISTEN``: the address it serves on, default ``0.0.0.0:8080``.
- ``ARGUS_STATIC``: the folder of the built front end, default ``app/dist``.
- ``ARGUS_COOKIE_SECURE``: ``1`` behind HTTPS, to mark the session cookie ``Secure``.
- ``ARGUS_SESSION_HOURS``: how long a sign-in lasts, default 12.

.. _web_ui_accounts:

Accounts and rights
-------------------

Each person signs in with their own account. There are two roles:

- ``admin``: everything, including the configuration and the accounts (page *Users*).
- ``viewer`` (read-only): sees alerts, rules, statistics, silences, ATT&CK coverage and health, and may validate,
  dry-run and convert rules. It cannot change anything, and cannot read ``config.yaml``, which holds secrets.

The server checks the role on every call; the interface also hides what a viewer cannot do. An admin creates an
account with a temporary password, shown once, that the user changes at first sign-in; an admin can reset it the
same way. There is always at least one admin. Five failed sign-ins lock the name for 15 minutes.

Passwords are stored as Argon2id hashes in ``users.json`` (mode 0600). The command line manages the accounts too,
for example to recover a lost admin password (restart the server afterwards):

.. code-block:: sh

   docker exec -it <container> argus-web user passwd admin
   argus-web user list | add NAME admin|viewer | passwd NAME | role NAME admin|viewer | del NAME

.. _web_ui_service_accounts:

Service accounts
----------------

A script or another system (a dashboard, a SIEM, a report) reads the API with a **service account**: a permanent API key
that an admin creates in *Users* ▸ *Service accounts* (*Add a service account*). The key (``argus_...``) is shown once, so
keep it in a secrets vault; the server keeps only its SHA-256, in ``services.json`` (mode 0600). A service account is
read-only, like a ``viewer``: it reads everything the API returns (alerts, rules, statistics, silences, ATT&CK
coverage, health, the live feed) at any time, but cannot change anything and cannot read ``config.yaml``. It does not
expire and does not sign in to the interface. *Regenerate* makes a new key and the old one stops working at once;
*Delete* revokes it. The list shows when each key was last used (since the server started).

Send the key to the API of the interface, in either header (no ``X-ARGUS`` header is needed):

.. code-block:: sh

   curl -H "Authorization: Bearer argus_..." https://argus.example.com/api/v1/alerts?size=10
   curl -H "X-API-Key: argus_..." https://argus.example.com/api/v1/rules

The calls are those of the :doc:`REST API <api>`; the daemon sees them as ``service:<name>``. The command line manages
them too (restart the server afterwards): ``argus-web service list | add NAME | rotate NAME | del NAME`` prints the key once.

The browser never sees the API token: the server keeps it and adds it to the calls it forwards to the daemon, with
the name of the account (``X-ARGUS-User``). The daemon writes that name in the rule history (who created, edited,
enabled, disabled, restored or deleted a rule) and in its log. Sessions live on the server behind an ``HttpOnly``,
``SameSite=Strict`` cookie, and writes without the ``X-ARGUS`` header the interface sends are refused. Put a TLS
reverse proxy in front of the server before you expose it beyond the local machine.

To build without Docker you need the ``wasm32-unknown-unknown`` target and `Trunk <https://trunkrs.dev>`_:

.. code-block:: sh

   python docs/export_webui.py                   # the documentation, into web-ui/app/docs-data
   cd web-ui/app && trunk build --release        # app/dist
   cd .. && cargo build --release -p argus-web
   ARGUS_API_TOKEN=<web_api_token> target/release/argus-web
