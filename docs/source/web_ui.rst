.. _web_ui:

Web interface
*************

.. admonition:: ElastAlert 3
   :class: ea3

   New in ElastAlert 3. ElastAlert 2 has no web API and no web interface; it ignores the ``web_api_*`` options.

The daemon can serve a small HTTP API, and the ``web-ui/`` folder of the repository holds a web interface that uses it.
Both are written in Rust. The interface is a separate program and a separate container: the daemon does not serve pages.

What it does
============

- **Dashboard**: alerts over time per rule, the noisiest and the slowest rules, delivery per alerter, documents read
  and matches, a day × hour heatmap, Elasticsearch latency, and a live feed of runs, alerts and errors.
- **Alerts**: search and filter the writeback alerts (rule, status, period), open the matched document, export CSV or
  JSON, silence the rule or one ``query_key`` value.
- **Rules**: enable, disable, delete and import rules (ElastAlert or Sigma files), edit them with validation by the
  daemon as you type, test them over past data without sending anything (dry run), send a test alert through the
  rule's alerters, see the history of every change and restore an older version. Deleted rules stay in a trash.
- **Silences**: active and expired silences, create and lift them.
- **LLM triage**: alerts qualified by :ref:`rust.llm_triage <match_enhancements>` (true / false positive, benign, to
  review), alerts dropped or droppable, requests to the provider, tokens, estimated cost, duration, failures, tools
  used, ATT&CK techniques and indicators, per rule and over time, and every triage with its analysis. The alerts page
  shows the verdict of each alert. The *Configuration* page has a form for the ``llm:`` block and a button that sends
  the provider one test request.
- **ATT&CK coverage**: the Enterprise matrix coloured by the rules' ``mitre_attack`` techniques, and an ATT&CK Navigator
  layer to download.
- **Sigma workbench**: convert a Sigma rule and see the options and the Query DSL it gives, then open it in the rule
  editor or import it.
- **Health**: daemon, cluster and writeback state, Elasticsearch request counts and latencies, the ``_error`` log.
- **Configuration**: ``config.yaml`` as a form or as YAML, validated before it is written. A change applies at the next
  restart of the daemon.

- **Users**: personal accounts with an ``admin`` or read-only ``viewer`` role (see :ref:`below <web_ui_accounts>`).

French and English, light and dark mode, and a command palette (``Ctrl K``).

Enabling the API
================

``web_api_listen``: Address the API listens on, for example ``127.0.0.1:3030``. A bare number is a port on
``127.0.0.1``. Without this option the API is off. (Optional, string or number, no default)

``web_api_token``: The bearer token every API request must carry, at least 16 characters. The
``ELASTALERT_WEB_API_TOKEN`` environment variable overrides it; prefer the variable, so the token is not in
``config.yaml``. Required when ``web_api_listen`` is set.

``web_api_history``: Folder where the API keeps the previous versions of the rules it writes, the trash and the
backups of ``config.yaml``. (Optional, string, default ``.elastalert3-history`` next to ``config.yaml``)

The API is not started with ``--end`` (a run over a fixed range). With ``--pin_rules`` the rules are read-only through
the API. Every rule written through the API is first loaded and checked like at startup, then written atomically;
the daemon reloads it at once and keeps its state. The API only writes files inside ``rules_folder`` and
``sigma_folders``.

.. warning::

   The API can change the rules and the configuration of the daemon. Keep it on ``127.0.0.1`` or on a private
   network, and use a long random token, for example ``openssl rand -hex 32``.

Running the interface
=====================

Build and run the image from the ``web-ui`` folder:

.. code-block:: sh

   cd web-ui
   docker build -t elastalert3-web-ui .
   docker run -d -p 127.0.0.1:8080:8080 -v ea3-web-data:/var/lib/ea3 \
     -e EA3_API_URL=http://elastalert:3030 -e EA3_API_TOKEN=<web_api_token> elastalert3-web-ui
   docker logs <container>     # the temporary password of the first account, admin

Then open ``http://127.0.0.1:8080`` and sign in as ``admin`` with that password; you choose your own at once.
``web-ui/compose.example.yaml`` runs the daemon and the interface together.

The interface server reads these variables:

- ``EA3_API_URL``: the daemon API, default ``http://127.0.0.1:3030``.
- ``EA3_API_TOKEN`` (or ``ELASTALERT_WEB_API_TOKEN``): the daemon's ``web_api_token``. Required.
- ``EA3_DATA``: the folder of ``users.json``, the accounts, default ``data`` (``/var/lib/ea3`` in the image).
- ``EA3_ADMIN_USER``, ``EA3_ADMIN_PASSWORD``: the first account, created when there is none. Without a password, a
  random one is printed once in the log and must be changed at first sign-in.
- ``EA3_LISTEN``: the address it serves on, default ``0.0.0.0:8080``.
- ``EA3_STATIC``: the folder of the built front end, default ``app/dist``.
- ``EA3_COOKIE_SECURE``: ``1`` behind HTTPS, to mark the session cookie ``Secure``.
- ``EA3_SESSION_HOURS``: how long a sign-in lasts, default 12.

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

   docker exec -it <container> ea3-web user passwd admin
   ea3-web user list | add NAME admin|viewer | passwd NAME | role NAME admin|viewer | del NAME

The browser never sees the API token: the server keeps it and adds it to the calls it forwards to the daemon, with
the name of the account (``X-EA3-User``). The daemon writes that name in the rule history (who created, edited,
enabled, disabled, restored or deleted a rule) and in its log. Sessions live on the server behind an ``HttpOnly``,
``SameSite=Strict`` cookie, and writes without the ``X-EA3`` header the interface sends are refused. Put a TLS
reverse proxy in front of the server before you expose it beyond the local machine.

To build without Docker you need the ``wasm32-unknown-unknown`` target and `Trunk <https://trunkrs.dev>`_:

.. code-block:: sh

   cd web-ui/app && trunk build --release        # app/dist
   cd .. && cargo build --release -p ea3-web
   EA3_API_TOKEN=<web_api_token> target/release/ea3-web
