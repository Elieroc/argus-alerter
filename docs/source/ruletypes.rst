Rules
*****

Examples of several types of rule configuration can be found in the ``examples/rules`` folder of the
ElastAlert 2 repository; they run unchanged in Argus Alerter.

.. admonition:: Argus Alerter
   :class: argus

   Existing rules work as they are. A rule that uses an option Argus Alerter cannot honour is **rejected at load**
   with a message (or skipped with ``skip_invalid: true``); it is never run with a different behaviour. Options not
   listed anywhere are ignored, as in ElastAlert 2, so typos are not detected.

   Options new in Argus Alerter: :ref:`active_hours <active_hours>`, :ref:`mitre_attack <mitre_attack>`, :ref:`ingest_timestamp_field <ingest_timestamp_field>`,
   :ref:`exceptions <exceptions>`, :ref:`fetch_full_source <fetch_full_source>`, :ref:`Sigma rules <sigma>` (``sigma``), the :ref:`correlation <correlation>`, :ref:`geo_velocity <geo_velocity>`, :ref:`beacon <beacon>`, :ref:`baseline <baseline>`, :ref:`log_loss <log_loss>`, :ref:`outlier <outlier>` and :ref:`risk <risk>` rule types, ``risk_score`` and ``risk_objects`` on any rule, ``max_occurrences`` of the :ref:`new_term <new_term>` type and the ``rust.*``
   :doc:`match enhancements <enhancements>`. A rule using one of them does not run in ElastAlert 2 (it ignores
   ``active_hours``, ``mitre_attack``, ``ingest_timestamp_field``, ``exceptions``, ``fetch_full_source`` and ``sigma``).

.. _commonconfig:

.. note:: All "time" formats are of the form ``unit: X`` where unit is one of weeks, days, hours, minutes or seconds.
    Such as ``minutes: 15`` or ``hours: 1``.


Rule Configuration Cheat Sheet
==============================


+--------------------------------------------------------------------------+
|              FOR ALL RULES                                               |
+==============================================================+===========+
| ``es_host`` (string)                                         |  Required |
+--------------------------------------------------------------+           |
| ``es_port`` (number)                                         |           |
+--------------------------------------------------------------+           |
| ``index`` (string)                                           |           |
+--------------------------------------------------------------+           |
| ``type`` (string)                                            |           |
+--------------------------------------------------------------+           |
| ``alert`` (string or list)                                   |           |
+--------------------------------------------------------------+-----------+
| ``es_hosts`` (list, no default)                              |           |
+--------------------------------------------------------------+           |
| ``name`` (string, defaults to the filename)                  |           |
+--------------------------------------------------------------+           |
| ``use_strftime_index`` (boolean, default False)              |  Optional |
+--------------------------------------------------------------+           |
| ``use_ssl`` (boolean, default False)                         |           |
+--------------------------------------------------------------+           |
| ``verify_certs`` (boolean, default True)                     |           |
+--------------------------------------------------------------+           |
| ``ssl_show_warn`` (boolean, default True)                    |           |
+--------------------------------------------------------------+           |
| ``es_username`` (string, no default)                         |           |
+--------------------------------------------------------------+           |
| ``es_password`` (string, no default)                         |           |
+--------------------------------------------------------------+           |
| ``es_bearer`` (string, no default)                           |           |
+--------------------------------------------------------------+           |
| ``es_api_key`` (string, no default)                          |           |
+--------------------------------------------------------------+           |
| ``es_url_prefix`` (string, no default)                       |           |
+--------------------------------------------------------------+           |
| ``statsd_instance_tag`` (string, no default)                 |           |
+--------------------------------------------------------------+           |
| ``statsd_host`` (string, no default)                         |           |
+--------------------------------------------------------------+           |
| ``es_send_get_body_as`` (string, default "GET")              |           |
+--------------------------------------------------------------+           |
| ``aggregation`` (time, no default)                           |           |
+--------------------------------------------------------------+           |
| ``limit_execution`` (string, no default)                     |           |
+--------------------------------------------------------------+           |
| ``description`` (string, default empty string)               |           |
+--------------------------------------------------------------+           |
| ``kibana_url`` (string, default from es_host)                |           |
+--------------------------------------------------------------+           |
| ``kibana_username`` (string, no default)                     |           |
+--------------------------------------------------------------+           |
| ``kibana_password`` (string, no default)                     |           |
+--------------------------------------------------------------+           |
| ``kibana_verify_certs`` (boolean, default True)              |           |
+--------------------------------------------------------------+           |
| ``generate_kibana_discover_url`` (boolean, default False)    |           |
+--------------------------------------------------------------+           |
| ``shorten_kibana_discover_url`` (boolean, default False)     |           |
+--------------------------------------------------------------+           |
| ``kibana_discover_app_url`` (string, no default)             |           |
+--------------------------------------------------------------+           |
| ``kibana_discover_version`` (string, no default)             |           |
+--------------------------------------------------------------+           |
| ``kibana_discover_index_pattern_id`` (string, no default)    |           |
+--------------------------------------------------------------+           |
| ``kibana_discover_security_tenant``  (string, no default)    |           |
+--------------------------------------------------------------+           |
| ``kibana_discover_columns`` (list of strs, default _source)  |           |
+--------------------------------------------------------------+           |
| ``kibana_discover_from_timedelta`` (time, default: 10 min)   |           |
+--------------------------------------------------------------+           |
| ``kibana_discover_to_timedelta`` (time, default: 10 min)     |           |
+--------------------------------------------------------------+           |
| ``generate_opensearch_discover_url`` (boolean, default False)|           |
+--------------------------------------------------------------+           |
| ``opensearch_discover_app_url`` (string, no default)         |           |
+--------------------------------------------------------------+           |
| ``opensearch_discover_version`` (string, no default)         |           |
+--------------------------------------------------------------+           |
| ``opensearch_discover_index_pattern_id`` (string, no default)|           |
+--------------------------------------------------------------+           |
|``opensearch_discover_columns`` (list of strs,default _source)|           |
+--------------------------------------------------------------+           |
| ``opensearch_discover_from_timedelta`` (time,default: 10 min)|           |
+--------------------------------------------------------------+           |
| ``opensearch_discover_to_timedelta`` (time, default: 10 min) |           |
+--------------------------------------------------------------+           |
| ``use_local_time`` (boolean, default True)                   |           |
+--------------------------------------------------------------+           |
| ``realert`` (time, default: 1 min)                           |           |
+--------------------------------------------------------------+           |
| ``realert_key`` (string, defaults to the rule name)          |           |
+--------------------------------------------------------------+           |
| ``exponential_realert`` (time, no default)                   |           |
+--------------------------------------------------------------+           |
| ``match_enhancements`` (list of strs, no default)            |           |
+--------------------------------------------------------------+           |
| ``jinja_filters`` (list of strs, no default)                 |           |
+--------------------------------------------------------------+           |
| ``top_count_number`` (int, default 5)                        |           |
+--------------------------------------------------------------+           |
| ``top_count_keys`` (list of strs)                            |           |
+--------------------------------------------------------------+           |
| ``raw_count_keys`` (boolean, default True)                   |           |
+--------------------------------------------------------------+           |
| ``include`` (list of strs, default ["*"])                    |           |
+--------------------------------------------------------------+           |
| ``include_fields`` (list of strs, no default)                |           |
+--------------------------------------------------------------+           |
| ``include_rule_params_in_matches`` (list of strs, no default)|           |
+--------------------------------------------------------------+           |
| ``include_rule_params_in_first_match_only`` (boolean, False) |           |
+--------------------------------------------------------------+           |
| ``filter`` (ES filter DSL, no default)                       |           |
+--------------------------------------------------------------+           |
| ``max_query_size`` (int, default global max_query_size)      |           |
+--------------------------------------------------------------+           |
| ``search_timeout`` (time, no default)                        |           |
+--------------------------------------------------------------+           |
| ``terminate_after`` (int, no default)                        |           |
+--------------------------------------------------------------+           |
| ``preference`` (string, no default)                          |           |
+--------------------------------------------------------------+           |
| ``routing`` (string, no default)                             |           |
+--------------------------------------------------------------+           |
| ``split_on_limit`` (boolean, False)                          |           |
+--------------------------------------------------------------+           |
| ``read_doc_values`` (boolean, False)                         |           |
+--------------------------------------------------------------+           |
| ``filter_terms_file`` (map or list, no default)              |           |
+--------------------------------------------------------------+           |
| ``exceptions`` (list of maps, no default)                    |           |
+--------------------------------------------------------------+           |
| ``query_delay`` (time, default 0 min)                        |           |
+--------------------------------------------------------------+           |
| ``owner`` (string, default empty string)                     |           |
+--------------------------------------------------------------+           |
| ``priority`` (int, default 2)                                |           |
+--------------------------------------------------------------+           |
| ``category`` (string, default empty string)                  |           |
+--------------------------------------------------------------+           |
| ``scan_entire_timeframe`` (bool, default False)              |           |
+--------------------------------------------------------------+           |
| ``query_timezone`` (string, default empty string)            |           |
+--------------------------------------------------------------+           |
| ``import`` (string)                                          |           |
|                                                              |           |
| IGNORED IF ``use_count_query`` or ``use_terms_query`` is true|           |
+--------------------------------------------------------------+           +
| ``buffer_time`` (time, default from config.yaml)             |           |
+--------------------------------------------------------------+           |
| ``timestamp_field`` (string, default "@timestamp")           |           |
+--------------------------------------------------------------+           |
| ``timestamp_type`` (string, default iso)                     |           |
+--------------------------------------------------------------+           |
| ``timestamp_format`` (string, default "%Y-%m-%dT%H:%M:%SZ")  |           |
+--------------------------------------------------------------+           |
| ``timestamp_format_expr`` (string, no default )              |           |
+--------------------------------------------------------------+           |
| ``timestamp_to_datetime_format_expr`` (string, no default )  |           |
+--------------------------------------------------------------+           |
| ``_source_enabled`` (boolean, default True)                  |           |
+--------------------------------------------------------------+           |
| ``alert_text_args`` (array of strs)                          |           |
+--------------------------------------------------------------+           |
| ``alert_text_kw`` (object)                                   |           |
+--------------------------------------------------------------+           |
| ``alert_missing_value`` (string, default "<MISSING VALUE>")  |           |
+--------------------------------------------------------------+           |
| ``is_enabled`` (boolean, default True)                       |           |
+--------------------------------------------------------------+-----------+
| ``search_extra_index`` (boolean, default False)              |           |
+--------------------------------------------------------------+-----------+

|

+-------------------------------------------------------+--------+-----------+-----------+--------+-----------+-------+----------+--------+-----------+------------------+-----------------+----------------+
|      RULE TYPE                                        |   Any  | Blacklist | Whitelist | Change | Frequency | Spike | Flatline |New_term|Cardinality|Metric Aggregation|Spike Aggregation|Percentage Match|
+=======================================================+========+===========+===========+========+===========+=======+==========+========+===========+==================+=================+================+
| ``compare_key`` (list of strs, no default)            |        |    Req    |   Req     |  Req   |           |       |          |        |           |                  |                 |                |
+-------------------------------------------------------+--------+-----------+-----------+--------+-----------+-------+----------+--------+-----------+------------------+-----------------+----------------+
|``blacklist`` (list of strs, no default)               |        |    Req    |           |        |           |       |          |        |           |                  |                 |                |
+-------------------------------------------------------+--------+-----------+-----------+--------+-----------+-------+----------+--------+-----------+------------------+-----------------+----------------+
|``whitelist`` (list of strs, no default)               |        |           |   Req     |        |           |       |          |        |           |                  |                 |                |
+-------------------------------------------------------+--------+-----------+-----------+--------+-----------+-------+----------+--------+-----------+------------------+-----------------+----------------+
| ``ignore_null`` (boolean, default False)              |        |           |   Req     |  Req   |           |       |          |        |           |                  |                 |                |
+-------------------------------------------------------+--------+-----------+-----------+--------+-----------+-------+----------+--------+-----------+------------------+-----------------+----------------+
| ``query_key`` (string or list, no default)            |   Opt  |           |           |   Req  |    Opt    |  Opt  |   Opt    |  Req   |  Opt      |  Opt             |  Opt            |  Opt           |
+-------------------------------------------------------+--------+-----------+-----------+--------+-----------+-------+----------+--------+-----------+------------------+-----------------+----------------+
| ``aggregation_key`` (string, no default)              |   Opt  |           |           |        |           |       |          |        |           |                  |                 |                |
+-------------------------------------------------------+--------+-----------+-----------+--------+-----------+-------+----------+--------+-----------+------------------+-----------------+----------------+
| ``summary_table_fields`` (list, no default)           |   Opt  |           |           |        |           |       |          |        |           |                  |                 |                |
+-------------------------------------------------------+--------+-----------+-----------+--------+-----------+-------+----------+--------+-----------+------------------+-----------------+----------------+
| ``timeframe`` (time, no default)                      |        |           |           |   Opt  |    Req    |  Req  |   Req    |        |  Req      |                  |  Req            |                |
+-------------------------------------------------------+--------+-----------+-----------+--------+-----------+-------+----------+--------+-----------+------------------+-----------------+----------------+
| ``num_events`` (int, no default)                      |        |           |           |        |    Req    |       |          |        |           |                  |                 |                |
+-------------------------------------------------------+--------+-----------+-----------+--------+-----------+-------+----------+--------+-----------+------------------+-----------------+----------------+
| ``attach_related`` (boolean, default False)           |        |           |           |        |    Opt    |       |          |        |           |                  |                 |                |
+-------------------------------------------------------+--------+-----------+-----------+--------+-----------+-------+----------+--------+-----------+------------------+-----------------+----------------+
|``use_count_query`` (boolean, default False)           |        |           |           |        |     Opt   | Opt   | Opt      |        |           |                  |                 |                |
+-------------------------------------------------------+--------+-----------+-----------+--------+-----------+-------+----------+--------+-----------+------------------+-----------------+----------------+
|``use_terms_query`` (boolean, default False)           |        |           |           |        |     Opt   | Opt   |          | Opt    |           |                  |                 |                |
|                                                       |        |           |           |        |           |       |          |        |           |                  |                 |                |
|``query_key`` (string or list, no default)             |        |           |           |        |           |       |          |        |           |                  |                 |                |
|                                                       |        |           |           |        |           |       |          |        |           |                  |                 |                |
|``terms_size`` (int, default 50)                       |        |           |           |        |           |       |          |        |           |                  |                 |                |
+-------------------------------------------------------+--------+-----------+-----------+--------+-----------+-------+----------+--------+-----------+------------------+-----------------+----------------+
| ``spike_height`` (int, no default)                    |        |           |           |        |           |   Req |          |        |           |                  |  Req            |                |
+-------------------------------------------------------+--------+-----------+-----------+--------+-----------+-------+----------+--------+-----------+------------------+-----------------+----------------+
|``spike_type`` ([up|down|both], no default)            |        |           |           |        |           |   Req |          |        |           |                  |  Req            |                |
+-------------------------------------------------------+--------+-----------+-----------+--------+-----------+-------+----------+--------+-----------+------------------+-----------------+----------------+
|``alert_on_new_data`` (boolean, default False)         |        |           |           |        |           |   Opt |          |        |           |                  |                 |                |
+-------------------------------------------------------+--------+-----------+-----------+--------+-----------+-------+----------+--------+-----------+------------------+-----------------+----------------+
|``threshold_ref`` (int, no default)                    |        |           |           |        |           |   Opt |          |        |           |                  |                 |                |
+-------------------------------------------------------+--------+-----------+-----------+--------+-----------+-------+----------+--------+-----------+------------------+-----------------+----------------+
|``threshold_ref`` (number, no default)                 |        |           |           |        |           |       |          |        |           |                  |  Opt            |                |
+-------------------------------------------------------+--------+-----------+-----------+--------+-----------+-------+----------+--------+-----------+------------------+-----------------+----------------+
|``threshold_cur`` (int, no default)                    |        |           |           |        |           |   Opt |          |        |           |                  |                 |                |
+-------------------------------------------------------+--------+-----------+-----------+--------+-----------+-------+----------+--------+-----------+------------------+-----------------+----------------+
|``threshold_cur`` (number, no default)                 |        |           |           |        |           |       |          |        |           |                  |  Opt            |                |
+-------------------------------------------------------+--------+-----------+-----------+--------+-----------+-------+----------+--------+-----------+------------------+-----------------+----------------+
|``threshold`` (int, no default)                        |        |           |           |        |           |       |    Req   |        |           |                  |                 |                |
+-------------------------------------------------------+--------+-----------+-----------+--------+-----------+-------+----------+--------+-----------+------------------+-----------------+----------------+
|``fields`` (string or list, no default)                |        |           |           |        |           |       |          | Req    |           |                  |                 |                |
+-------------------------------------------------------+--------+-----------+-----------+--------+-----------+-------+----------+--------+-----------+------------------+-----------------+----------------+
|``terms_window_size`` (time, default 30 days)          |        |           |           |        |           |       |          | Opt    |           |                  |                 |                |
+-------------------------------------------------------+--------+-----------+-----------+--------+-----------+-------+----------+--------+-----------+------------------+-----------------+----------------+
|``max_occurrences`` (int, default 0)                   |        |           |           |        |           |       |          | Opt    |           |                  |                 |                |
+-------------------------------------------------------+--------+-----------+-----------+--------+-----------+-------+----------+--------+-----------+------------------+-----------------+----------------+
|``window_step_size`` (time, default 1 day)             |        |           |           |        |           |       |          | Opt    |           |                  |                 |                |
+-------------------------------------------------------+--------+-----------+-----------+--------+-----------+-------+----------+--------+-----------+------------------+-----------------+----------------+
|``alert_on_missing_field`` (boolean, default False)    |        |           |           |        |           |       |          | Opt    |           |                  |                 |                |
+-------------------------------------------------------+--------+-----------+-----------+--------+-----------+-------+----------+--------+-----------+------------------+-----------------+----------------+
|``cardinality_field`` (string, no default)             |        |           |           |        |           |       |          |        |  Req      |                  |                 |                |
+-------------------------------------------------------+--------+-----------+-----------+--------+-----------+-------+----------+--------+-----------+------------------+-----------------+----------------+
|``max_cardinality`` (boolean, default False)           |        |           |           |        |           |       |          |        |  Opt      |                  |                 |                |
+-------------------------------------------------------+--------+-----------+-----------+--------+-----------+-------+----------+--------+-----------+------------------+-----------------+----------------+
|``min_cardinality`` (boolean, default False)           |        |           |           |        |           |       |          |        |  Opt      |                  |                 |                |
+-------------------------------------------------------+--------+-----------+-----------+--------+-----------+-------+----------+--------+-----------+------------------+-----------------+----------------+
|``metric_agg_key`` (string, no default)                |        |           |           |        |           |       |          |        |           |  Req             |                 |                |
+-------------------------------------------------------+--------+-----------+-----------+--------+-----------+-------+----------+--------+-----------+------------------+-----------------+----------------+
|``metric_agg_type`` (no default,                       |        |           |           |        |           |       |          |        |           |  Req             |  Req            |                |
|                                                       |        |           |           |        |           |       |          |        |           |                  |                 |                |
|([min|max|avg|sum|cardinality|value_count|percentiles])|        |           |           |        |           |       |          |        |           |                  |                 |                |
+-------------------------------------------------------+--------+-----------+-----------+--------+-----------+-------+----------+--------+-----------+------------------+-----------------+----------------+
|``metric_agg_script`` (no default)                     |        |           |           |        |           |       |          |        |           |  Opt             |  Opt            |                |
+-------------------------------------------------------+--------+-----------+-----------+--------+-----------+-------+----------+--------+-----------+------------------+-----------------+----------------+
|``percentile_range`` ++required if percentiles is used |        |           |           |        |           |       |          |        |           |  Req++           |  Req++          |                |
+-------------------------------------------------------+--------+-----------+-----------+--------+-----------+-------+----------+--------+-----------+------------------+-----------------+----------------+
|``max_threshold`` (number, no default)                 |        |           |           |        |           |       |          |        |           |  Opt             |                 |                |
|                                                       |        |           |           |        |           |       |          |        |           |                  |                 |                |
|``min_threshold`` (number, no default)                 |        |           |           |        |           |       |          |        |           |                  |                 |                |
|                                                       |        |           |           |        |           |       |          |        |           |                  |                 |                |
|Requires at least one of the two options               |        |           |           |        |           |       |          |        |           |                  |                 |                |
+-------------------------------------------------------+--------+-----------+-----------+--------+-----------+-------+----------+--------+-----------+------------------+-----------------+----------------+
|``min_doc_count`` (int, default 1)                     |        |           |           |        |           |       |          |        |           |   Opt            |   Opt           |                |
+-------------------------------------------------------+--------+-----------+-----------+--------+-----------+-------+----------+--------+-----------+------------------+-----------------+----------------+
|``use_run_every_query_size`` (boolean, default False)  |        |           |           |        |           |       |          |        |           |   Opt            |                 |   Opt          |
+-------------------------------------------------------+--------+-----------+-----------+--------+-----------+-------+----------+--------+-----------+------------------+-----------------+----------------+
|``allow_buffer_time_overlap`` (boolean, default False) |        |           |           |        |           |       |          |        |           |   Opt            |                 |   Opt          |
+-------------------------------------------------------+--------+-----------+-----------+--------+-----------+-------+----------+--------+-----------+------------------+-----------------+----------------+
|``bucket_interval`` (time, no default)                 |        |           |           |        |           |       |          |        |           |   Opt            |                 |   Opt          |
|                                                       |        |           |           |        |           |       |          |        |           |                  |                 |                |
|``sync_bucket_interval`` (boolean, default False)      |        |           |           |        |           |       |          |        |           |                  |                 |                |
+-------------------------------------------------------+--------+-----------+-----------+--------+-----------+-------+----------+--------+-----------+------------------+-----------------+----------------+
|``metric_format_string`` (string, no default)          |        |           |           |        |           |       |          |        |           |   Opt            |                 |                |
+-------------------------------------------------------+--------+-----------+-----------+--------+-----------+-------+----------+--------+-----------+------------------+-----------------+----------------+
|``match_bucket_filter`` (no default)                   |        |           |           |        |           |       |          |        |           |                  |                 |  Req           |
+-------------------------------------------------------+--------+-----------+-----------+--------+-----------+-------+----------+--------+-----------+------------------+-----------------+----------------+
|``min_percentage`` (number, no default)                |        |           |           |        |           |       |          |        |           |                  |                 |  Req           |
|                                                       |        |           |           |        |           |       |          |        |           |                  |                 |                |
|``max_percentage`` (number, no default)                |        |           |           |        |           |       |          |        |           |                  |                 |                |
|                                                       |        |           |           |        |           |       |          |        |           |                  |                 |                |
|Requires at least one of the two options               |        |           |           |        |           |       |          |        |           |                  |                 |                |
+-------------------------------------------------------+--------+-----------+-----------+--------+-----------+-------+----------+--------+-----------+------------------+-----------------+----------------+
|``percentage_format_string`` (string, no default)      |        |           |           |        |           |       |          |        |           |                  |                 |   Opt          |
+-------------------------------------------------------+--------+-----------+-----------+--------+-----------+-------+----------+--------+-----------+------------------+-----------------+----------------+
|``min_denominator`` (int, default 0)                   |        |           |           |        |           |       |          |        |           |                  |                 |   Opt          |
+-------------------------------------------------------+--------+-----------+-----------+--------+-----------+-------+----------+--------+-----------+------------------+-----------------+----------------+

Common Configuration Options
============================

Every file that ends in ``.yaml`` in the ``rules_folder`` will be run by default.
The following configuration settings are common to all types of rules.

.. note::

  While the following are marked as *required*, if they are already defined in the global configuration 
  then those settings will be utilized. If desired, each rule can override the global settings.

Required Settings
~~~~~~~~~~~~~~~~~

es_host
^^^^^^^

``es_host``: The hostname of the Elasticsearch cluster the rule will use to query. (Required, string, no default)
The environment variable ``ES_HOST`` will override this field.
For multiple host Elasticsearch clusters see ``es_hosts`` parameter.

.. admonition:: Argus Alerter
   :class: argus

   ``es_host``, ``es_port``, ``es_hosts``, credentials and TLS options can be set in a rule only when they are
   identical to ``config.yaml``: every rule queries the cluster of the global configuration. A rule naming another
   cluster is rejected at load. In practice, leave them out of rules.


es_port
^^^^^^^

``es_port``: The port of the Elasticsearch cluster. (Required, number, no default)
The environment variable ``ES_PORT`` will override this field.

index
^^^^^

``index``: The name of the index that will be searched. Wildcards can be used here, such as:
``index: my-index-*`` which will match ``my-index-2014-10-05``. You can also use a format string containing
``%Y`` for year, ``%m`` for month, and ``%d`` for day. To use this, you must also set ``use_strftime_index`` to true. (Required, string, no default)

For example, Separate multiple indices with commas.::

    index: topbeat-*,packetbeat-*

name
^^^^

``name``: The name of the rule. This must be unique across all rules. The name will be used in
alerts and used as a key when writing and reading search metadata back from Elasticsearch. (Required, string, no default)

type
^^^^

``type``: The ``RuleType`` to use. This may either be one of the built in rule types, see :ref:`Rule Types <ruletypes>` section below for more information,
or loaded from a module. For loading from a module, the type should be specified as ``module.file.RuleName``. (Required, string, no default)

alert
^^^^^

``alert``: The ``Alerter`` type to use. This may be one or more of the built in alerts, see :ref:`Alert Types <alert_types>` section below for more information,
or loaded from a module. For loading from a module, the alert should be specified as ``module.file.AlertName``. (Required, string or list, no default)

Optional Settings
~~~~~~~~~~~~~~~~~
es_hosts
^^^^^^^^

``es_hosts``: The list of nodes of the Elasticsearch cluster that the rule will use for the request. (Optional, list, default none). Values can be specified as ``host:port`` if overriding the default port.
The environment variable ``ES_HOSTS`` will override this field, and can be specified as a comma-separated value. Note that the ``es_host`` parameter must still be specified in order to identify a primary Elasticsearch host. 

import
^^^^^^

``import``: If specified includes all the settings from this yaml file. This allows common config options to be shared. Note that imported files that aren't
complete rules should not have a ``.yml`` or ``.yaml`` suffix so that Argus Alerter doesn't treat them as rules. Filters in imported files are merged (ANDed)
with any filters in the rule. You can have one import per rule (value is string) or several imports per rule (value is a list of strings).
The imported file can import another file or multiple files, recursively.
The filename can be an absolute path or relative to the rules directory. (Optional, string or array of strings, no default)

use_ssl
^^^^^^^

``use_ssl``: Whether or not to connect to ``es_host`` using TLS. (Optional, boolean, default False)
The environment variable ``ES_USE_SSL`` will override this field.

ssl_show_warn
^^^^^^^^^^^^^

``ssl_show_warn``: Whether or not to show SSL/TLS warnings when ``verify_certs`` is disabled. (Optional, boolean, default True)

.. admonition:: Argus Alerter
   :class: argus

   Accepted and ignored.


verify_certs
^^^^^^^^^^^^

``verify_certs``: Whether or not to verify TLS certificates. (Optional, boolean, default True)

client_cert
^^^^^^^^^^^

``client_cert``: Path to a PEM certificate to use as the client certificate (Optional, string, no default)

client_key
^^^^^^^^^^^

``client_key``: Path to a private key file to use as the client key (Optional, string, no default)

ca_certs
^^^^^^^^

``ca_certs``: Path to a CA cert bundle to use to verify SSL connections (Optional, string, no default)


disable_rules_on_error
^^^^^^^^^^^^^^^^^^^^^^

``disable_rules_on_error``: If true, Argus Alerter will disable rules which throw uncaught (not EAException) exceptions. It
will upload a traceback message to ``elastalert_metadata`` and if ``notify_email`` is set, send an email notification. The
rule will no longer be run until either Argus Alerter restarts or the rule file has been modified. This defaults to ``True``.

es_conn_timeout
^^^^^^^^^^^^^^^

``es_conn_timeout``: Optional; sets timeout for connecting to and reading from ``es_host``; defaults to ``20``.

es_username
^^^^^^^^^^^

``es_username``: basic-auth username for connecting to ``es_host``. (Optional, string, no default) The environment variable ``ES_USERNAME`` will override this field.

es_password
^^^^^^^^^^^

``es_password``: basic-auth password for connecting to ``es_host``. (Optional, string, no default) The environment variable ``ES_PASSWORD`` will override this field.

es_bearer
^^^^^^^^^^^

``es_bearer``: bearer-token authorization for connecting to ``es_host``. (Optional, string, no default) The environment variable ``ES_BEARER`` will override this field. This authentication option will override the password authentication option.

es_api_key
^^^^^^^^^^^

``es_api_key``: api-key-token authorization for connecting to ``es_host``. (Optional, base64 string, no default) The environment variable ``ES_API_KEY`` will override this field. This authentication option will override both the bearer and the password authentication options.

es_url_prefix
^^^^^^^^^^^^^

``es_url_prefix``: URL prefix for the Elasticsearch endpoint. (Optional, string, no default)

statsd_instance_tag
^^^^^^^^^^^^^^^^^^^

``statsd_instance_tag``: prefix for statsd metrics. (Optional, string, no default)

.. admonition:: Argus Alerter
   :class: argus

   statsd is not supported: the option is ignored. Use the Prometheus endpoint (``--prometheus_port``).



statsd_host
^^^^^^^^^^^^^

``statsd_host``: statsd host. (Optional, string, no default)

.. admonition:: Argus Alerter
   :class: argus

   statsd is not supported: the option is ignored.


es_send_get_body_as
^^^^^^^^^^^^^^^^^^^

``es_send_get_body_as``: Method for querying Elasticsearch. (Optional, string, default "GET")

.. admonition:: Argus Alerter
   :class: argus

   Accepted and ignored: searches are always sent as ``POST`` with a JSON body.


use_strftime_index
^^^^^^^^^^^^^^^^^^

``use_strftime_index``: If this is true, Argus Alerter will format the index using datetime.strftime for each query.
See https://docs.python.org/2/library/datetime.html#strftime-strptime-behavior for more details.
If a query spans multiple days, the formatted indexes will be concatenated with commas. This is useful
as narrowing the number of indexes searched, compared to using a wildcard, may be significantly faster. For example, if ``index`` is
``logstash-%Y.%m.%d``, the query url will be similar to ``elasticsearch.example.com/logstash-2015.02.03/...`` or
``elasticsearch.example.com/logstash-2015.02.03,logstash-2015.02.04/...``.

search_extra_index
^^^^^^^^^^^^^^^^^^

``search_extra_index``: If this is true, Argus Alerter will add an extra index on the early side onto each search. For example, if it's querying
completely within 2018-06-28, it will actually use 2018-06-27,2018-06-28. This can be useful if your timestamp_field is not what's being used
to generate the index names. If that's the case, sometimes a query would not have been using the right index.

aggregation
^^^^^^^^^^^

``aggregation``: This option allows you to aggregate multiple matches together into one alert. Every time a match is found,
Argus Alerter will wait for the ``aggregation`` period, and send all of the matches that have occurred in that time for a particular
rule together.

For example::

    aggregation:
      hours: 2

means that if one match occurred at 12:00, another at 1:00, and a third at 2:30, one
alert would be sent at 2:00, containing the first two matches, and another at 4:30, containing the third match plus any additional matches
occurring before 4:30. This can be very useful if you expect a large number of matches and only want a periodic report. (Optional, time, default none)

If you wish to aggregate all your alerts and send them on a recurring interval, you can do that using the ``schedule`` field.

For example, if you wish to receive alerts every Monday and Friday::

    aggregation:
      schedule: '2 4 * * mon,fri'

This uses Cron syntax, which you can read more about `here <http://www.nncron.ru/help/EN/working/cron-format.htm>`_. Make sure to `only` include either a schedule field or standard datetime fields (such as ``hours``, ``minutes``, ``days``), not both.

By default, all events that occur during an aggregation window are grouped together. However, if your rule has the ``aggregation_key`` field set, then each event sharing a common key value will be grouped together. A separate aggregation window will be made for each newly encountered key value.

For example, if you wish to receive alerts that are grouped by the user who triggered the event, you can set::

    aggregation_key: 'my_data.username'

Then, assuming an aggregation window of 10 minutes, if you receive the following data points::

    {'my_data': {'username': 'alice', 'event_type': 'login'}, '@timestamp': '2016-09-20T00:00:00'}
    {'my_data': {'username': 'bob', 'event_type': 'something'}, '@timestamp': '2016-09-20T00:05:00'}
    {'my_data': {'username': 'alice', 'event_type': 'something else'}, '@timestamp': '2016-09-20T00:06:00'}

This should result in 2 alerts: One containing alice's two events, sent at ``2016-09-20T00:10:00`` and one containing bob's one event sent at ``2016-09-20T00:16:00``

For aggregations, there can sometimes be a large number of documents present in the viewing medium (email, Jira ticket, etc..). If you set the ``summary_table_fields`` field, Argus Alerter will provide a summary of the specified fields from all the results.

The formatting style of the summary table can be switched between ``ascii`` (default), ``markdown``, or ``html`` with parameter ``summary_table_type``.

The maximum number of rows in the summary table can be limited with the parameter ``summary_table_max_rows``.

For example, if you wish to summarize the usernames and event_types that appear in the documents so that you can see the most relevant fields at a quick glance, you can set::

    summary_table_fields:
        - my_data.username
        - my_data.event_type

Then, for the same sample data shown above listing alice and bob's events, Argus Alerter will provide the following summary table in the alert medium::

    +------------------+--------------------+
    | my_data.username | my_data.event_type |
    +------------------+--------------------+
    |      alice       |       login        |
    |       bob        |     something      |
    |      alice       |   something else   |
    +------------------+--------------------+

Each entry may instead be a dict with a ``path`` (the field to look up) and an optional ``header`` (the column heading to display). If ``header`` is omitted, ``path`` is used as the heading. String and dict entries can be mixed in the same list. For example::

    summary_table_fields:
        - path: my_data.username
          header: User
        - path: my_data.event_type
          header: Event

would render with ``User`` and ``Event`` as column headings while still looking up values from ``my_data.username`` and ``my_data.event_type``.


.. note::
   By default, aggregation time is relative to the current system time, not the time of the match. This means that running Argus Alerter over
   past events will result in different alerts than if Argus Alerter had been running while those events occured. This behavior can be changed
   by setting ``aggregate_by_match_time``.

.. admonition:: Argus Alerter
   :class: argus

   Aggregation groups are kept in memory and mirrored in the writeback index; a timer sends each group when its time
   comes, instead of polling the index every ``run_every``. Open groups survive a restart. With ``--end``, groups still open
   at the end of the replay are sent. ``summary_table_type: html`` is rejected at load (``ascii`` and ``markdown`` work).


limit_execution
^^^^^^^^^^^^^^^

``limit_execution``: This option allows you to activate the rule during a limited period of time. This uses the cron format.

For example, if you wish to activate the rule from monday to friday, between 10am to 6pm::

    limit_execution: "* 10-18 * * 1-5"

.. admonition:: Argus Alerter
   :class: argus

   Cron expressions are evaluated in UTC. Outside the cron window the rule sleeps until the next one
   (``Pausing <rule> until next run at ...``); a rule that has not run since it was loaded does not run at all until then.
   Like ElastAlert 2, ``limit_execution_coverage`` skips the time between two windows instead of catching up.
   ``limit_execution`` is not applied to ``--debug`` / ``--start`` replays and to ``test-rule``.

   To ignore matches outside office hours while keeping the rule running, see :ref:`active_hours <active_hours>`.


aggregate_by_match_time
^^^^^^^^^^^^^^^^^^^^^^^

Setting this to true will cause aggregations to be created relative to the timestamp of the first event, rather than the current time. This
is useful for querying over historic data or if using a very large buffer_time and you want multiple aggregations to occur from a single query.

aggregation_alert_time_compared_with_timestamp_field
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

``aggregation_alert_time_compared_with_timestamp_field``: This option controls how aggregation works when a rule processes events
older than ``current time - aggregation window`` and ``aggregate_by_match_time`` is set to true. Defaults to false.
When false, the expected send timestamp of the pending alert (waiting for additional events to aggregate) is compared with the current time.
As a result, following events will not be aggregated with the pending alert, because it is considered already notified,
leading to past events being notified one by one instead of being grouped together.
When true, it allows the aggregation of events with old timestamps, as long as they are within the aggregation window.
(Optional, boolean, default false)

.. admonition:: Argus Alerter
   :class: argus

   Not implemented: the option is currently ignored.


realert
^^^^^^^

``realert``: This option allows you to ignore repeating alerts for a period of time. If the rule uses a ``query_key``, this option
will be applied on a per key basis. All matches for a given rule, or for matches with the same ``query_key``, will be ignored for
the given time. All matches with a missing ``query_key`` will be grouped together using a value of ``_missing``.
This is applied to the time the alert is sent, not to the time of the event. It defaults to one minute, which means
that if Argus Alerter is run over a large time period which triggers many matches, only the first alert will be sent by default. If you want
every alert, set realert to 0 minutes. (Optional, time, default 1 minute)

.. admonition:: Argus Alerter
   :class: argus

   The silence of ``realert`` (and of ``--silence``) is held in memory and refreshed from the writeback index every
   ``run_every``.


realert_key
^^^^^^^^^^^

``realert_key``: This option allows you to customize the key for ``realert``.  The default is the rule name, but if you have multiple rules that
you would like to use the same key for you can set the ``realert_key`` to be the same in those rules. (Optional, string, default is the rule name)

exponential_realert
^^^^^^^^^^^^^^^^^^^

``exponential_realert``: This option causes the value of ``realert`` to exponentially increase while alerts continue to fire. If set,
the value of ``exponential_realert`` is the maximum ``realert`` will increase to. If the time between alerts is less than twice ``realert``,
``realert`` will double. For example, if ``realert: minutes: 10`` and ``exponential_realert: hours: 1``, an alerts fires at 1:00 and another
at 1:15, the next alert will not be until at least 1:35. If another alert fires between 1:35 and 2:15, ``realert`` will increase to the
1 hour maximum. If more than 2 hours elapse before the next alert, ``realert`` will go back down. Note that alerts that are ignored (e.g.
one that occurred at 1:05) would not change ``realert``. (Optional, time, no default)

buffer_time
^^^^^^^^^^^

``buffer_time``: This options allows the rule to override the ``buffer_time`` global setting defined in config.yaml. This value is ignored if
``use_count_query`` or ``use_terms_query`` is true. (Optional, time)

query_delay
^^^^^^^^^^^

``query_delay``: This option will cause Argus Alerter to subtract a time delta from every query, causing the rule to run with a delay.
This is useful if the data is Elasticsearch doesn't get indexed immediately. (Optional, time)

For example::

    query_delay:
      hours: 2

owner
^^^^^

``owner``: This value will be used to identify the stakeholder of the alert. Optionally, this field can be included in any alert type. (Optional, string)

priority
^^^^^^^^

``priority``: This value will be used to identify the relative priority of the alert. Optionally, this field can be included in any alert type (e.g. for use in email subject/body text). (Optional, int, default 2)

category
^^^^^^^^

``category``: This value will be used to identify the category of the alert. Optionally, this field can be included in any alert type (e.g. for use in email subject/body text). (Optional, string, default empty string)

max_query_size
^^^^^^^^^^^^^^

``max_query_size``: The maximum number of documents that will be downloaded from Elasticsearch in a single query. If you
expect a large number of results, consider using ``use_count_query`` for the rule. If this
limit is reached, a warning will be logged but Argus Alerter will continue without downloading more results. This setting will
override a global ``max_query_size``. (Optional, int, default value of global ``max_query_size``)

.. admonition:: Argus Alerter
   :class: argus

   Results are paged with point in time + ``search_after`` on Elasticsearch 7.12 and newer (``use_pit: true``, the
   default, set in ``config.yaml``), and with scroll otherwise (OpenSearch). Paging is iterative: ``max_scrolling_count``
   is honoured but there is no 990 pages limit. A result that fits one page (``max_query_size``) is read with a plain
   search, without opening a point in time.


filter
^^^^^^

``filter``: A list of Elasticsearch query DSL filters that is used to query Elasticsearch. Argus Alerter will query Elasticsearch using the format
``{'filter': {'bool': {'must': [config.filter]}}}`` with an additional timestamp range filter.
All of the results of querying with these filters are passed to the ``RuleType`` for analysis.
For more information writing filters, see :ref:`Writing Filters <writingfilters>`. (Required, Elasticsearch query DSL, no default)

include
^^^^^^^

``include``: A list of terms that should be included in query results and passed to rule types and alerts. When set, only those
fields, along with '@timestamp', ``query_key``, ``compare_key``, and ``top_count_keys``  are included, if present.
(Optional, list of strings, default all fields)

.. admonition:: Argus Alerter
   :class: argus

   By default Argus Alerter only fetches the fields the rule type needs (timestamp, ``query_key``, compared fields...)
   and fetches the full document with ``_mget`` for the few matches, so the alert text is the same. Setting ``include``
   fetches exactly those fields, as in ElastAlert 2. See also :ref:`fetch_full_source <fetch_full_source>`.


include_fields
^^^^^^^^^^^^^^

``include_fields``: A list of fields that should be included in query results and passed to rule types and alerts. If ``_source_enabled`` is False,
only these fields and those from ``include`` are included.  When ``_source_enabled`` is True, these are in addition to source.  This is used
for runtime fields, script fields, etc.  This only works with Elasticsearch version 7.11 and newer.  (Optional, list of strings, no default)

include_rule_params_in_matches
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

``include_rule_params_in_matches``: This is an optional list of rule parameter names that will have their values copied from the rule into the match records prior to sending out alerts. This allows alerters to have access to specific data in the originating rule. The parameters will be keyed into the match with a ``rule_param_`` prefix. For example, if the ``name`` rule parameter is specified in this list, the match record will have access to the rule name via the ``rule_param_name`` field. Including parameters with complex types, such as maps (Dictionaries) or lists (Arrays) can cause problems if the alerter is unable to convert these into formats that it needs. For example, including the ``query_key`` list parameter in matches that use the http_post2 alerter can cause JSON serialization errors.

.. note::

    That this option can cause performance to degrade when a rule is triggered with many matching records since each match record will need to have the rule parameter data copied into it. See the ``include_rule_params_in_first_match_only`` boolean setting, which can mitigate this performance degradation. This performance degradation is more likely to occur with aggregated alerts.

Example::

    include_rule_params_in_matches:
    - name
    - some_custom_param

.. admonition:: Argus Alerter
   :class: argus

   Not supported: a rule setting it is rejected at load.


include_rule_params_in_first_match_only
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

``include_rule_params_in_first_match_only``: When using the ``include_rule_params_in_matches`` setting mentioned above, optionally set to this setting to ``True`` to only copy the rule parameters into the first match record. This is primarily useful for aggregation rules that match hundreds or thousands of records during each run, and where only the first match is used in the alerter. The effectiveness of this setting is dependent upon which alerter(s) are being used. For example, using this setting with ``True`` in a rule that uses the http_post2 alerter will not be useful, since that alerter simply iterates across all matches and POSTs them to the HTTP URL. This would cause only the first POST to have the additional rule parameter values.

.. admonition:: Argus Alerter
   :class: argus

   Has no effect, since ``include_rule_params_in_matches`` is rejected.


top_count_keys
^^^^^^^^^^^^^^

``top_count_keys``: A list of fields. Argus Alerter will perform a terms query for the top X most common values for each of the fields,
where X is 5 by default, or ``top_count_number`` if it exists.
For example, if ``num_events`` is 100, and ``top_count_keys`` is ``- "username"``, the alert will say how many of the 100 events
have each username, for the top 5 usernames. When this is computed, the time range used is from ``timeframe`` before the most recent event
to 10 minutes past the most recent event. Because Argus Alerter uses an aggregation query to compute this, it will attempt to use the
field name plus ".keyword" to count unanalyzed terms. To turn this off, set ``raw_count_keys`` to false.

top_count_number
^^^^^^^^^^^^^^^^

``top_count_number``: The number of terms to list if ``top_count_keys`` is set. (Optional, integer, default 5)

raw_count_keys
^^^^^^^^^^^^^^

``raw_count_keys``: If true, all fields in ``top_count_keys`` will have ``.keyword`` appended to them.  This used to be ".raw" in older Elasticsearch versions, but the setting name `raw_count_keys` was left as-is to avoid breaking existing installations. (Optional, boolean, default true)

description
^^^^^^^^^^^

``description``: text describing the purpose of rule. (Optional, string, default empty string)
Can be referenced in custom alerters to provide context as to why a rule might trigger.

kibana_url
^^^^^^^^^^

``kibana_url``: The base url of the Kibana application. If not specified, a URL will be constructed using ``es_host``
and ``es_port``.

This value will be used if ``generate_kibana_discover_url`` is true and ``kibana_discover_app_url`` is a relative path

(Optional, string, default ``http://<es_host>:<es_port>/_plugin/kibana/``)

kibana_username
^^^^^^^^^^^^^^^

``kibana_username``: The username used to make basic authenticated API requests against Kibana.
This value is only used if ``shorten_kibana_discover_url`` is true.

(Optional, string, no default)

kibana_password
^^^^^^^^^^^^^^^

``kibana_password``: The password used to make basic authenticated API requests against Kibana.
This value is only used if ``shorten_kibana_discover_url`` is true.

(Optional, string, no default)

kibana_verify_certs
^^^^^^^^^^^^^^^^^^^

``kibana_verify_certs``: Whether or not to verify TLS certificates when querying Kibana. (Optional, boolean, default True)

generate_kibana_discover_url
^^^^^^^^^^^^^^^^^^^^^^^^^^^^

``generate_kibana_discover_url``: Enables the generation of the ``kibana_discover_url`` variable for the Kibana Discover application.
This setting requires the following settings are also configured:

- ``kibana_discover_app_url``
- ``kibana_discover_version``
- ``kibana_discover_index_pattern_id``

``generate_kibana_discover_url: true``

Example kibana_discover_app_url only usage::

    generate_kibana_discover_url: true
    kibana_discover_app_url: "http://localhost:5601/app/discover#/"
    kibana_discover_index_pattern_id: "4babf380-c3b1-11eb-b616-1b59c2feec54"
    kibana_discover_version: "7.15"
    alert_text: '{}'
    alert_text_args: [ kibana_discover_url ]
    alert_text_type: alert_text_only

Example kibana_url + kibana_discover_app_url usage::

    generate_kibana_discover_url: true
    kibana_url: "http://localhost:5601/"
    kibana_discover_app_url: "app/discover#/"
    kibana_discover_index_pattern_id: "4babf380-c3b1-11eb-b616-1b59c2feec54"
    kibana_discover_version: "7.15"
    alert_text: '{}'
    alert_text_args: [ kibana_discover_url ]
    alert_text_type: alert_text_only

shorten_kibana_discover_url
^^^^^^^^^^^^^^^^^^^^^^^^^^^

``shorten_kibana_discover_url``: Enables the shortening of the generated Kibana Discover urls.
In order to use the Kibana Shorten URL REST API, the ``kibana_discover_app_url`` must be provided
as a relative url (e.g. app/discover?#/).

Argus Alerter may need to authenticate with Kibana to invoke the Kibana Shorten URL REST API. The
supported authentication methods are:

- Basic authentication by specifying ``kibana_username`` and ``kibana_password``
- AWS authentication (if configured already for ElasticSearch)

(Optional, bool, false)

.. admonition:: Argus Alerter
   :class: argus

   AWS SigV4 signing of the shortener request is not supported and is rejected at load.


kibana_discover_app_url
^^^^^^^^^^^^^^^^^^^^^^^

``kibana_discover_app_url``: The url of the Kibana Discover application used to generate the ``kibana_discover_url`` variable.
This value can use `$VAR` and `${VAR}` references to expand environment variables.
This value should be relative to the base kibana url defined by ``kibana_url`` and will vary depending on your installation.

``kibana_discover_app_url: app/discover#/``

(Optional, string, no default)

kibana_discover_security_tenant
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

``kibana_discover_security_tenant``: The Kibana security tenant to include in the generated
``kibana_discover_url`` variable.

(Optional, string, no default)

kibana_discover_version
^^^^^^^^^^^^^^^^^^^^^^^

``kibana_discover_version``: Older version of Kibana use an obsolete URL shortener API. If using a version between 7.0 and 7.15 you must specify that major and minor version here.

Note that Argus Alerter only supports Kibana version 7.0 or newer.

Example:

``kibana_discover_version: '7.15'``

kibana_discover_index_pattern_id
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

``kibana_discover_index_pattern_id``: The id of the data view to link to in the Kibana Discover application.
These ids are usually generated and can be found in url of the ``Data Views`` page, or by exporting its saved object.

In this documentation all references of "index pattern" refer to the similarly named concept in Kibana 8+ called "data view".

Example export of an index pattern's saved object:

.. code-block:: text

    [
        {
            "_id": "4e97d188-8a45-4418-8a37-07ed69b4d34c",
            "_type": "index-pattern",
            "_source": { ... }
        }
    ]

You can modify an index pattern's id by exporting the saved object, modifying the ``_id`` field, and re-importing.

``kibana_discover_index_pattern_id: 4e97d188-8a45-4418-8a37-07ed69b4d34c``

kibana_discover_columns
^^^^^^^^^^^^^^^^^^^^^^^

``kibana_discover_columns``: The columns to display in the generated Kibana Discover application link.
Defaults to the ``_source`` column.

``kibana_discover_columns: [ timestamp, message ]``

kibana_discover_from_timedelta
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

``kibana_discover_from_timedelta``:  The offset to the `from` time of the Kibana Discover link's time range.
The `from` time is calculated by subtracting this timedelta from the event time.  Defaults to 10 minutes.

``kibana_discover_from_timedelta: minutes: 2``

kibana_discover_to_timedelta
^^^^^^^^^^^^^^^^^^^^^^^^^^^^

``kibana_discover_to_timedelta``:  The offset to the `to` time of the Kibana Discover link's time range.
The `to` time is calculated by adding this timedelta to the event time.  Defaults to 10 minutes.

``kibana_discover_to_timedelta: minutes: 2``

opensearch_url
^^^^^^^^^^^^^^

``opensearch_url``: The base url of the opensearch application. If not specified, a URL will be constructed using ``es_host``
and ``es_port``.

This value will be used if ``generate_opensearch_discover_url`` is true and ``opensearch_discover_app_url`` is a relative path

(Optional, string, default ``http://<opensearch_host>:<opensearch_port>/_plugin/_dashboards/``)

generate_opensearch_discover_url
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

``generate_opensearch_discover_url``: Enables the generation of the ``opensearch_discover_url`` variable for the Opensearch Discover application.
This setting requires the following settings are also configured:

- ``opensearch_discover_app_url``
- ``opensearch_discover_version``
- ``opensearch_discover_index_pattern_id``

``generate_opensearch_discover_url: true``

Example opensearch_discover_app_url only usage for opensearch::

    generate_opensearch_discover_url: true
    opensearch_discover_app_url: "http://localhost:5601/app/data-explorer/discover?security_tenant=Admin#"
    opensearch_discover_index_pattern_id: "4babf380-c3b1-11eb-b616-1b59c2feec54"
    opensearch_discover_version: "2.11"
    alert_text: '{}'
    alert_text_args: [ opensearch_discover_url ]
    alert_text_type: alert_text_only

Example opensearch_url + opensearch_discover_app_url usage for opensearch::

    generate_opensearch_discover_url: true
    opensearch_url: "http://localhost:5601/"
    opensearch_discover_app_url: "app/data-explorer/discover?security_tenant=Admin#"
    opensearch_discover_index_pattern_id: "4babf380-c3b1-11eb-b616-1b59c2feec54"
    opensearch_discover_version: "2.11"
    alert_text: '{}'
    alert_text_args: [ opensearch_discover_url ]
    alert_text_type: alert_text_only

opensearch_discover_app_url
^^^^^^^^^^^^^^^^^^^^^^^^^^^

``opensearch_discover_app_url``: The url of the opensearch Discover application used to generate the ``opensearch_discover_url`` variable.
This value can use `$VAR` and `${VAR}` references to expand environment variables.
This value should be relative to the base opensearch url defined by ``opensearch_url`` and will vary depending on your installation.

``opensearch_discover_app_url: app/discover#/``

(Optional, string, no default)

opensearch_discover_version
^^^^^^^^^^^^^^^^^^^^^^^^^^^

``opensearch_discover_version``: Specifies the version of the opensearch Discover application. Currently unused.

Note that Argus Alerter only supports Discover version 2.11 or newer.

Example:

``opensearch_discover_version: '2.11'``

opensearch_discover_index_pattern_id
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

``opensearch_discover_index_pattern_id``: The id of the index pattern to link to in the opensearch Discover application.
These ids are usually generated and can be found in url of the index pattern management page, or by exporting its saved object.


Example export of an index pattern's saved object:

.. code-block:: text

    [
        {
            "_id": "4e97d188-8a45-4418-8a37-07ed69b4d34c",
            "_type": "index-pattern",
            "_source": { ... }
        }
    ]

You can modify an index pattern's id by exporting the saved object, modifying the ``_id`` field, and re-importing.

``opensearch_discover_index_pattern_id: 4e97d188-8a45-4418-8a37-07ed69b4d34c``

opensearch_discover_columns
^^^^^^^^^^^^^^^^^^^^^^^^^^^

``opensearch_discover_columns``: The columns to display in the generated opensearch Discover application link.
Defaults to the ``_source`` column.

``opensearch_discover_columns: [ timestamp, message ]``

opensearch_discover_from_timedelta
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

``opensearch_discover_from_timedelta``:  The offset to the `from` time of the opensearch Discover link's time range.
The `from` time is calculated by subtracting this timedelta from the event time.  Defaults to 10 minutes.

``opensearch_discover_from_timedelta: minutes: 2``

opensearch_discover_to_timedelta
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

``opensearch_discover_to_timedelta``:  The offset to the `to` time of the opensearch Discover link's time range.
The `to` time is calculated by adding this timedelta to the event time.  Defaults to 10 minutes.

``opensearch_discover_to_timedelta: minutes: 2``

use_local_time
^^^^^^^^^^^^^^

``use_local_time``: Whether to convert timestamps to the local time zone in alerts. If false, timestamps will
be converted to UTC, which is what Argus Alerter uses internally. (Optional, boolean, default true)

match_enhancements
^^^^^^^^^^^^^^^^^^

``match_enhancements``: A list of enhancement modules to use with this rule. An enhancement module is given the match
dictionary and can modify it, or drop it, before it is passed to the alerter. The enhancements will be run after silence and realert
is calculated and in the case of aggregated alerts, right before the alert is sent. This can be changed by setting ``run_enhancements_first``.
Each entry is a module name, or a map with one module name and its options. See :doc:`enhancements` for more
information. (Optional, list, no default)

.. admonition:: Argus Alerter
   :class: argus

   Python enhancement classes cannot be loaded and are rejected at load. Enhancements are Rust modules compiled
   into the binary: ElastAlert 2's ``TimeEnhancement`` (also as ``elastalert.enhancements.TimeEnhancement``) and the
   ``rust.add_field``, ``rust.drop_if`` and ``rust.lookup`` modules. See :doc:`enhancements`.


jinja_filters
^^^^^^^^^^^^^^^^^^

``jinja_filters``: A list of custom `Jinja2 filters <https://jinja.palletsprojects.com/en/stable/api/#writing-filters>`_ to load.
The filters are specified as ``module.file.ClassName``. (Optional, list of strings, no default)

.. admonition:: Argus Alerter
   :class: argus

   Custom Jinja filters are Python classes and cannot be loaded: a non-empty list is rejected at load. An empty list is accepted.


run_enhancements_first
^^^^^^^^^^^^^^^^^^^^^^

``run_enhancements_first``: If set to true, enhancements will be run as soon as a match is found. This means that they can be changed
or dropped before affecting realert or being added to an aggregation. Silence stashes will still be created before the
enhancement runs, meaning even if the enhancement drops the match, the rule will still be silenced. (Optional, boolean, default false)

query_key
^^^^^^^^^

``query_key``: Having a query key means that realert time will be counted separately for each unique value of ``query_key``. For rule types which
count documents, such as spike, frequency and flatline, it also means that these counts will be independent for each unique value of ``query_key``.
For example, if ``query_key`` is set to ``username`` and ``realert`` is set, and an alert triggers on a document with ``{'username': 'bob'}``,
additional alerts for ``{'username': 'bob'}`` will be ignored while other usernames will trigger alerts. Documents which are missing the
``query_key`` will be grouped together. A list of fields may also be used, which will create a compound query key. This compound key is
treated as if it were a single field whose value is the component values, or "None", joined by commas. A new field with the key
"field1,field2,etc" will be created in each document and may conflict with existing fields of the same name.

aggregation_key
^^^^^^^^^^^^^^^

``aggregation_key``: Having an aggregation key in conjunction with an aggregation will make it so that each new value encountered for the aggregation_key field will result in a new, separate aggregation window.

summary_table_fields
^^^^^^^^^^^^^^^^^^^^

``summary_table_fields``: Specifying the summmary_table_fields in conjunction with an aggregation will make it so that each aggregated alert will contain a table summarizing the values for the specified fields in all the matches that were aggregated together. Each entry may be a string field path, or a dict of the form ``{path: <field>, header: <column label>}`` to override the rendered column heading; ``header`` defaults to ``path`` when omitted. See the prose section above for an example.

summary_table_type
^^^^^^^^^^^^^^^^^^^^

``summary_table_type``: One of: ``ascii`` or ``markdown`` or ``html``. Select the table type to use for the aggregation summary. Defaults to ``ascii`` for the classical text based table.

summary_table_max_rows
^^^^^^^^^^^^^^^^^^^^^^

``summary_table_max_rows``: Limit the maximum number of rows that will be shown in the summary table.

summary_prefix
^^^^^^^^^^^^^^^^^^^^

``summary_prefix``: Specify a prefix string, which will be added in front of the aggregation summary table. This string is currently not subject to any formatting.

summary_suffix
^^^^^^^^^^^^^^^^^^^^

``summary_suffix``: Specify a suffix string, which will be added after the aggregation summary table. This string is currently not subject to any formatting.

timestamp_field
^^^^^^^^^^^^^^^

``timestamp_field``: Specify the name of the document field containing the timestamp. 
By default, the field ``@timestamp`` is used to query Elasticsearch. 
If ``timestamp_field`` is set, this date field will be considered whenever querying, filtering and aggregating based on timestamps.
(Optional, string, default @timestamp).

timestamp_type
^^^^^^^^^^^^^^

``timestamp_type``: One of ``iso``, ``unix``, ``unix_ms``, ``custom``. This option will set the type of ``@timestamp`` (or ``timestamp_field``)
used to query Elasticsearch. ``iso`` will use ISO8601 timestamps, which will work with most Elasticsearch date type field. ``unix`` will
query using an integer unix (seconds since 1/1/1970) timestamp. ``unix_ms`` will use milliseconds unix timestamp. ``custom`` allows you to define
your own ``timestamp_format``. The default is ``iso``.
(Optional, string enum, default iso).

.. admonition:: Argus Alerter
   :class: argus

   ``iso``, ``unix``, ``unix_ms`` and ``custom`` are supported (``unix`` and ``unix_ms`` are untested). ``custom`` uses
   ``timestamp_format``, ``timestamp_format_expr`` and ``timestamp_to_datetime_format_expr``, see below.


timestamp_format
^^^^^^^^^^^^^^^^

``timestamp_format``: In case Elasticsearch used custom date format for date type field, this option provides a way to define custom timestamp
format to match the type used for Elastisearch date type field. This option is only valid if ``timestamp_type`` set to ``custom``.
(Optional, string, default '%Y-%m-%dT%H:%M:%SZ').

.. admonition:: Argus Alerter
   :class: argus

   Directives ``%Y %m %d %H %M %S %f %z`` and ``%%`` are supported, any other one is rejected at load. A timestamp
   without offset is UTC, ``%z`` is written as ``+0000``.

timestamp_format_expr
^^^^^^^^^^^^^^^^^^^^^

``timestamp_format_expr``: In case Elasticsearch used custom date format for date type field, this option provides a way to adapt the
value obtained converting a datetime through ``timestamp_format``, when the format cannot match perfectly what defined in Elasticsearch.
When set, this option is evaluated as a Python expression along with a *globals* dictionary containing the original datetime instance
named ``dt`` and the timestamp to be refined, named ``ts``. The returned value becomes the timestamp obtained from the datetime.
For example, when the date type field in Elasticsearch uses milliseconds (``yyyy-MM-dd'T'HH:mm:ss.SSS'Z'``) and ``timestamp_format``
option is ``'%Y-%m-%dT%H:%M:%S.%fZ'``, Elasticsearch would fail to parse query terms as they contain microsecond values - that is
it gets 6 digits instead of 3 - since the ``%f`` placeholder stands for microseconds for Python *strftime* method calls.
Setting ``timestamp_format_expr: 'ts[:23] + ts[26:]'`` will truncate the value to milliseconds granting Elasticsearch compatibility.
This option is only valid if ``timestamp_type`` set to ``custom``.
(Optional, string, no default).

.. admonition:: Argus Alerter
   :class: argus

   Both ``*_expr`` options are Python expressions upstream. Only string literals and ``ts[a:b]`` slices joined by ``+``
   are accepted (``ts[:23]``, ``ts[:23] + ts[26:]``, ``ts[:-1] + 'x'``), with Python slice semantics; anything else
   (``dt``, method calls, an index ``ts[3]``) is rejected at load.

timestamp_to_datetime_format_expr
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

``timestamp_to_datetime_format_expr``: In the same spirit as timestamp_format_expr, in case Elasticsearch used custom date format for date type field,
this option provides a way to adapt the value (as a string) returned by an Elasticsearch query before converting it into a datetime used by elastalert.
The changes are applied before converting the timestamp string to a datetime using ``timestamp_format``. This is useful when the format cannot match perfectly what is returned by Elasticsearch. When set, this option is evaluated as a Python expression along with a *globals* dictionary containing the original timestamp to be refined (as a string) named ``ts``. The returned value will be parse into a python datetime using the previously defined format (or using the default '%Y-%m-%dT%H:%M:%SZ').

For example, when the date type field returned by Elasticsearch uses nanoseconds (``yyyy-MM-dd'T'HH:mm:ss.SSS.XXXXXX``) and ``timestamp_format``
option is ``'%Y-%m-%dT%H:%M:%S.%f'`` (ns are not supported in python datetime.datetime.strptime), Elasticsearch would fail to parse the timestamp terms as they contain nanoseconds values - that is it gets 3 additional digits that can't be parsed, throwing the exception``ValueError: unconverted data remains: XXX``. Setting ``timestamp_to_datetime_format_expr: 'ts[:23]'`` will truncate the value to milliseconds, allowing a good conversion in a datetime object. This option is only valid if ``timestamp_type`` set to ``custom``. 
(Optional, string, no default).

_source_enabled
^^^^^^^^^^^^^^^

``_source_enabled``: If true, Argus Alerter will use _source to retrieve fields from documents in Elasticsearch. If false,
Argus Alerter will use ``fields`` to retrieve stored fields. Both of these are represented internally as if they came from ``_source``.
See https://www.elastic.co/guide/en/elasticsearch/reference/current/mapping-fields.html for more details. The fields used come from ``include``,
see above for more details. (Optional, boolean, default True)

.. admonition:: Argus Alerter
   :class: argus

   ``_source_enabled: false`` is not supported: the rule is rejected at load.


scan_entire_timeframe
^^^^^^^^^^^^^^^^^^^^^

``scan_entire_timeframe``: If true, when Argus Alerter starts, it will always start querying at the current time minus the timeframe.
``timeframe`` must exist in the rule. This may be useful, for example, if you are using a flatline rule type with a large timeframe,
and you want to be sure that if Argus Alerter restarts, you can still get alerts. This may cause duplicate alerts for some rule types,
for example, Frequency can alert multiple times in a single timeframe, and if Argus Alerter were to restart with this setting, it may
scan the same range again, triggering duplicate alerts.

Some rules and alerts require additional options, which also go in the top level of the rule configuration file.

query_timezone
^^^^^^^^^^^^^^

``query_timezone``: Whether to convert UTC time to the specified time zone in rule queries.
If not set, start and end time of query will be used UTC. (Optional, string, default empty string)

Example value : query_timezone: "Europe/Istanbul"

.. _active_hours:

active_hours
^^^^^^^^^^^^

.. admonition:: Argus Alerter
   :class: argus

   New in Argus Alerter. ElastAlert 2 ignores the key and alerts at all hours.

``active_hours``: Only alert on matches whose timestamp falls inside one of these windows. A match outside every window
is ignored (``Ignoring match for rule X outside active_hours``) before realert and silence bookkeeping, so it does not
silence the rule either. The rule keeps running outside the windows, so its state (counts, known terms, chains) stays
continuous. (Optional, no default)

- ``timezone``: IANA time zone name, such as ``Europe/Paris``. Daylight saving follows the time zone. Default ``UTC``.
- ``windows``: a list of ``{days: [...], from: "HH:MM", to: "HH:MM"}``.

  - ``days``: any of ``mon``, ``tue``, ``wed``, ``thu``, ``fri``, ``sat``, ``sun``. Default: every day.
  - ``to`` is exclusive. A ``from`` later than ``to`` crosses midnight, and the window belongs to its start day.

The decision is made on the match timestamp, not on the clock, so it also applies to ``--start`` / ``--end`` replays and
to ``test-rule``. Compare with ``limit_execution``, which stops the rule itself.

.. code-block:: yaml

    active_hours:
      timezone: Europe/Paris
      windows:
      - days: [mon, tue, wed, thu, fri]
        from: "08:00"
        to: "19:00"
      - days: [sat]
        from: "22:00"      # Saturday 22:00 to Sunday 06:00
        to: "06:00"

.. _mitre_attack:

mitre_attack
^^^^^^^^^^^^

.. admonition:: Argus Alerter
   :class: argus

   New in Argus Alerter. ElastAlert 2 ignores the key, so the rule still runs there.

``mitre_attack``: The MITRE ATT&CK techniques the rule detects. It does not change what the rule matches. It is
written to the alert documents, passed to some alerters and exported as an ATT&CK Navigator layer by
``argus mitre-layer`` (see :ref:`mitre_layer`). (Optional, a technique ID or a list, no default)

Each entry is a technique or sub-technique ID (``T1078``, ``T1059.001``), or a map ``{technique: ID, tactic: name}``
to file a technique that belongs to several tactics under only one of them. Without ``tactic``, the technique counts
under every tactic it belongs to. Tactics are ATT&CK short names, such as ``initial-access``. ``Initial Access`` and
``initial_access`` are also accepted.

.. code-block:: yaml

    mitre_attack:
    - T1059.001
    - technique: T1078
      tactic: initial-access

The rule is **rejected at load** if an ID is malformed, is not a technique of Enterprise ATT&CK, or the tactic is not
one of the technique's. A deprecated or revoked technique loads with a warning that names its replacement, so a new
ATT&CK release never stops a rule. Argus Alerter includes a copy of Enterprise ATT&CK (v20). To check against another
release, set ``mitre_attack_data`` in ``config.yaml`` (see :ref:`argus_config`).

The techniques are used in these places:

- Writeback: every alert document gets ``mitre_attack: {techniques: [...], tactics: [...]}``.
- Jinja: in ``alert_text_type: alert_text_jinja`` templates, ``mitre_attack`` is a list of
  ``{id, name, tactics, url}``. With ``alert_text_args``, ``mitre_attack`` gives the value as written in the rule.
- ``hivealerter`` and ``iris``: tags in Sigma's spelling (``attack.t1059.001``, ``attack.execution``) are added after
  the configured tags.

.. _ingest_timestamp_field:

ingest_timestamp_field
^^^^^^^^^^^^^^^^^^^^^^

.. admonition:: Argus Alerter
   :class: argus

   New in Argus Alerter. Without it the behaviour is ElastAlert 2's.

``ingest_timestamp_field``: Query on the ingest time instead of the event time, and continue exactly from the previous
``endtime``, so the ``buffer_time`` overlap is not read again on every run. Late documents (old event time, recent ingest
time) are then found exactly once. The field must be set by your ingest pipeline, for example ``event.ingested``.
It is not supported by the aggregation rule types. (Optional, string, no default)

.. code-block:: yaml

    ingest_timestamp_field: event.ingested

.. _filter_terms_file:

filter_terms_file
^^^^^^^^^^^^^^^^^

.. admonition:: Argus Alerter
   :class: argus

   New in Argus Alerter. ElastAlert 2 does not load a rule that has it.

``filter_terms_file``: adds a ``terms`` filter built from a text file, for lists of indicators (IP addresses, domains,
hashes, users). It is a map, or a list of maps, with:

- ``field``: the field to match.
- ``path``: the file, one value per line (blank lines and lines starting with ``#`` are skipped). A relative path is
  relative to the rule file.
- ``negate``: when true the rule ignores the documents whose field is in the list. (Optional, boolean, default false)

.. code-block:: yaml

    filter_terms_file:
    - field: source.ip
      path: iocs/bad_ips.txt        # 10.1.2.3 and CIDR ranges such as 203.0.113.0/24 on an ip field
    - field: user.name
      path: iocs/service_accounts.txt
      negate: true

The file is read when the rule loads and again whenever it changes, like an imported file, and the rule keeps its
state. The rule does not load when the file is missing, has no value, or has more than 65,536 values (the limit of
Elasticsearch for a ``terms`` query).

.. _exceptions:

exceptions
^^^^^^^^^^

.. admonition:: Argus Alerter
   :class: argus

   New in Argus Alerter. ElastAlert 2 ignores it, and would alert on the documents it excludes.

``exceptions``: documents the rule must not see, e.g. a scanner or service accounts. Each entry is a map with:

- ``name``: required, unique in the rule.
- ``match``: a Sigma selection. Keys are ``field`` or ``field|modifier`` (``startswith``, ``contains``, ``endswith``,
  ``re``, ``cidr``, ``gt``... as in :ref:`Sigma rules <sigma>`), several keys are an AND, a list of values is an OR, and a
  list of maps is an OR of selections. Field names are used as written.
- ``query``: instead of ``match``, a raw Query DSL query. Give one of the two.
- ``reason``: free text. (Optional)
- ``expires``: ``2026-12-31`` (00:00 UTC of that day) or ``2026-12-31T10:00:00Z``. After that the exception is ignored and
  the rule is reloaded without it, with a warning. (Optional)

.. code-block:: yaml

    exceptions:
    - name: scanner_nessus
      reason: weekly vulnerability scan
      expires: 2026-12-31
      match:
        source.ip|cidr: 10.20.0.0/24
    - name: service_accounts
      match:
        user.name|startswith: svc_
        host.name: [bastion01, bastion02]
    - name: raw
      query:
        range: {process.pid: {lt: 10}}

The exceptions are one ``bool.must_not`` added to the ``filter``: the documents are excluded by Elasticsearch, so
``frequency`` counts, ``cardinality``, ``baseline`` and the other rule types never see them, and on a ``correlation``
rule they apply to every leaf. They do not work with an ``eql`` or ``esql`` filter. Combined with ``import:`` the lists
are merged, so a base rule can carry the exceptions shared by many rules.

.. _read_doc_values:

read_doc_values
^^^^^^^^^^^^^^^

.. admonition:: Argus Alerter
   :class: argus

   New in Argus Alerter. ElastAlert 2 ignores it.

``read_doc_values``: read the few fields a rule needs (the timestamp and the ``query_key``) from doc values
(``docvalue_fields``) instead of ``_source``. Elasticsearch then does not decompress the stored document of every hit:
a 400,000 document range reads in 0.6 s of search time instead of 1.6 s, and a ``frequency`` rule over the same data
runs about 25 % faster. The whole documents of the matches are still fetched with ``_mget``, so the alerts are the same.

It applies to ``frequency``, ``flatline``, ``spike`` and ``correlation`` rules with an ISO timestamp, without ``include``
or ``fetch_full_source`` (the rule does not load otherwise). The first time a rule reads an index, Argus Alerter checks
the mapping: every fetched field must be a keyword, number, boolean, ip or date with one type. If one is not (a
``text`` field, an object, a field mapped differently in two indices) a warning is logged once and ``_source`` is read.
Two differences remain with ``_source``: a ``keyword`` value longer than its ``ignore_above`` is not in doc values, and a
field with several values comes back sorted and without duplicates. (Optional, boolean, default false)

.. _split_on_limit:

split_on_limit
^^^^^^^^^^^^^^

.. admonition:: Argus Alerter
   :class: argus

   New in Argus Alerter. ElastAlert 2 ignores it.

``split_on_limit``: ``eql`` and ``esql`` filters cannot be paged: a query range that returns ``max_query_size``
results loses the rest, and a warning says so (as in ElastAlert 2). With ``split_on_limit: true`` the range is cut in
two, each half is read on its own, and again if it is still full, down to one millisecond. Every result is seen, at the
cost of more requests on busy ranges. The rule does not load with this option when it has no ``eql`` or ``esql``
filter, since other searches are paged already. (Optional, boolean, default false)

.. _search_options:

search_timeout, terminate_after, preference, routing
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

.. admonition:: Argus Alerter
   :class: argus

   New in Argus Alerter. ElastAlert 2 ignores these options.

``search_timeout``: Elasticsearch stops a search of this rule after this time (a time map, at least one millisecond).
Elasticsearch then answers with what it has found so far; Argus Alerter treats this as an error and reads the same range
again at the next run, so no event is skipped. With ``allow_queries_on_degraded_indices: true`` the partial result is used
and a warning is logged. (Optional, time, no default)

``terminate_after``: Each shard stops collecting after this many documents. Only for rules where a few documents are
enough (``any`` on a rare event, for instance): the documents past the limit are never seen, so a ``frequency`` or
``correlation`` rule would count too few. (Optional, int, no default)

``preference`` and ``routing``: sent as the same parameters of the search, and of the point in time. (Optional, string)

.. _fetch_full_source:

fetch_full_source
^^^^^^^^^^^^^^^^^

.. admonition:: Argus Alerter
   :class: argus

   New in Argus Alerter.

``fetch_full_source``: Argus Alerter normally asks Elasticsearch only for the fields the rule type needs, then fetches
the whole document of each match. Set this to ``true`` to fetch the whole ``_source`` of every hit, as ElastAlert 2 does.
This is slower, but useful while debugging. (Optional, boolean, default false)

.. _testing :

Testing Your Rule
=================

Once you've written a rule configuration, you will want to validate it. To do so, you can either run Argus Alerter in debug mode,
or use ``argus test-rule``, a subcommand that makes various aspects of testing easier.

It can:

- Check that the configuration file loaded successfully.

- Check that the Elasticsearch filter parses.

- Run against the last X day(s) and the show the number of hits that match your filter.

- Show the available terms in one of the results.

- Save documents returned to a JSON file.

- Run Argus Alerter using either a JSON file or actual results from Elasticsearch.

- Print out debug alerts or trigger real alerts.

- Check that, if they exist, the primary_key, compare_key and include terms are in the results.

- Show what metadata documents would be written to ``elastalert_status``.

Without any optional arguments, it will run Argus Alerter over the last 24 hours and print out any alerts that would have occurred.
Here is an example test run which triggered an alert:

.. code-block:: console

    $ argus --config config.yaml test-rule my_rules/rule1.yaml
    Successfully Loaded Example rule1

    Got 105 hits from the last 1 day

    Available terms in first hit:
        @timestamp
        field1
        field2
        ...
    Included term this_field_doesnt_exist may be missing or null

    INFO:root:Queried rule Example rule1 from 6-16 15:21 PDT to 6-17 15:21 PDT: 105 hits
    INFO:root:Alert for Example rule1 at 2015-06-16T23:53:12Z:
    INFO:root:Example rule1

    At least 50 events occurred between 6-16 18:30 PDT and 6-16 20:30 PDT

    field1:
    value1: 25
    value2: 25

    @timestamp: 2015-06-16T20:30:04-07:00
    field1: value1
    field2: something


    Would have written the following documents to elastalert_status:

    silence - {'rule_name': 'Example rule1', '@timestamp': datetime.datetime( ... ), 'exponent': 0, 'until':
    datetime.datetime( ... )}

    elastalert_status - {'hits': 105, 'matches': 1, '@timestamp': datetime.datetime( ... ), 'rule_name': 'Example rule1',
    'starttime': datetime.datetime( ... ), 'endtime': datetime.datetime( ... ), 'time_taken': 3.1415926}

Note that Docker users can also run the test tool:

.. code-block:: console

    $ docker run --rm -it --net es_default \
        -v $(pwd)/config.yaml:/opt/argus/config.yaml \
        -v $(pwd)/rules:/opt/argus/rules \
        argus --config /opt/argus/config.yaml \
        test-rule /opt/argus/rules/example_frequency.yaml

If you want to specify an alternate configuration file to use, you can add the config flag::

    --config <path-to-config-file>

The configuration preferences will be loaded as follows:
    1. Configurations specified in the yaml file.
    2. Configurations specified in the config file, if specified.
    3. Default configurations, for the tool to run.

Note that everything between "Alert for Example rule1 at ..." and "Would have written the following ..." is the exact text body that an alert would have.
See the section below on alert content for more details.
Also note that datetime objects are converted to ISO8601 timestamps when uploaded to Elasticsearch. See :ref:`the section on metadata <metadata>` for more details.

Other options include:

``--schema-only``: Only perform schema validation on the file. It will not load modules or query Elasticsearch. This may catch invalid YAML
and missing or misconfigured fields.

``--count-only``: Only find the number of matching documents and list available fields. Argus Alerter will not be run and documents will not be downloaded.

``--days N``: Instead of the default 1 day, query N days. For selecting more specific time ranges, use ``--start``
and ``--end``.

``--start <timestamp>`` The starting date/time of the search filter's time range. The timestamp is formatted as
``YYYY-MM-DDTHH:MM:SS`` (UTC) or with timezone ``YYYY-MM-DDTHH:MM:SS-XX:00``
(UTC-XX). If ``timeframe`` is specified, defaults to the ending time - timeframe. Otherwise defaults to ending time - 1 day.

``--end <timestamp>`` The ending date/time of the search filter's time range. The timestamp is formatted as
``YYYY-MM-DDTHH:MM:SS`` (UTC) or with timezone ``YYYY-MM-DDTHH:MM:SS-XX:00``
(UTC-XX). Defaults to the current time.

``--save-json FILE``: Save all documents downloaded to a file as JSON. This is useful if you wish to modify data while testing or do offline
testing in conjunction with ``--data FILE``. A maximum of 10,000 documents will be downloaded.

``--data FILE``: Use a JSON file as a data source instead of Elasticsearch. The file should be a single list containing objects,
rather than objects on separate lines. Note than this uses mock functions which mimic some Elasticsearch query methods and is not
guaranteed to have the exact same results as with Elasticsearch. For example, analyzed string fields may behave differently.

``--use-downloaded``: Download the range first (as with ``--save-json``), then test on the downloaded documents.

``--max-query-size N``: Maximum number of documents to download.

``--alert``: Trigger real alerts instead of the debug (logging text) alert.

``--formatted-output``: Output results in formatted JSON (one JSON document).

``--stop-error``: Stop at the first error.

Exit codes: ``2`` query error, ``3`` invalid rule, ``4`` missing timestamp.

.. admonition:: Argus Alerter
   :class: argus

   The output is similar to ElastAlert 2's but not byte for byte identical: scripts that parse it need adjusting.
   ``--data`` and ``--use-downloaded`` cannot replay the aggregation rule types (``outlier`` included) and ``correlation`` rules, which need
   Elasticsearch to aggregate or one search per step. To check that every rule of a folder loads, without
   Elasticsearch, use ``argus validate``.

.. note::
   Results from running this script may not always be the same as if an actual Argus Alerter instance was running. Some rule types, such as spike
   and flatline require a minimum elapsed time before they begin alerting, based on their timeframe. In addition, use_count_query and
   use_terms_query rely on run_every to determine their resolution. This script uses a fixed 5 minute window, which is the same as the default.

   Also, EQL filters do not support counts, so the output relating to counts may show N/A (Not Applicable).


.. _ruletypes:

Rule Types
==========

The rule types, defined in ``src/types.rs``, form the main logic behind Argus Alerter. An instance
is held in memory for each rule, passed all of the data returned by querying Elasticsearch with a given filter, and generates
matches based on that data.

To select a rule type, set the ``type`` option to the name of the rule type in the rule configuration file:

``type: <rule type>``

Any
~~~

``any``: The any rule will match everything. Every hit that the query returns will generate an alert.

Blacklist
~~~~~~~~~

``blacklist``: The blacklist rule will check a certain field against a blacklist, and match if it is in the blacklist.

This rule requires two additional options:

``compare_key``: The name of the field to use to compare to the blacklist. If the field is null, those events will be ignored.

``blacklist``: A list of blacklisted values, and/or a list of paths to flat files which contain the blacklisted values using ``- "!file /path/to/file"``; for example::

    blacklist:
        - value1
        - value2
        - "!file /tmp/blacklist1.txt"
        - "!file /tmp/blacklist2.txt"

It is possible to mix between blacklist value definitions, or use either one. The ``compare_key`` term must be equal to one of these values for it to match.

Whitelist
~~~~~~~~~

``whitelist``: Similar to ``blacklist``, this rule will compare a certain field to a whitelist, and match if the list does not contain
the term.

This rule requires three additional options:

``compare_key``: The name of the field to use to compare to the whitelist.

``ignore_null``: If true, events without a ``compare_key`` field will not match.

``whitelist``: A list of whitelisted values, and/or a list of paths to flat files which contain the whitelisted values using  ``- "!file /path/to/file"``; for example::

    whitelist:
        - value1
        - value2
        - "!file /tmp/whitelist1.txt"
        - "!file /tmp/whitelist2.txt"

It is possible to mix between whitelisted value definitions, or use either one. The ``compare_key`` term must be in this list or else it will match.

Change
~~~~~~

For an example configuration file using this rule type, look at ``examples/rules/example_change.yaml``.

``change``: This rule will monitor a certain field and match if that field changes. The field
must change with respect to the last event with the same ``query_key``.

This rule requires three additional options:

``compare_key``: The names of the field to monitor for changes. Since this is a list of strings, we can
have multiple keys. An alert will trigger if any of the fields change.

``ignore_null``: If true, events without a ``compare_key`` field will not count as changed. Currently this checks for all the fields in ``compare_key``

``query_key``: This rule is applied on a per-``query_key`` basis. This field must be present in all of
the events that are checked.

There is also an optional field:

``timeframe``: The maximum time between changes. After this time period, Argus Alerter will forget the old value
of the ``compare_key`` field.

.. admonition:: Argus Alerter
   :class: argus

   State is kept per rule. In ElastAlert 2 all ``change`` rules share one state, which is a bug.


Frequency
~~~~~~~~~

For an example configuration file using this rule type, look at ``examples/rules/example_frequency.yaml``.

``frequency``: This rule matches when there are at least a certain number of events in a given time frame. This
may be counted on a per-``query_key`` basis.

This rule requires two additional options:

``num_events``: The number of events which will trigger an alert, inclusive.

``timeframe``: The time that ``num_events`` must occur within.

Optional:

``use_count_query``: If true, Argus Alerter will poll Elasticsearch using the count api, and not download all of the matching documents. This is
useful is you care only about numbers and not the actual data. It should also be used if you expect a large number of query hits, in the order
of tens of thousands or more.

``use_terms_query``: If true, Argus Alerter will make an aggregation query against Elasticsearch to get counts of documents matching
each unique value of ``query_key``. This must be used with ``query_key``. This will only return a maximum of ``terms_size``,
default 50, unique terms.

``terms_size``: When used with ``use_terms_query``, this is the maximum number of terms returned per query. Default is 50.

``query_key``: Counts of documents will be stored independently for each value of ``query_key``. Only ``num_events`` documents,
all with the same value of ``query_key``, will trigger an alert.


``attach_related``: Will attach all the related events to the event that triggered the frequency alert. For example in an alert triggered with ``num_events``: 3,
the 3rd event will trigger the alert on itself and add the other 2 events in a key named ``related_events`` that can be accessed in the alerter.

Spike
~~~~~

``spike``: This rule matches when the volume of events during a given time period is ``spike_height`` times larger or smaller
than during the previous time period. It uses two sliding windows to compare the current and reference frequency
of events. We will call this two windows "reference" and "current".

This rule requires three additional options:

``spike_height``: The ratio of number of events in the last ``timeframe`` to the previous ``timeframe`` that when hit
will trigger an alert.

``spike_type``: Either 'up', 'down' or 'both'. 'Up' meaning the rule will only match when the number of events is ``spike_height`` times
higher. 'Down' meaning the reference number is ``spike_height`` higher than the current number. 'Both' will match either.

``timeframe``: The rule will average out the rate of events over this time period. For example, ``hours: 1`` means that the 'current'
window will span from present to one hour ago, and the 'reference' window will span from one hour ago to two hours ago. The rule
will not be active until the time elapsed from the first event is at least two timeframes. This is to prevent an alert being triggered
before a baseline rate has been established. This can be overridden using ``alert_on_new_data``, provided the rule uses the ``query_key`` 
property (see more information on this below).


Optional:

``field_value``: When set, uses the value of the field in the document and not the number of matching documents.
This is useful to monitor for example a temperature sensor and raise an alarm if the temperature grows too fast.
Note that the means of the field on the reference and current windows are used to determine if the ``spike_height`` value is reached.
Note also that the threshold parameters are ignored in this mode.


``threshold_ref``: The minimum number of events that must exist in the reference window for an alert to trigger. For example, if
``spike_height: 3`` and ``threshold_ref: 10``, then the 'reference' window must contain at least 10 events and the 'current' window at
least three times that for an alert to be triggered.

``threshold_cur``: The minimum number of events that must exist in the current window for an alert to trigger. For example, if
``spike_height: 3`` and ``threshold_cur: 60``, then an alert will occur if the current window has more than 60 events and
the reference window has less than a third as many.

To illustrate the use of ``threshold_ref``, ``threshold_cur``, ``alert_on_new_data``, ``timeframe`` and ``spike_height`` together,
consider the following examples::

    " Alert if at least 15 events occur within two hours and less than a quarter of that number occurred within the previous two hours. "
    timeframe: hours: 2
    spike_height: 4
    spike_type: up
    threshold_cur: 15

    hour1: 5 events (ref: 0, cur: 5) - No alert because (a) threshold_cur not met, (b) ref window not filled
    hour2: 5 events (ref: 0, cur: 10) - No alert because (a) threshold_cur not met, (b) ref window not filled
    hour3: 10 events (ref: 5, cur: 15) - No alert because (a) spike_height not met, (b) ref window not filled
    hour4: 35 events (ref: 10, cur: 45) - Alert because (a) spike_height met, (b) threshold_cur met, (c) ref window filled

    hour1: 20 events (ref: 0, cur: 20) - No alert because ref window not filled
    hour2: 21 events (ref: 0, cur: 41) - No alert because ref window not filled
    hour3: 19 events (ref: 20, cur: 40) - No alert because (a) spike_height not met, (b) ref window not filled
    hour4: 23 events (ref: 41, cur: 42) - No alert because spike_height not met

    hour1: 10 events (ref: 0, cur: 10) - No alert because (a) threshold_cur not met, (b) ref window not filled
    hour2: 0 events (ref: 0, cur: 10) - No alert because (a) threshold_cur not met, (b) ref window not filled
    hour3: 0 events (ref: 10, cur: 0) - No alert because (a) threshold_cur not met, (b) ref window not filled, (c) spike_height not met
    hour4: 30 events (ref: 10, cur: 30) - No alert because spike_height not met
    hour5: 5 events (ref: 0, cur: 35) - Alert because (a) spike_height met, (b) threshold_cur met, (c) ref window filled

    " Alert if at least 5 events occur within two hours, and twice as many events occur within the next two hours. "
    timeframe: hours: 2
    spike_height: 2
    spike_type: up
    threshold_ref: 5

    hour1: 20 events (ref: 0, cur: 20) - No alert because (a) threshold_ref not met, (b) ref window not filled
    hour2: 100 events (ref: 0, cur: 120) - No alert because (a) threshold_ref not met, (b) ref window not filled
    hour3: 100 events (ref: 20, cur: 200) - No alert because ref window not filled
    hour4: 100 events (ref: 120, cur: 200) - No alert because spike_height not met

    hour1: 0 events (ref: 0, cur: 0) - No alert because (a) threshold_ref not met, (b) ref window not filled
    hour2: 20 events (ref: 0, cur: 20) - No alert because (a) threshold_ref not met, (b) ref window not filled
    hour3: 100 events (ref: 0, cur: 120) - No alert because (a) threshold_ref not met, (b) ref window not filled
    hour4: 100 events (ref: 20, cur: 200) - Alert because (a) spike_height met, (b) threshold_ref met, (c) ref window filled

    hour1: 1 events (ref: 0, cur: 1) - No alert because (a) threshold_ref not met, (b) ref window not filled
    hour2: 2 events (ref: 0, cur: 3) - No alert because (a) threshold_ref not met, (b) ref window not filled
    hour3: 2 events (ref: 1, cur: 4) - No alert because (a) threshold_ref not met, (b) ref window not filled
    hour4: 1000 events (ref: 3, cur: 1002) - No alert because threshold_ref not met
    hour5: 2 events (ref: 4, cur: 1002) - No alert because threshold_ref not met
    hour6: 4 events: (ref: 1002, cur: 6) - No alert because spike_height not met

    hour1: 1000 events (ref: 0, cur: 1000) - No alert because (a) threshold_ref not met, (b) ref window not filled
    hour2: 0 events (ref: 0, cur: 1000) - No alert because (a) threshold_ref not met, (b) ref window not filled
    hour3: 0 events (ref: 1000, cur: 0) - No alert because (a) spike_height not met, (b) ref window not filled
    hour4: 0 events (ref: 1000, cur: 0) - No alert because spike_height not met
    hour5: 1000 events (ref: 0, cur: 1000) - No alert because threshold_ref not met
    hour6: 1050 events (ref: 0, cur: 2050)- No alert because threshold_ref not met
    hour7: 1075 events (ref: 1000, cur: 2125) Alert because (a) spike_height met, (b) threshold_ref met, (c) ref window filled

    " Alert if at least 100 events occur within two hours and less than a fifth of that number occurred in the previous two hours. "
    timeframe: hours: 2
    spike_height: 5
    spike_type: up
    threshold_cur: 100

    hour1: 1000 events (ref: 0, cur: 1000) - No alert because ref window not filled

    hour1: 2 events (ref: 0, cur: 2) - No alert because (a) threshold_cur not met, (b) ref window not filled
    hour2: 1 events (ref: 0, cur: 3) - No alert because (a) threshold_cur not met, (b) ref window not filled
    hour3: 20 events (ref: 2, cur: 21) - No alert because (a) threshold_cur not met, (b) ref window not filled
    hour4: 81 events (ref: 3, cur: 101) - Alert because (a) spike_height met, (b) threshold_cur met, (c) ref window filled

    hour1: 10 events (ref: 0, cur: 10) - No alert because (a) threshold_cur not met, (b) ref window not filled
    hour2: 20 events (ref: 0, cur: 30) - No alert because (a) threshold_cur not met, (b) ref window not filled
    hour3: 40 events (ref: 10, cur: 60) - No alert because (a) threshold_cur not met, (b) ref window not filled
    hour4: 80 events (ref: 30, cur: 120) - No alert because spike_height not met
    hour5: 200 events (ref: 60, cur: 280) - No alert because spike_height not met

``alert_on_new_data``: This option is only used if ``query_key`` is set. When this is set to true, any new ``query_key`` encountered may
trigger an immediate alert. When set to false, baseline must be established for each new ``query_key`` value, and then subsequent spikes may
cause alerts. Baseline is established after ``timeframe`` has elapsed twice since first occurrence.

``use_count_query``: If true, Argus Alerter will poll Elasticsearch using the count api, and not download all of the matching documents. This is
useful is you care only about numbers and not the actual data. It should also be used if you expect a large number of query hits, in the order
of tens of thousands or more. 

``use_terms_query``: If true, Argus Alerter will make an aggregation query against Elasticsearch to get counts of documents matching
each unique value of ``query_key``. This must be used with ``query_key``. This will only return a maximum of ``terms_size``,
default 50, unique terms.

``terms_size``: When used with ``use_terms_query``, this is the maximum number of terms returned per query. Default is 50.

``query_key``: Counts of documents will be stored independently for each value of ``query_key``.

.. note::

  Matches of the rule type ``spike`` contain two additional fields: ``spike_count`` contains the number of events that occurred during the
  current timeframe. ``reference_count`` contains the number of events that occurred during the reference timeframe.

Flatline
~~~~~~~~

``flatline``: This rule matches when the total number of events is under a given ``threshold`` for a time period.

This rule requires two additional options:

``threshold``: The minimum number of events for an alert not to be triggered.

``timeframe``: The time period that must contain less than ``threshold`` events.

Optional:

``use_count_query``: If true, Argus Alerter will poll Elasticsearch using the count api, and not download all of the matching documents. This is
useful is you care only about numbers and not the actual data. It should also be used if you expect a large number of query hits, in the order
of tens of thousands or more.

``use_terms_query``: If true, Argus Alerter will make an aggregation query against Elasticsearch to get counts of documents matching
each unique value of ``query_key``. This must be used with ``query_key``. This will only return a maximum of ``terms_size``,
default 50, unique terms.

``terms_size``: When used with ``use_terms_query``, this is the maximum number of terms returned per query. Default is 50.

``query_key``: With flatline rule, ``query_key`` means that an alert will be triggered if any value of ``query_key`` has been seen at least once
and then falls below the threshold. To reference the query_key value within a flatline alert message, use ``key`` as the field name.

``forget_keys``: Only valid when used with ``query_key``. If this is set to true, Argus Alerter will "forget" about the ``query_key`` value that
triggers an alert, therefore preventing any more alerts for it until it's seen again.

.. _new_term:

New Term
~~~~~~~~

``new_term``: This rule matches when a new value appears in a field that has never been seen before. When Argus Alerter starts, it will
use an aggregation query to gather all known terms for a list of fields.

This rule requires one additional option:

``fields``: A list of fields to monitor for new terms. ``query_key`` will be used if ``fields`` is not set. Each entry in the
list of fields can itself be a list.  If a field entry is provided as a list, it will be interpreted as a set of fields
that compose a composite key used for the ElasticSearch query.

.. note::

   The composite fields may only refer to primitive types, otherwise the initial ElasticSearch query will not properly return
   the aggregation results, thus causing alerts to fire every time the Argus Alerter service initially launches with the rule.
   A warning will be logged to the console if this scenario is encountered. However, future alerts will actually work as
   expected after the initial flurry.

Optional:

``terms_window_size``: The amount of time used for the initial query to find existing terms. No term that has occurred within this time frame
will trigger an alert. The default is 30 days.

``max_occurrences``: An integer, default 0. A term seen at most this many times in ``terms_window_size`` still triggers an alert
(once, the first time it shows up after startup), so "rare" terms are reported and not only never-seen ones. With 0, a term must
never have been seen, which is the ElastAlert 2 behaviour.

.. admonition:: Argus Alerter
   :class: argus

   ``max_occurrences`` is new in Argus Alerter and a rule that sets it does not behave the same in ElastAlert 2. It is rejected
   at load on any other rule type, or if it is not a non-negative integer. The count is read from the history at startup, so after
   a restart a rare term that already alerted is counted again, with its new occurrences: it alerts again unless it now exceeds
   ``max_occurrences``. Rules without the option behave exactly as before.

``window_step_size``: When querying for existing terms, split up the time range into steps of this size. For example, using the default
30 day window size, and the default 1 day step size, 30 invidivdual queries will be made. This helps to avoid timeouts for very
expensive aggregation queries. The default is 1 day.

``alert_on_missing_field``: Whether or not to alert when a field is missing from a document. The default is false.

``use_terms_query``: If true, Argus Alerter will use aggregation queries to get terms instead of regular search queries. This is faster
than regular searching if there is a large number of documents. If this is used, you may only specify a single field, and must also set
``query_key`` to that field. Also, note that ``terms_size`` (the number of buckets returned per query) defaults to 50. This means
that if a new term appears but there are at least 50 terms which appear more frequently, it will not be found.

.. note::

  When using use_terms_query, make sure that the field you are using is not analyzed. If it is, the results of each terms
  query may return tokens rather than full values. Argus Alerter will by default turn on use_keyword_postfix, which attempts
  to use the non-analyzed version (.keyword) to gather initial terms. These will not match the partial values and
  result in false positives.

``use_keyword_postfix``: If true, Argus Alerter will automatically try to add .keyword to the fields when making an
initial query. These are non-analyzed fields added by Logstash. If the field used is analyzed, the initial query will return
only the tokenized values, potentially causing false positives. Defaults to true.

.. admonition:: Argus Alerter
   :class: argus

   The known terms are gathered at startup with one composite aggregation instead of one terms aggregation per
   day: ``window_step_size`` is ignored.


Cardinality
~~~~~~~~~~~

``cardinality``: This rule matches when a the total number of unique values for a certain field within a time frame is higher or lower
than a threshold.

This rule requires:

``timeframe``: The time period in which the number of unique values will be counted.

``cardinality_field``: Which field to count the cardinality for.

This rule requires one of the two following options:

``max_cardinality``: If the cardinality of the data is greater than this number, an alert will be triggered. Each new event that
raises the cardinality will trigger an alert.

``min_cardinality``: If the cardinality of the data is lower than this number, an alert will be triggered. The ``timeframe`` must
have elapsed since the first event before any alerts will be sent. When a match occurs, the ``timeframe`` will be reset and must elapse
again before additional alerts.

Optional:

``query_key``: Group cardinality counts by this field. For each unique value of the ``query_key`` field, cardinality will be counted separately.

.. _metric_aggregation:

Metric Aggregation
~~~~~~~~~~~~~~~~~~

``metric_aggregation``: This rule matches when the value of a metric within the calculation window is higher or lower than a threshold. By
default this is ``buffer_time``.

This rule requires:

``metric_agg_key``: This is the name of the field over which the metric value will be calculated. The underlying type of this field must be
supported by the specified aggregation type.  If using a scripted field via ``metric_agg_script``, this is the name for your scripted field

``metric_agg_type``: The type of metric aggregation to perform on the ``metric_agg_key`` field. This must be one of 'min', 'max', 'avg', 'sum', 'cardinality', 'value_count', 'percentiles'. Note, if `percentiles` is used, then ``percentile_range`` must also be specified.

.. note:: When Metric Aggregation has a match, match_body includes an aggregated value that triggered the match so that you can use that on an alert. The value is named based on ``metric_agg_key`` and ``metric_agg_type``. For example, if you set ``metric_agg_key`` to 'system.cpu.total.norm.pct' and ``metric_agg_type`` to 'avg', the name of the value is 'metric_system.cpu.total.norm.pct_avg'. Because of this naming rule, you might face conflicts with jinja2 template, and when that happens, you also can use 'metric_agg_value' from match_body instead.

This rule also requires at least one of the two following options:

``max_threshold``: If the calculated metric value is greater than this number, an alert will be triggered. This threshold is exclusive.

``min_threshold``: If the calculated metric value is less than this number, an alert will be triggered. This threshold is exclusive.

``percentile_range``: An integer specifying the percentage value to aggregate against. Must be specified if ``metric_agg_type`` is set to ``percentiles``. See https://www.elastic.co/guide/en/elasticsearch/reference/current/search-aggregations-metrics-percentile-aggregation.html for more information.

Optional:

``query_key``: Group metric calculations by this field. For each unique value of the ``query_key`` field, the metric will be calculated and
evaluated separately against the threshold(s).

``metric_agg_script``: A `Painless` formatted script describing how to calculate your metric on-the-fly. This can be either a string or a dictionary::

    metric_agg_key: myScriptedMetric
    metric_agg_script: "doc['field1'].value * doc['field2'].value"

Or::

    metric_agg_key: myScriptedMetric
    metric_agg_script:
        script: doc['field1'].value * doc['field2'].value

``min_doc_count``: The minimum number of events in the current window needed for an alert to trigger.  Used in conjunction with ``query_key``,
this will only consider terms which in their last ``buffer_time`` had at least ``min_doc_count`` records.  Default 1.

``use_run_every_query_size``: By default the metric value is calculated over a ``buffer_time`` sized window. If this parameter is true
the rule will use ``run_every`` as the calculation window.

``allow_buffer_time_overlap``: This setting will only have an effect if ``use_run_every_query_size`` is false and ``buffer_time`` is greater
than ``run_every``. If true will allow the start of the metric calculation window to overlap the end time of a previous run. By default the
start and end times will not overlap, so if the time elapsed since the last run is less than the metric calculation window size, rule execution
will be skipped (to avoid calculations on partial data).

``bucket_interval``: If present this will divide the metric calculation window into ``bucket_interval`` sized segments. The metric value will
be calculated and evaluated against the threshold(s) for each segment. If ``bucket_interval`` is specified then ``buffer_time`` must be a
multiple of ``bucket_interval``. (Or ``run_every`` if ``use_run_every_query_size`` is true).

``sync_bucket_interval``: This only has an effect if ``bucket_interval`` is present. If true it will sync the start and end times of the metric
calculation window to the keys (timestamps) of the underlying date_histogram buckets. Because of the way elasticsearch calculates date_histogram
bucket keys these usually round evenly to nearest minute, hour, day etc (depending on the bucket size). By default the bucket keys are offset to
allign with the time Argus Alerter runs, (This both avoid calculations on partial data, and ensures the very latest documents are included).
See: https://www.elastic.co/guide/en/elasticsearch/reference/current/search-aggregations-bucket-datehistogram-aggregation.html#_offset for a
more comprehensive explaination.

``metric_format_string``: An optional format string applies to the aggregated metric value in the alert match text and match_body. This adds 'metric_{metric_agg_key}_formatted' value to the match_body in addition to raw, unformatted 'metric_{metric_agg_key}' value so that you can use the values for ``alert_subject_args`` and ``alert_text_args``. Must be a valid python format string. Both str.format() and %-format syntax works. For example, "{:.2%}" will format '0.966666667' to '96.67%', and "%.2f" will format '0.966666667' to '0.97'.
See: https://docs.python.org/3.4/library/string.html#format-specification-mini-language


Spike Aggregation
~~~~~~~~~~~~~~~~~~

``spike_aggregation``: This rule matches when the value of a metric within the calculation window is ``spike_height`` times larger or smaller
than during the previous time period. It uses two sliding windows to compare the current and reference metric values.
We will call these two windows "reference" and "current".

This rule requires:

``metric_agg_key``: This is the name of the field over which the metric value will be calculated. The underlying type of this field must be
supported by the specified aggregation type.  If using a scripted field via ``metric_agg_script``, this is the name for your scripted field

``metric_agg_type``: The type of metric aggregation to perform on the ``metric_agg_key`` field. This must be one of 'min', 'max', 'avg', 'sum', 'cardinality', 'value_count', 'percentiles'. Note, if `percentiles` is used, then ``percentile_range`` must also be specified.

``spike_height``: The ratio of the metric value in the last ``timeframe`` to the previous ``timeframe`` that when hit
will trigger an alert.

``spike_type``: Either 'up', 'down' or 'both'. 'Up' meaning the rule will only match when the metric value is ``spike_height`` times
higher. 'Down' meaning the reference metric value is ``spike_height`` higher than the current metric value. 'Both' will match either.

``buffer_time``: The rule will average out the rate of events over this time period. For example, ``hours: 1`` means that the 'current'
window will span from present to one hour ago, and the 'reference' window will span from one hour ago to two hours ago. The rule
will not be active until the time elapsed from the first event is at least two timeframes. This is to prevent an alert being triggered
before a baseline rate has been established. This can be overridden using ``alert_on_new_data``.

``percentile_range``: An integer specifying the percentage value to aggregate against. Must be specified if ``metric_agg_type`` is set to ``percentiles``. See https://www.elastic.co/guide/en/elasticsearch/reference/current/search-aggregations-metrics-percentile-aggregation.html for more information.

Optional:

``query_key``: Group metric calculations by this field. For each unique value of the ``query_key`` field, the metric will be calculated and
evaluated separately against the 'reference'/'current' metric value and ``spike height``.

``metric_agg_script``: A `Painless` formatted script describing how to calculate your metric on-the-fly::

    metric_agg_key: myScriptedMetric
    metric_agg_script:
        script: doc['field1'].value * doc['field2'].value

``threshold_ref``: The minimum value of the metric in the reference window for an alert to trigger. For example, if
``spike_height: 3`` and ``threshold_ref: 10``, then the 'reference' window must have a metric value of 10 and the 'current' window at
least three times that for an alert to be triggered.

``threshold_cur``: The minimum value of the metric in the current window for an alert to trigger. For example, if
``spike_height: 3`` and ``threshold_cur: 60``, then an alert will occur if the current window has a metric value greater than 60 and
the reference window is less than a third of that value.

``min_doc_count``: The minimum number of events in the current window needed for an alert to trigger.  Used in conjunction with ``query_key``,
this will only consider terms which in their last ``buffer_time`` had at least ``min_doc_count`` records.  Default 1.

.. admonition:: Argus Alerter
   :class: argus

   A bucket without documents (``avg``, ``min`` or ``max`` of nothing is ``null``) is skipped. ElastAlert 2 fails the
   run with a ``TypeError``. ``bucket_interval`` is rejected at load.


Percentage Match
~~~~~~~~~~~~~~~~

``percentage_match``: This rule matches when the percentage of document in the match bucket within a calculation window is higher or lower
than a threshold. By default the calculation window is ``buffer_time``.

This rule requires:

``match_bucket_filter``: ES filter DSL. This defines a filter for the match bucket, which should match a subset of the documents returned by the
main query filter.

This rule also requires at least one of the two following options:

``min_percentage``: If the percentage of matching documents is less than this number, an alert will be triggered.

``max_percentage``: If the percentage of matching documents is greater than this number, an alert will be triggered.

Optional:

``query_key``: Group percentage by this field. For each unique value of the ``query_key`` field, the percentage will be calculated and
evaluated separately against the threshold(s).

``use_run_every_query_size``: See ``use_run_every_query_size`` in  Metric Aggregation rule

``allow_buffer_time_overlap``:  See ``allow_buffer_time_overlap`` in  Metric Aggregation rule

``bucket_interval``: See ``bucket_interval`` in  Metric Aggregation rule

``sync_bucket_interval``: See ``sync_bucket_interval`` in  Metric Aggregation rule

``percentage_format_string``: An optional format string applies to the percentage value in the alert match text and match_body. This adds 'percentage_formatted' value to the match_body in addition to raw, unformatted 'percentage' value so that you can use the values for ``alert_subject_args`` and ``alert_text_args``. Must be a valid python format string. Both str.format() and %-format syntax works. For example, both "{:.2f}" and "%.2f" will format '96.6666667' to '96.67'.
See: https://docs.python.org/3.4/library/string.html#format-specification-mini-language

``min_denominator``: Minimum number of documents on which percentage calculation will apply. Default is 0.

.. admonition:: Argus Alerter
   :class: argus

   A compound ``query_key`` is rejected at load (ElastAlert 2 fails on it at the first match).

   For the three aggregation rule types (``metric_aggregation``, ``percentage_match``, ``spike_aggregation``),
   ``use_count_query``, ``use_terms_query`` and ``ingest_timestamp_field`` are rejected at load, and ``test-rule --data``
   cannot replay them. As in ElastAlert 2 they only query whole ``buffer_time`` segments.


.. _correlation:

Correlation
~~~~~~~~~~~

.. admonition:: Argus Alerter
   :class: argus

   New in Argus Alerter: a rule using this type does not load in ElastAlert 2.

``correlation``: This rule matches when events of several searches, the leaves, happen on the same ``query_key`` value
(a machine, an IP, a user) within ``timeframe`` of the first one, as ``correlation_query`` combines them with ``AND``,
``OR``, ``THEN`` and ``NOT``. The leaves reading the same index share one search (their filters are named
alternatives, and each hit says which leaves it matched), so it also works on OpenSearch and across indices. A leaf
may be an ``eql`` or ``esql`` query, which costs one more search. It replaces EQL ``sequence`` queries, which
Argus Alerter does not run.

.. code-block:: yaml

    name: Brute force followed by success
    type: correlation
    index: auth-*
    query_key: [user.name, source.ip]    # the pivot; a list is a compound key, as elsewhere
    timeframe: {minutes: 15}             # measured from the first event of the chain
    correlation_leaves:
      ssh_fail:
        num_events: 10                   # at least 10 events for the leaf to count (default 1)
        filter:
        - term: {event.outcome: failure}
        - term: {service.name: sshd}
      rdp_fail:
        num_events: 10
        filter:
        - term: {event.code: "4625"}
      success:
        filter:
        - term: {event.outcome: success}
    correlation_query: (ssh_fail OR rdp_fail) THEN success
    alert_text: "{0} compromised from {1}"
    alert_text_args: [user.name, source.ip]
    alert: [email]

This rule requires four additional options:

``query_key``: The pivot. Documents without a value for it are skipped.

``timeframe``: How long a chain stays open, measured from its first event.

``correlation_leaves``: A map of leaf name to leaf. Names use letters, digits, ``_`` and ``-``, and cannot be ``AND``,
``OR``, ``XOR``, ``THEN`` or ``NOT``. Each leaf has:

- ``filter``: a non-empty list of Query DSL filters. The rule's own ``filter`` is added to every leaf. The list may
  hold one ``eql`` or one ``esql`` query instead (Elasticsearch 7.10+ / 8.11+): the leaf is then a search of its own, on
  every run, and every document it returns is an event of the leaf. As in a plain ``eql`` / ``esql`` rule, only event
  queries run (no ``sequence`` / ``join``), and results beyond ``max_query_size`` are lost with a warning
  (``split_on_limit`` is not available on a ``correlation`` rule). An ES|QL query
  must keep ``@timestamp`` and the pivot field in its columns (a ``KEEP`` that drops them fails the run or skips the
  rows). An ``esql`` leaf reads the indices of its ``FROM`` command: ``index`` is rejected on it.
- ``num_events`` (optional): events needed for the leaf to count. Default 1. Under ``NOT``, the leaf is violated
  only once it reaches that many events.
- ``index`` (optional): search another index for this leaf. Default: the rule's ``index``.
- ``query_key`` (optional): field holding the pivot in this leaf's documents when it is not named like the rule's
  single-field ``query_key``. The value is copied under the rule's name.

``correlation_query``: How the leaves combine. Every leaf must appear in it; a leaf may appear more than once.

- ``a AND b``: both, in any order.
- ``a OR b``: either.
- ``a THEN b``: ``b`` after ``a``. The order is strict: ``b`` counts only for events after the one that completed
  ``a`` (with ``num_events: 10`` on ``a``, after the tenth). Inside a group, such as ``a THEN (b AND c)``, the order
  of the group's operands is free.
- ``COUNT{n}(a OR b OR c)``: ``n`` events in total over the leaves in the parentheses, which must be leaf names joined
  by ``OR``. A document matching several of them counts once. The ``num_events`` of these leaves is ignored inside the
  group; ``leaves.<name>.count`` still tells how many events each leaf contributed. It is an operand like a leaf, so
  ``COUNT{5}(ssh_fail OR rdp_fail OR vpn_fail) THEN success`` works, and ``x THEN NOT COUNT{3}(a OR b)`` means fewer than
  3 events in total. A leaf can still be named ``count``: the keyword needs its ``{n}``.
- ``a XOR b``: exactly one side completes within ``timeframe`` of the first event, and the alert goes out once the
  window is over, as with ``NOT``. If both complete the chain ends without an alert. Each side is a leaf,
  ``COUNT{n}(...)`` or a group (``(b AND c) XOR d``). ``a XOR b XOR c`` is exactly one of the three, not an odd
  number. ``XOR`` only goes at the top of the query, alone or with a ``NOT`` (``(a XOR b) AND NOT c``): not under
  ``THEN``, ``OR`` or ``AND``, nested, nor negated. The match is the document that completed the side that happened,
  and ``correlation.absent`` lists the other sides.
- ``NOT``: what must not happen within ``timeframe`` of the first event. Only at the top of the query, next to
  something that happens: ``x AND NOT y`` (no ``y`` from the start of the chain) or ``x THEN NOT y`` (no ``y`` after
  ``x`` completed). ``NOT`` alone, under ``OR`` or inside parentheses is rejected.
- ``a THEN NOT b THEN c``: ``c`` after ``a``, with no ``b`` in between. The ``NOT`` guards the gap from the event that
  completed ``a`` to the one that completes ``c`` (a ``b`` before ``a`` or after ``c`` does not count). A ``b`` in the
  gap ends the chain without an alert, and a document matching both ``b`` and ``c`` counts as a ``b``. It works in the
  top-level ``THEN`` only, never first or last (a last one is the ``x THEN NOT y`` above), and combines with it:
  ``a THEN NOT b THEN c THEN NOT d``.
- Parentheses group. Different operators at the same level need them: ``(a AND b) THEN c``, never ``a AND b THEN c``.

Keywords are case-insensitive; this documentation writes them in upper case.

Behaviour:

- A chain starts with the first event that counts for the query (not an event under ``NOT``), and expires
  ``timeframe`` after it, whatever happens in between. A later event of the same leaf does not move the window. Events
  the query does not wait for at that point are ignored.
- A document matching several leaves is one event: it counts for each of them at once, never on both sides of a
  ``THEN`` (``a THEN b`` needs a later document for ``b``), and once it completes a chain it does not start the next.
- One alert per chain, then the pivot starts over. ``realert`` and ``silence`` work on the pivot as for other types.
- Without ``NOT``, the match is the document that completed the chain and ``@timestamp`` is that document's. With
  ``NOT``, the match is the document that completed the rest of the query, and the alert goes out once the window is
  over without the negated part. A negated part that happens ends the chain without an alert.
- A ``correlation`` field is added to the match: ``key``, ``query`` (the query with upper-case keywords), ``first``,
  ``last``, ``absent`` (the negated parts when the match is the end of the window, otherwise ``null``) and
  ``leaves.<name>``: the newest document of each leaf with ``count``, ``first`` and ``last`` laid over its fields, or
  ``null`` for a leaf that saw nothing (the other branch of an ``OR``). For example
  ``alert_text_args: [correlation.leaves.ssh_fail.source.ip]``.
- State is kept in memory. After a restart or a rule reload the last ``timeframe`` is read again to rebuild open chains;
  chains that already completed are not alerted twice. A fresh start (no previous run) reads ``buffer_time`` back, as
  other types.
- Only the timestamp, the ``query_key`` and the ``query_key`` of the leaves are read from Elasticsearch; the whole
  document of the matches and of their leaves is fetched with ``_mget``. Set ``fetch_full_source: true`` or ``include``
  to read whole documents.
- Late-indexed documents (older than the end of the last run) are missed, as for other types.

Example with a sequence: failed logins, a success, a privilege escalation, then persistence on the same host and user.

.. code-block:: yaml

    name: Brute force, access, escalation
    type: correlation
    index: logs-*
    query_key: [host.name, user.name]
    timeframe: {minutes: 30}
    correlation_leaves:
      fail:
        num_events: 10
        filter:
        - term: {event.outcome: failure}
        - term: {event.category: authentication}
      success:
        filter:
        - term: {event.outcome: success}
        - term: {event.category: authentication}
      sudo:
        filter:
        - term: {process.name: sudo}
      new_admin:
        filter:
        - term: {event.action: added-member-to-group}
        - term: {group.name: wheel}
      persistence:
        filter:
        - terms: {event.action: [crontab-modified, systemd-unit-created]}
    correlation_query: fail THEN success THEN (sudo OR new_admin) THEN persistence
    alert: [email]

Example with a missing part: a backup job that started but neither finished nor failed within two hours.

.. code-block:: yaml

    name: Backup did not finish
    type: correlation
    index: jobs-*
    query_key: host.name
    timeframe: {hours: 2}
    correlation_leaves:
      started:
        filter:
        - term: {event.action: backup-start}
      finished:
        filter:
        - term: {event.action: backup-end}
      failed:
        filter:
        - term: {event.action: backup-error}
    correlation_query: started THEN NOT (finished OR failed)
    alert: [slack]

Rejected at load: a ``COUNT`` without a positive integer or with anything but leaf names joined by ``OR``, a ``XOR`` anywhere but at the top, a missing ``query_key``, ``timeframe``, ``correlation_leaves`` or ``correlation_query``, invalid
leaf names, unknown leaf options, a leaf that the query does not use or a name that is not a leaf, a query that is a
single leaf, mixed operators without parentheses, ``NOT`` anywhere but at the top, a leaf mixing ``eql`` and ``esql``
(or a rule ``filter`` with one), an ``index`` on an ``esql`` leaf,
``use_count_query``, ``use_terms_query``, a leaf ``query_key`` with a compound rule ``query_key``.
``test-rule --data`` / ``--use-downloaded`` cannot replay it, since each leaf needs its own search.


.. _geo_velocity:

Geo velocity
~~~~~~~~~~~~

.. admonition:: Argus Alerter
   :class: argus

   New in Argus Alerter: a rule using this type does not load in ElastAlert 2.

``geo_velocity``: This rule matches when an event is far from the previous event of the same ``query_key`` value, and
too far for the time between them: an "impossible travel". It also covers a device that should not move, or a card used
in two places at once.

.. code-block:: yaml

    name: Impossible travel VPN
    type: geo_velocity
    index: logs-vpn-*
    filter:
      - term: {event.outcome: success}
    query_key: user.name                 # required: one last position is kept per value
    geo_field: source.geo.location       # required: a geo_point
    timeframe: {hours: 24}               # required: a position older than this is forgotten
    max_speed_kmh: 900                   # match when distance / time is above this
    min_distance_km: 300                 # ignore smaller jumps (GeoIP is imprecise)
    geo_include: [source.ip, source.geo.city_name]
    alert: [slack]

``geo_field`` (string, no default): The field holding the position. Accepted forms: ``{lat, lon}``, ``"lat,lon"``,
``[lon, lat]`` and ``"POINT(lon lat)"``. A missing or invalid value, or a geohash, skips the event.

``max_speed_kmh`` (number > 0): An event matches when the great-circle (haversine) distance to the previous position
is above this speed times the time elapsed. Two events at the same instant are infinitely fast.

``min_distance_km`` (number >= 0): Moves shorter than this never match. Defaults to 100 when ``max_speed_kmh`` is set,
because a GeoIP position is only good to tens of kilometres; there is no default without ``max_speed_kmh``, which
makes ``min_distance_km`` alone a plain "moved by at least N km" rule. One of the two options is required.

``geo_include`` (list of strings, optional): Fields of the previous event to copy into the match.

- Only the last position of each ``query_key`` value is compared, and it is replaced by every event, so going from A to
  B to A alerts twice. An event older than the kept position is skipped.
- A ``geo_velocity`` field is added to the match: ``distance_km``, ``speed_kmh`` (``null`` for events at the same
  instant), ``elapsed_seconds``, ``location`` and ``previous`` (``timestamp``, ``location`` and the ``geo_include``
  fields). For example ``alert_text_args: [geo_velocity.distance_km, geo_velocity.previous.source.ip]``.
- State is one small entry per ``query_key`` value, in memory, dropped after ``timeframe``. After a restart or a rule
  reload the last ``timeframe`` is read again to rebuild it; trips that were already alerted are not alerted twice.
- Only the timestamp, ``query_key``, ``geo_field`` and ``geo_include`` are read from Elasticsearch.

Rejected at load: a missing ``query_key``, ``geo_field`` or ``timeframe``, neither ``max_speed_kmh`` nor
``min_distance_km``, a non-positive ``max_speed_kmh``, a negative ``min_distance_km``, ``use_count_query`` and
``use_terms_query``.

.. _beacon:

Beacon
~~~~~~

.. admonition:: Argus Alerter
   :class: argus

   New in Argus Alerter: a rule using this type does not load in ElastAlert 2.

``beacon``: This rule matches when the events of a ``query_key`` value come at regular intervals: malware calling home
at a near-fixed period, where a person is irregular. It is the "C2 beaconing" detection.

.. code-block:: yaml

    name: C2 beaconing
    type: beacon
    index: logs-network-*
    query_key: [source.ip, destination.ip]   # required: one series of event times per value
    timeframe: {hours: 6}                    # required: the window the events are measured over
    min_events: 20                           # required: at least 3
    max_jitter: 0.15                         # coefficient of variation of the gaps (default 0.15)
    min_interval: {seconds: 10}              # ignore faster traffic (default 0)
    alert: [slack]

``min_events`` (integer >= 3): Fewer events than this in the last ``timeframe`` never match.

``max_jitter`` (number in ]0, 1], default 0.15): The largest accepted coefficient of variation of the gaps between
consecutive events, that is their standard deviation divided by their mean. A perfect beat is 0; a Poisson process is
about 1.

``min_interval`` (time, default 0): Series whose mean gap is shorter than this are ignored, to leave out chatty
applications. A series whose events all share the same instant (mean gap 0) never matches.

- The match is the newest event, with a ``beacon`` field added: ``event_count``, ``mean_interval_seconds``,
  ``jitter``, ``first_timestamp`` and ``last_timestamp``. For example
  ``alert_text_args: [beacon.event_count, beacon.mean_interval_seconds]``.
- The gaps are computed over every event of the last ``timeframe``. The events of a match are used up, like
  ``frequency``: the next match of the same key needs ``min_events`` new events.
- State is one list of timestamps (plus the newest document) per ``query_key`` value, in memory, dropped once the key
  is silent for ``timeframe``. After a restart or a rule reload the last ``timeframe`` is read again to rebuild it;
  beats that were already alerted are not alerted twice.
- Only the timestamp and ``query_key`` are read from Elasticsearch.

Rejected at load: a missing ``query_key``, ``timeframe`` or ``min_events``, ``min_events`` under 3, ``max_jitter``
outside ]0, 1], a negative ``min_interval``, ``use_count_query`` and ``use_terms_query``.

.. _baseline:

Baseline
~~~~~~~~

.. admonition:: Argus Alerter
   :class: argus

   New in Argus Alerter: a rule using this type does not load in ElastAlert 2.

``baseline``: This rule compares the number of events of the last complete ``bucket`` with what is normal for the same
``bucket`` in the ``history``, and matches when the score is too far from it, up or down. Unlike ``spike``, which
compares two sliding windows and fires every Monday at 9:00, a seasonal baseline learns "normal for this hour of the
week".

.. code-block:: yaml

    name: Abnormal activity per user
    type: baseline
    index: logs-auth-*
    query_key: user.name           # optional: one baseline per value (a single field), else one for all events
    bucket: {hours: 1}             # required: events are counted per bucket
    history: {weeks: 4}            # required: how far back the baseline is learned
    seasonality: hour_of_week      # none (default) | hour_of_day | hour_of_week
    method: zscore                 # zscore (default) | mad
    threshold: 4                   # default 4
    min_baseline_count: 20         # default 20
    alert: [slack]

``bucket`` (time, whole seconds): The width of the counting buckets, aligned on the epoch in UTC. It must divide
``history`` and, with a seasonality, the season (a day or a week).

``history`` (time): The window read to learn the baseline, ending where the judged bucket starts. It must be at least
2 seasons (2 buckets with ``seasonality: none``).

``seasonality``: Which past buckets the current one is compared with: ``none`` (all of them), ``hour_of_day``
(the same time of day) or ``hour_of_week`` (the same time of the same weekday). With ``hour_of_week`` and a ``history``
of 4 weeks a bucket has 4 samples.

``method``: ``zscore`` scores ``(count - mean) / standard deviation``. ``mad`` scores
``(count - median) / (1.4826 * median absolute deviation)``, which a few past peaks do not distort.
The spread is never taken below 1 event, so a perfectly flat history does not make every change infinite.

``threshold`` (number > 0): The match is made when the absolute score reaches it.

``min_baseline_count`` (number >= 0): A series is skipped when the samples of the bucket's slot add up to fewer events
than this: too little history to judge.

- The last complete bucket is judged once, as soon as its end has passed: one search per ``bucket`` that counts events
  per ``query_key`` value and bucket over the ``history`` (a ``terms`` and a ``date_histogram`` aggregation). Events
  that arrive after their bucket was judged are not counted.
- A series that appears in the history but has no event in the judged bucket is judged with a count of 0, so a drop to
  nothing matches (negative score). A series with no events in the ``history`` has nothing to compare with.
- Buckets before the first document of the searched indices are not samples; empty buckets after it count as 0.
- At most ``terms_size`` values of ``query_key`` (default 50, the most frequent of the ``history``) are followed. Elasticsearch
  also limits a response to ``search.max_buckets`` (65,535 by default): ``terms_size`` times ``history`` / ``bucket``
  should stay under it.
- A ``baseline`` field is added to the match: ``count``, ``expected``, ``spread``, ``score``, ``samples``, ``method``,
  ``bucket_start`` and ``bucket_end``. The ``query_key`` field is set to the value, and ``@timestamp`` is the end of the
  bucket. For example ``alert_text_args: [baseline.count, baseline.expected]``.
- The counts of the ``history`` are kept in memory between buckets, so that a search only reads the buckets after the
  cached ones. The whole ``history`` is read again once a day (documents indexed late), after a gap longer than the
  ``history`` and whenever the ``query_key`` values exceed ``terms_size`` (the counts of the others are unknown).
- Nothing else is kept than that cache and the end of the last judged bucket. After a restart or a rule reload the buckets that ended
  before the last run are not judged again.
- ``test-rule --data`` cannot replay this type: the history is read from Elasticsearch.

Rejected at load: a missing ``bucket`` or ``history``, a ``bucket`` that is not whole seconds, does not divide ``history``
or the season, a ``history`` under 2 seasons, an unknown ``seasonality`` or ``method``, a non-positive ``threshold``, a
negative ``min_baseline_count``, a compound ``query_key``, a ``timestamp_type`` other than ``iso``,
``ingest_timestamp_field``, ``use_count_query`` and ``use_terms_query``.

.. _log_loss:

Log loss
~~~~~~~~

.. admonition:: Argus Alerter
   :class: argus

   New in Argus Alerter: a rule using this type does not load in ElastAlert 2.

``log_loss``: This rule matches a source (a ``query_key`` value, typically an organisation and an ``event_src``) that has
stopped sending logs for longer than it ever does at this time of the week. There is no threshold to write per source:
a firewall that logs every minute is lost after an hour, a workstation switched off every weekend is not lost on
Saturday, and the rule learns both from the ``history``.

.. code-block:: yaml

    name: Log loss
    type: log_loss
    index: logs-*
    query_key: [organisation, event_src]   # required: what a source is, compound keys allowed
    history: {weeks: 4}                    # required: how far back the thresholds are learned
    resolution: {minutes: 10}              # default 10 minutes: precision of the silences
    seasonality: hour_of_week              # hour_of_week (default) | hour_of_day | none
    factor: 1.5                            # default 1.5: margin over the learned silence
    quantile: 0.99                         # default 0.99, with seasonality none only
    min_threshold: {hours: 1}              # default 1 hour: never alert before this silence
    max_threshold: {days: 3}               # default 3 days: always lost beyond this silence
    learn_every: {hours: 6}                # default 6 hours: how often the thresholds are learned again
    group_field: organisation              # optional, with mass_loss_ratio: also match a group of sources
    mass_loss_ratio: 0.5
    min_group_size: 3                      # default 3
    realert: {hours: 4}
    alert: [slack]

``query_key`` (field or list of fields): Identifies a source. Every field must be aggregatable (``keyword``).

``history`` (time): The window read to learn the thresholds. It must be at least 2 seasons (4 ``resolution`` with
``seasonality: none``) and at least ``max_threshold``.

``resolution`` (time, whole seconds): A source is active in a ``resolution`` bucket when it has at least one event in it.
It must divide ``history`` and the season. Silences are known to this precision: a coarser resolution is cheaper and
gives larger thresholds.

``seasonality``: ``hour_of_week`` (default) and ``hour_of_day`` take, for each past week (or day) of the ``history``, the
silence of the source at the same instant: the time since its last active bucket. The longest of them is "normal".
``none`` has no calendar: "normal" is the ``quantile`` of the gaps between the active buckets of the whole ``history``,
for sources whose silences do not follow the week.

``factor`` (number > 0), ``min_threshold``, ``max_threshold``: The threshold is ``factor`` times what is normal,
at least ``min_threshold`` and at most ``max_threshold``. The source is lost when it has been silent for longer than
the threshold. ``min_threshold`` also decides how fast a source that is always on is reported.

``learn_every`` (time): The thresholds are learned from the ``history`` when the rule first runs and then every
``learn_every``, and kept in memory. Between two learnings a run only reads the last event time of every source over
the last ``max_threshold``.

``group_field`` (one field of a compound ``query_key``), ``mass_loss_ratio`` (0 to 1), ``min_group_size`` (integer >= 1):
When at least ``mass_loss_ratio`` of the judged sources of a group (an organisation, an index) are lost, and the group
has at least ``min_group_size`` of them, one more match is made for the group, in addition to the matches of the
sources. A mass loss is an accident of a collector, not of a source: send it to a louder channel with an
``aggregation_key`` or a second rule.

- A source is judged only with enough history: at least 2 seasons since its first event (2 gaps with ``none``). A source
  new to the ``history`` is not judged until then, and a source with no event in the whole ``history`` is forgotten at
  the next learning.
- A source with no event in the last ``max_threshold`` is judged on its last event of the ``history``, so it stays lost
  (and alerts at each ``realert``) until it leaves the ``history``.
- The match has the ``query_key`` fields (and the joined ``query_key`` of a compound key, which ``realert`` uses) and a
  ``log_loss`` field: ``kind`` ``source`` with ``lastseen``, ``silence`` and ``threshold`` (seconds), or ``kind`` ``mass``
  with ``group_lost`` and ``group_total``. The group match has the ``group_field`` and a ``query_key`` of ``mass:<group>``.
  For example ``alert_text_args: [event_src, log_loss.silence]``. ``@timestamp`` is the end of the run.
- Over a replay (``--start`` / ``--end``) each query segment is judged at its end, with the history before it.
- Cost: the learning is a ``composite`` aggregation over the sources with a ``date_histogram`` under it, paged to stay
  under ``search.max_buckets``. A run is a ``composite`` of ``max`` aggregations. Memory is one timestamp per active
  bucket of each source.
- A normally silent period shorter than a ``resolution`` is invisible, and only the instant of the past seasons is
  compared, not a window around it: a source whose weekly stop moves by hours may need a larger ``factor`` or
  ``min_threshold``.
- ``test-rule --data`` cannot replay this type: the history is read from Elasticsearch.

Rejected at load: a missing ``query_key`` or ``history``, an unknown ``seasonality``, a ``resolution`` that is not whole
seconds or does not divide ``history`` and the season, a ``history`` under 2 seasons, a non-positive ``min_threshold`` or
``factor``, ``min_threshold`` over ``max_threshold``, ``max_threshold`` over ``history``, a ``quantile`` outside 0 to 1,
``group_field`` without ``mass_loss_ratio`` (or the reverse, or a ``group_field`` that is not in a compound
``query_key``), a ``timestamp_type`` other than ``iso``, ``ingest_timestamp_field``, ``use_count_query`` and
``use_terms_query``.

.. _outlier:

Outlier
~~~~~~~

.. admonition:: Argus Alerter
   :class: argus

   New in Argus Alerter: a rule using this type does not load in ElastAlert 2.

``outlier``: This rule compares an entity with its peers. A metric is computed per ``query_key`` value over the last
``timeframe``, and an entity matches when its value is at least ``outlier_factor`` times the median of all the entities.
There is no universal threshold: 5 GB sent is normal for a video editor and huge for a secretary, so the rule asks
"is this entity far above the others?" instead of "is it above a fixed number?".

.. code-block:: yaml

    name: Data exfiltration, compared to peers
    type: outlier
    index: logs-network-*
    query_key: user.name           # required: the entity (a single field)
    metric_agg_key: bytes_out      # required: the field the metric is computed over
    metric_agg_type: sum           # required: min, max, avg, sum, cardinality or value_count
    timeframe: {hours: 24}         # required: the window the metric is computed over, ending now
    outlier_factor: 10             # required: match at value >= factor * reference
    min_population: 10             # default 10, at least 3
    outlier_reference: median      # median (default) | p99
    peer_field: user.department    # optional: compare each entity only with its group
    realert: {hours: 24}
    alert: [slack]

``query_key``, ``metric_agg_key`` and ``metric_agg_type`` work as in :ref:`metric_aggregation <metric_aggregation>`
(``metric_agg_script`` too), except that ``percentiles`` is not supported and ``query_key`` must be one field.

``timeframe`` (time): Every run reads the last ``timeframe``, up to now, and judges the population again.

``outlier_factor`` (number > 0): An entity matches when its value is at least this many times the reference.

``outlier_reference``: ``median`` (default) is the median of the values of all the entities. ``p99`` is the 99th
percentile (interpolated); use a factor around 1 with it, since an entity cannot be much above the 99th percentile of a
population it belongs to.

``min_population`` (integer >= 3, default 10): With fewer entities there is no meaningful population, and nothing matches.

``peer_field`` (field, optional): By default every entity is compared with all the others. With ``peer_field`` the entities
are first split by the value of that field (a department, a role, a host type) and each group is judged on its own, with
its own reference. A system administrator sending 5 GB is then compared with the other administrators, not with the
accountants. ``peer_field`` must be a single field, different from ``query_key``, and aggregatable (``keyword``).

- The reference is computed over every entity, the candidate included. With a median this changes little; with a small
  population and ``p99`` it matters, so keep ``min_population`` high.
- A reference of 0 or less matches nothing: when the typical entity has no value, any entity would be "infinitely"
  above its peers.
- The population is the ``terms_size`` entities with the most documents (default **1000** for this type, not 50).
  Entities beyond it are not seen: raise ``terms_size`` if there are more. Elasticsearch also limits a response to
  ``search.max_buckets`` (65,535 by default). ``min_doc_count`` (default 1) applies as for ``metric_aggregation``.
- No state is kept: each run compares a fresh population. As the same outlier stays one on the next run, set ``realert``
  (it applies per ``query_key`` value) to avoid an alert every ``run_every``.
- With ``peer_field``, ``min_population`` and the reference apply to each group: a group with fewer entities is skipped
  (the other groups are still judged) and ``population`` is the size of the group. Entities without a value for
  ``peer_field`` belong to no group and are never judged. An entity with several values of ``peer_field`` is judged in each of
  its groups. The groups are the ``terms_size`` most frequent values of ``peer_field`` (default 1000), and each group
  is limited to ``terms_size`` entities.
- The match has the ``query_key`` field, the metric (``metric_<key>_<type>`` and ``metric_agg_value``) and an ``outlier``
  field: ``value``, ``reference``, ``reference_kind``, ``ratio``, ``factor``, ``population`` and ``metric``. With ``peer_field``
  the match also has that field (the group) and ``outlier.peer_group``. For example
  ``alert_text_args: [user.name, outlier.value, outlier.ratio]``. ``@timestamp`` is the end of the ``timeframe``.
- Over a replay (``--start`` / ``--end``) each query segment of ``buffer_time`` is judged with the ``timeframe`` before
  its end.
- ``test-rule --data`` cannot replay this type, as the other aggregation rule types.

Rejected at load: a missing ``query_key``, ``timeframe``, ``metric_agg_key``, ``metric_agg_type`` or ``outlier_factor``,
a non-positive ``outlier_factor``, a ``min_population`` under 3, an unknown ``outlier_reference``, a compound ``query_key``,
a ``peer_field`` that is not a single field name or equals ``query_key``, ``percentiles``, ``bucket_interval``, ``use_count_query``, ``use_terms_query`` and ``ingest_timestamp_field``.

.. _risk:

Risk
~~~~

.. admonition:: Argus Alerter
   :class: argus

   New in Argus Alerter: a rule using this type, or ``risk_score`` / ``risk_objects``, does not load in ElastAlert 2.

``risk``: This rule alerts on behaviour rather than on one event: an entity (a host, a user) that triggers several
alerts whose risk adds up to a limit. It works in two steps. The other rules say how much risk each of their alerts puts
on which entities (``risk_score`` and ``risk_objects``). The ``risk`` rule adds up that risk per entity over ``timeframe``
and matches when the sum reaches ``risk_threshold``.

.. code-block:: yaml

    # a rule that feeds the risk: any type
    name: Mimikatz execution
    type: any
    index: logs-endpoint-*
    filter:
    - term: {process.name: mimikatz.exe}
    risk_score: 50                  # each alert adds 50 ...
    risk_objects:                   # ... to these entities: type -> field of the match
      host: host.name
      user: user.name
    alert: [slack]

.. code-block:: yaml

    # the rule that adds the risk up
    name: Risky host
    type: risk
    risk_threshold: 100             # required: match at a total of at least 100
    timeframe: {hours: 24}          # required
    risk_object_type: host          # optional: only this type of entity (default: all)
    min_distinct_rules: 2           # optional, default 1: at least 2 different rules must contribute
    realert: {hours: 12}
    alert: [slack]

``risk_score`` (number > 0) and ``risk_objects`` (entity type -> field name) go together, on any rule type but ``risk``.
Every match of the rule adds ``risk_score`` to each entity found in its ``risk_objects`` fields; an entity whose field is
missing or null is skipped. The type is free text (``host``, ``user``, ``ip``...). A Sigma rule with ``risk_objects`` and no
``risk_score`` gets one from its ``level``: ``low`` 25, ``medium`` 50, ``high`` 75, ``critical`` 100 (``informational``
gets none: set ``risk_score``).

``risk_threshold`` (number > 0): An entity matches when the sum of its risk within ``timeframe`` reaches this value.

``min_distinct_rules`` (integer >= 1, default 1): Also requires that many different rules among the contributors, so that one
noisy rule cannot reach the threshold alone.

``risk_object_type`` (string, optional): Only the entities of this type are judged.

``risk_malus_hours`` (optional): Every alert whose time falls **inside** its windows (a weekend, the night...) adds ``score``
(number > 0) to the score of each of its entities, on top of the ``risk_score`` of its rule. The syntax is that of
:ref:`active_hours <active_hours>` (``timezone``, ``windows``) plus ``score``. The time is the ``@timestamp`` of the alert
doc, in the time zone of the option. The malus is counted in the ``risk_score`` of the contributing rule in ``risk_rules``,
and only entities that a rule put in ``risk_objects`` get it, as an alert without ``risk_objects`` adds no risk at all.

.. code-block:: yaml

    risk_malus_hours:
      score: 20
      timezone: Europe/Paris
      windows:
      - {days: [mon, tue, wed, thu, fri, sat, sun], from: "19:00", to: "08:00"}
      - {days: [sat, sun], from: "08:00", to: "19:00"}

``risk_ratio`` (number > 1) and ``risk_history`` (time, a multiple of ``timeframe``, at least twice as long; both or neither):
An unusual-risk threshold per entity, on top of ``risk_threshold`` (which stays the floor, as an entity with no history
has a usual risk of 0). The usual risk is the risk of the entity summed by fixed window of ``timeframe`` over
``risk_history``, divided by the number of windows (empty windows count as 0). The windows that hold the judged alerts are
left out, and the risk of an entity that matched leaves its history, so an incident does not make the entity less
sensitive. An entity matches when its total reaches ``risk_threshold`` **and** ``risk_ratio`` times its usual risk. The
match has ``risk_expected`` (the usual risk per ``timeframe``) and ``risk_ratio``.
With ``--debug`` or ``test-rule`` the history is only what the given time range covers: start it ``risk_history`` before the
alerts to judge, or the usual risk is 0 and only ``risk_threshold`` applies.

.. code-block:: yaml

    name: host-risk-unusual
    type: risk
    timeframe: {hours: 24}
    risk_threshold: 100          # floor
    risk_history: {days: 30}     # what is usual
    risk_ratio: 3                # at least 3 x the usual risk per 24 h
    risk_object_type: host
    alert: [debug]

- The risk is written in the writeback index, on the alert docs: ``risk_objects: [{type, value, score}]``, mapped by
  ``create-index``. The ``risk`` rule reads that index (``index`` defaults to ``writeback_index``; ``timestamp_field`` is
  ``@timestamp``, the time the doc was written, whatever the config says). It needs the writeback to be reachable and the
  alert docs to be kept, and it sees the alerts of every rule of the instance, and of other instances sharing the index.
- The risk of a match counts even if the match is silenced by ``realert`` or queued in an ``aggregation``: ``realert``
  limits the notifications, not the risk. Such a match has no alert doc of its own, so it is written alone, with
  ``risk_only: true`` and ``alert_sent: true``.
- A match dropped by ``active_hours`` or by a ``match_enhancement`` adds no risk, and nothing is written with ``--debug``.
- The docs are searchable about 2 seconds after they are written, so ``query_delay`` defaults to **10 seconds** for this type.
- The entries that made a match are spent, like ``frequency``: the entity starts again from zero, and a new alert needs a
  new threshold of risk. ``realert`` applies per entity (``host:srv1``).
- The match has ``risk_object`` (``type``, ``value``), ``risk_score_total``, ``risk_threshold``, ``risk_alerts`` (the number of
  alerts), ``risk_rules`` (``rule_name``, ``risk_score`` and ``alerts`` of each contributing rule, highest first),
  ``first_timestamp`` and, when the contributing rules have ``mitre_attack``, the union of their techniques and tactics as
  ``mitre_attack``. ``@timestamp`` is the time of the last alert. For example
  ``alert_text_args: [risk_object.value, risk_score_total]``.
- The state is rebuilt after a restart by reading the last ``timeframe`` (``risk_history`` with ``risk_ratio``) again, without alerting twice. ``attach_related`` is
  not supported: the matches carry ``risk_rules`` instead.

Rejected at load: ``risk_score`` without ``risk_objects`` or the other way round, a ``risk_score`` that is not a positive
number, ``risk_objects`` that is not a non-empty map of entity types to field names, ``risk_score`` / ``risk_objects`` on a
``risk`` rule, and on a ``risk`` rule a missing ``risk_threshold`` or ``timeframe``, a non-positive ``risk_threshold``, a
``min_distinct_rules`` under 1, an empty ``risk_object_type``, ``risk_ratio`` without ``risk_history`` (or the other way
round), an invalid ``risk_malus_hours`` (a ``score`` that is not a positive number, bad windows), a ``risk_ratio`` of 1 or less and a ``risk_history`` that is not a multiple of ``timeframe`` or shorter than twice it.
