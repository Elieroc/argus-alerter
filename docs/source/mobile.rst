.. _mobile:

Android app
***********

.. admonition:: Argus Alerter
   :class: argus

   New in Argus Alerter. ElastAlert 2 has no mobile app.

The ``mobile/`` folder of the repository holds an Android app: a notification on the phone for every alert, and the
:ref:`web interface <web_ui>` in the app. It signs in to the web interface server with a personal account, like a
browser: the daemon's API token never reaches the phone.

What it does
============

- **A notification for every alert.** A foreground service keeps the live feed of the server open (``/api/v1/events``,
  see :doc:`api`), the app open or not, and starts again after a reboot. The title is the alert subject
  (``alert_subject``, else the rule name, shown under it), the text the verdict of the
  :ref:`LLM triage <match_enhancements>` with its confidence and summary, then the main fields of the match
  (``message``, ``host.name``, ``user.name``, ``source.ip``…) and the number of hits. Tapping it opens the alert in the
  web interface.
- **Triage from the notification.** Three buttons, *False positive*, *Benign* and *Acknowledged*, triage the alert on
  the server (``POST /api/v1/alerts/triage``) without opening the app; the notification says it is done, or why not (a
  ``viewer`` account cannot triage).
- **The same alerts as the alerters.** An alert is notified once it is sent, like an email or a Slack message, or once
  its delivery failed (``alert_exception``), in a separate *Undelivered alerts* channel. An aggregated alert is one
  notification when the group is sent, not one per match. Risk-only documents are not alerts.
- **Nothing lost, nothing twice.** After every reconnection the app reads the alerts written since the feed was last up
  (``/api/v1/alerts``, at most the last 24 hours) and notifies the ones it missed. The ids already notified are kept,
  so an alert document rewritten by the daemon is notified once. The first connection of a new account notifies
  nothing from before. When the network comes back or changes (Wi-Fi to mobile data) the app reconnects at once.
- **Every page of the web interface.** A tab bar at the bottom: Home, Alerts (with the number of new alerts; the page
  opens on the alerts still to triage), Cases, Rules, and More: a sheet of tiles for the other pages, by section like
  the side menu of the web interface (dashboard, silences, LLM triage; playbooks, threat hunting, ATT&CK, Sigma;
  health, configuration and users for an admin; documentation), the page shown highlighted. On a phone the alert and
  case lists are cards, the filters one line that scrolls sideways. The app signs in by itself; a tab changes the page
  in place, without reloading. In the app the web interface has no side menu (the tab bar replaces it), and its
  language and theme are in *My account*. The app follows the phone's dark mode.

The home screen shows the alerts to triage over the last 24 hours and the open cases (a tap opens them), the state of
the connection, the last alert (a tap opens it) and the account (in one line once signed in, *Change account* opens
the form), and sends a test notification. It
is in French or English, after the phone's language.

Setting it up
=============

The app needs the :ref:`web interface <web_ui>` server, reachable from the phone over HTTPS (the app refuses plain
HTTP, except ``localhost`` for tests), and an account on it: a ``viewer`` account is enough to receive the alerts.

1. Install the APK, open the app, enter the server address (``https://argus.example.org``), the user name and the
   password, and tap *Sign in*. The account is checked against the server before it is saved.
2. Allow notifications, and allow the app to ignore battery optimisation: without it, Android cuts the network of
   apps in the background (Doze) and the alerts arrive only when the phone wakes up.

Android requires a notification of an app that keeps a connection open (a foreground service); the app posts it on
a *Connection* channel created blocked, so it is not shown. The *Alert notifications* switch of the home screen turns
the notifications off: the service stops and nothing follows the feed. Turned back on, the alerts of the time off
are not notified.

The password is kept in the app's private files, encrypted with a key of the Android Keystore that never leaves it,
and excluded from backups and device transfers: the server's sessions
last 12 hours (``ARGUS_SESSION_HOURS``) and are lost when it restarts, so the app signs in again by itself. A refused
password is not tried again until the account is changed, since the server locks an account after failed sign-ins.

Building
========

Rust (the notifier, the commands of the home screen) and a little Kotlin (the service, the notifications), with
`Tauri <https://tauri.app>`_ 2. Needs the Android SDK and NDK, a JDK 21, ``cargo install tauri-cli`` and the Rust
Android targets (``rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android
i686-linux-android``).

.. code-block:: sh

    cd mobile/src-tauri
    export ANDROID_HOME=~/Android/Sdk NDK_HOME=~/Android/Sdk/ndk/<version> JAVA_HOME=/usr/lib/jvm/java-21-openjdk
    cargo test                                                  # the notifier, against a fake server
    cargo tauri android build --debug --apk --target aarch64    # gen/android/app/build/outputs/apk/
    adb install -r gen/android/app/build/outputs/apk/universal/debug/app-universal-debug.apk

``cargo tauri dev`` runs the app on the desktop, the notifier printing the alerts it would notify.

A release APK (about 9 MB, R8 and LTO) is signed when a ``keystore.properties`` file (``storeFile``, ``password``,
``keyAlias``) is in ``gen/android/`` (gitignored) or named by ``ARGUS_KEYSTORE_PROPERTIES``:

.. code-block:: sh

    keytool -genkeypair -keystore argus-release.jks -alias argus -keyalg RSA -keysize 4096 -validity 10000
    ARGUS_KEYSTORE_PROPERTIES=/path/to/keystore.properties cargo tauri android build --apk --target aarch64

The ``android`` GitHub workflow runs the tests and builds the APK (an artifact of the run), signed when the repository
has the secrets ``ANDROID_KEYSTORE_BASE64`` (the ``.jks`` in base64) and ``ANDROID_KEYSTORE_PASSWORD``. Keep the same
key from one version to the next: Android installs an update only when it is signed with the key of the installed app.
