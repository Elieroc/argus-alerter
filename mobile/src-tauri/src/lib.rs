//! Argus Alerter Android app.
//!
//! - The home screen (`ui/index.html`) sets the account and shows the notifier's state.
//! - "Open the console" signs in from Rust, hands the session cookie to the web view and opens the web UI of the
//!   server, so the whole web UI (Leptos) is the app's UI.
//! - The notifier (`notifier.rs`) runs in an Android foreground service (`AlertService.kt`, which calls
//!   [`android::nativeRun`]) and posts a notification for every alert, the app open or not.

pub mod notifier;

#[cfg(target_os = "android")]
mod android;

use notifier::{Client, Files, Settings, Status};
use serde_json::{Value, json};
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};
use tauri::{Manager, State, Url, WebviewWindow};

/// Where `settings.json` and the notifier's files are: the app's private files folder (`Context.getFilesDir()`).
static DATA_DIR: OnceLock<PathBuf> = OnceLock::new();
/// A web UI page to open (a tapped notification).
static PENDING: Mutex<Option<String>> = Mutex::new(None);

pub fn data_dir() -> PathBuf {
    DATA_DIR.get().cloned().unwrap_or_else(|| PathBuf::from("."))
}

pub fn set_data_dir(dir: PathBuf) {
    let _ = DATA_DIR.set(dir);
}

pub fn set_pending(url: Option<String>) {
    *PENDING.lock().unwrap() = url;
}

/// The web view's session, reused while young (the server keeps sessions 12 h by default).
#[derive(Default)]
struct Session(Mutex<Option<(String, String, Instant)>>);

const SESSION_REUSE: Duration = Duration::from_secs(4 * 3600);

#[tauri::command]
fn get_settings() -> Value {
    let s = Files::new(data_dir()).settings();
    json!({"url": s.url, "username": s.username, "has_password": !s.password.is_empty(), "notify": !s.muted})
}

/// Turns the alert notifications on or off. Back on, the alerts of the time off are not notified (a fresh feed
/// position, as for a new account).
#[tauri::command]
fn set_notify(on: bool) {
    let files = Files::new(data_dir());
    let mut s = files.settings();
    if s.muted == !on {
        return;
    }
    s.muted = !on;
    files.save_settings(&s);
    notifier::reload();
}

/// Checks the account against the server, then saves it. An empty password keeps the saved one.
#[tauri::command]
async fn save_settings(url: String, username: String, password: String, session: State<'_, Session>) -> Result<Value, String> {
    let files = Files::new(data_dir());
    let old = files.settings();
    let mut s = Settings { url: url.trim().trim_end_matches('/').to_string(), username: username.trim().to_string(), password, muted: old.muted };
    if s.password.is_empty() {
        s.password = old.password;
    }
    let parsed = Url::parse(&s.url).map_err(|e| format!("invalid address: {e}"))?;
    if parsed.scheme() != "https" && !matches!(parsed.host_str(), Some("localhost" | "127.0.0.1" | "10.0.2.2")) {
        return Err("the address must start with https://".into());
    }
    if !s.is_complete() {
        return Err("address, user name and password are required".into());
    }
    let me = Client::new(&s.base()).map_err(|e| e.to_string())?.login(&s).await.map_err(|e| e.to_string())?;
    files.save_settings(&s);
    *session.0.lock().unwrap() = None;
    notifier::reload();
    Ok(me)
}

#[tauri::command]
fn get_status() -> Status {
    Files::new(data_dir()).status()
}

/// The page a tapped notification asked for, once.
#[tauri::command]
fn take_pending() -> Option<String> {
    PENDING.lock().unwrap().take()
}

/// Posts a test notification through the running service.
#[tauri::command]
fn test_notification() -> Result<(), String> {
    #[cfg(target_os = "android")]
    {
        android::test_notification()
    }
    #[cfg(not(target_os = "android"))]
    {
        Err("Android only".into())
    }
}

/// Signed-in client of the home screen's counters, kept between calls (one sign-in, not one per refresh).
static SUMMARY: tokio::sync::Mutex<Option<(String, Client)>> = tokio::sync::Mutex::const_new(None);

/// Alerts to triage over the last 24 hours and open cases, for the home screen.
#[tauri::command]
async fn get_summary() -> Result<Value, String> {
    let s = Files::new(data_dir()).settings();
    if !s.is_complete() {
        return Err("no account".into());
    }
    let base = s.base();
    let mut slot = SUMMARY.lock().await;
    for attempt in 0..2 {
        if slot.as_ref().is_none_or(|(b, _)| *b != base) || attempt == 1 {
            let c = Client::new(&base).map_err(|e| e.to_string())?;
            c.login(&s).await.map_err(|e| e.to_string())?;
            *slot = Some((base.clone(), c));
        }
        let (_, c) = slot.as_ref().expect("client");
        match c.summary().await {
            Ok(v) => return Ok(v),
            Err(notifier::Error::Session) if attempt == 0 => continue,
            Err(e) => return Err(e.to_string()),
        }
    }
    Err("session ended".into())
}

/// Signs in, gives the session cookie to the web view and opens `url` (a page of the web UI; default its home).
#[tauri::command]
async fn open_console(window: WebviewWindow, url: Option<String>, session: State<'_, Session>) -> Result<(), String> {
    let s = Files::new(data_dir()).settings();
    if !s.is_complete() {
        return Err("no account set up".into());
    }
    let base = s.base();
    let target = url.filter(|u| u.starts_with(&format!("{base}/"))).unwrap_or_else(|| format!("{base}/"));
    let cached = session.0.lock().unwrap().clone().filter(|(b, _, at)| *b == base && at.elapsed() < SESSION_REUSE);
    // The server forgets sessions when it restarts: check the cached one before reusing it.
    let cookie = match cached {
        Some((_, c, _)) if session_valid(&base, &c).await => c,
        _ => {
            let c = session_cookie(&s).await?;
            *session.0.lock().unwrap() = Some((base.clone(), c.clone(), Instant::now()));
            c
        }
    };
    let base_url = Url::parse(&base).map_err(|e| e.to_string())?;
    let secure = base_url.scheme() == "https";
    #[cfg(target_os = "android")]
    {
        // wry does not set cookies on Android (a no-op): Android's CookieManager does.
        let attrs = if secure { "; Secure" } else { "" };
        android::set_cookie(&format!("{base}/"), &format!("argus_session={cookie}; Path=/; HttpOnly; SameSite=Strict{attrs}"))?;
    }
    #[cfg(not(target_os = "android"))]
    {
        let host = base_url.host_str().unwrap_or_default().to_string();
        let ck = tauri::webview::Cookie::build(("argus_session", cookie)).domain(host).path("/").http_only(true).secure(secure);
        window.set_cookie(ck.build()).map_err(|e| e.to_string())?;
    }
    window.navigate(Url::parse(&target).map_err(|e| e.to_string())?).map_err(|e| e.to_string())
}

async fn session_valid(base: &str, cookie: &str) -> bool {
    let Ok(http) = reqwest::Client::builder().timeout(Duration::from_secs(10)).build() else { return false };
    // `{"authenticated": false}` without a session, `{"authenticated": true, "user", "role", ...}` with one.
    let Ok(r) = http.get(format!("{base}/ui/session")).header("cookie", format!("argus_session={cookie}")).send().await else {
        return false;
    };
    r.status().is_success() && r.json::<Value>().await.is_ok_and(|v| v["authenticated"] == true)
}

async fn session_cookie(s: &Settings) -> Result<String, String> {
    let jar = std::sync::Arc::new(reqwest::cookie::Jar::default());
    let http = reqwest::Client::builder()
        .cookie_provider(jar.clone())
        .timeout(Duration::from_secs(30))
        .build()
        .map_err(|e| e.to_string())?;
    let r = http
        .post(format!("{}/ui/login", s.base()))
        .header("x-argus", "1")
        .json(&json!({"username": s.username, "password": s.password}))
        .send()
        .await
        .map_err(|e| e.to_string())?;
    if !r.status().is_success() {
        let v: Value = r.json().await.unwrap_or(Value::Null);
        return Err(format!("sign-in refused: {}", v["error"].as_str().unwrap_or("?")));
    }
    let url = Url::parse(&s.base()).map_err(|e| e.to_string())?;
    let header = reqwest::cookie::CookieStore::cookies(jar.as_ref(), &url).ok_or("no session cookie")?;
    header
        .to_str()
        .unwrap_or_default()
        .split(';')
        .find_map(|c| c.trim().strip_prefix("argus_session=").map(String::from))
        .ok_or_else(|| "no session cookie".into())
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    #[cfg(target_os = "android")]
    android_logger::init_once(android_logger::Config::default().with_max_level(log::LevelFilter::Info).with_tag("argus"));
    tauri::Builder::default()
        .manage(Session::default())
        .setup(|app| {
            if DATA_DIR.get().is_none() {
                // Desktop (development): the app data folder, and the notifier in this process.
                let dir = app.path().app_data_dir()?;
                set_data_dir(dir.clone());
                #[cfg(not(target_os = "android"))]
                std::thread::spawn(move || {
                    struct Log;
                    impl notifier::Sink for Log {
                        fn alert(&self, a: &notifier::Alert) {
                            println!("ALERT {} | {} | {} | {}", a.title, a.rule, a.text.replace('\n', " / "), a.url);
                        }
                    }
                    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("runtime");
                    rt.block_on(notifier::Notifier::new(Files::new(dir), std::sync::Arc::new(Log)).run());
                });
            }
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![set_notify, get_settings, save_settings, get_status, take_pending, test_notification, open_console, get_summary])
        .run(tauri::generate_context!())
        .expect("error while running the app");
}
