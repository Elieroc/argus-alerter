//! Calls to the web UI server: `/ui/*` (session) and `/api/v1/*` (proxied to the daemon).

use gloo_net::http::{Request, RequestBuilder, Response};
use leptos::prelude::*;
use leptos::task::spawn_local;
use serde_json::Value;
use std::sync::OnceLock;

/// `None` while unknown, then whether the session is open. A 401 from the API closes it.
pub fn authed() -> RwSignal<Option<bool>> {
    static S: OnceLock<RwSignal<Option<bool>>> = OnceLock::new();
    *S.get_or_init(|| RwSignal::new(None))
}

/// The signed-in account, from `/ui/session` and `/ui/login`.
#[derive(Clone, Default, PartialEq)]
pub struct Me {
    pub user: String,
    /// `admin` or `viewer`.
    pub role: String,
    /// A temporary password: nothing else is allowed until it is changed.
    pub must_change: bool,
}

pub fn me() -> RwSignal<Me> {
    static S: OnceLock<RwSignal<Me>> = OnceLock::new();
    *S.get_or_init(|| RwSignal::new(Me::default()))
}

/// Applies a session answer (`{"authenticated", "user", "role", "must_change"}`).
pub fn set_session(v: &Value) {
    let ok = v["authenticated"] == Value::Bool(true);
    me().set(Me {
        user: v["user"].as_str().unwrap_or_default().into(),
        role: v["role"].as_str().unwrap_or_default().into(),
        must_change: v["must_change"] == Value::Bool(true),
    });
    // The role is applied to <html>, so `.admin-only` controls disappear for a viewer.
    if let Some(root) = document().document_element() {
        let role = if ok { me().get_untracked().role } else { String::new() };
        let _ = root.set_attribute("data-role", &role);
    }
    authed().set(Some(ok));
}

pub fn is_admin() -> bool {
    me().with(|m| m.role == "admin")
}

/// A viewer account: reads, validates and tests, never changes anything.
pub fn read_only() -> bool {
    !is_admin()
}

pub const API: &str = "/api/v1";

async fn finish(r: Result<Response, gloo_net::Error>) -> Result<Value, String> {
    let r = r.map_err(|e| e.to_string())?;
    let status = r.status();
    let text = r.text().await.map_err(|e| e.to_string())?;
    let v: Value = serde_json::from_str(&text).unwrap_or(Value::String(text));
    if status == 401 {
        authed().set(Some(false));
    }
    if (200..300).contains(&status) {
        Ok(v)
    } else {
        Err(v.get("error").and_then(Value::as_str).map(String::from).unwrap_or_else(|| format!("HTTP {status}")))
    }
}

pub async fn get(path: &str) -> Result<Value, String> {
    finish(Request::get(&format!("{API}{path}")).send().await).await
}

fn builder(method: &str, url: &str) -> RequestBuilder {
    let b = match method {
        "PUT" => Request::put(url),
        "DELETE" => Request::delete(url),
        _ => Request::post(url),
    };
    b.header("X-ARGUS", "1")
}

/// POST / PUT / DELETE with a JSON body.
pub async fn send(method: &str, path: &str, body: &Value) -> Result<Value, String> {
    let req = builder(method, &format!("{API}{path}")).json(body).map_err(|e| e.to_string())?;
    finish(req.send().await).await
}

pub async fn post(path: &str, body: &Value) -> Result<Value, String> {
    send("POST", path, body).await
}

pub async fn ui(path: &str, body: Option<&Value>) -> Result<Value, String> {
    let url = format!("/ui/{path}");
    let r = match body {
        Some(b) => builder("POST", &url).json(b).map_err(|e| e.to_string())?.send().await,
        None => Request::get(&url).send().await,
    };
    finish(r).await
}

/// PUT / DELETE on `/ui/...` (accounts).
pub async fn ui_send(method: &str, path: &str, body: &Value) -> Result<Value, String> {
    let req = builder(method, &format!("/ui/{path}")).json(body).map_err(|e| e.to_string())?;
    finish(req.send().await).await
}

/// A GET that refetches when the path it reads changes, or on `refresh`.
#[derive(Clone, Copy)]
pub struct Loader {
    pub data: RwSignal<Option<Result<Value, String>>>,
    version: RwSignal<u64>,
    seq: RwSignal<u64>,
    pub loading: RwSignal<bool>,
}

impl Loader {
    /// A loader filled by hand (`data`, `loading`), for calls outside `/api`.
    pub fn new() -> Loader {
        Loader { data: RwSignal::new(None), version: RwSignal::new(0), seq: RwSignal::new(0), loading: RwSignal::new(false) }
    }

    pub fn refresh(&self) {
        self.version.update(|v| *v += 1);
    }

    /// The value, when it loaded.
    pub fn ok(&self) -> Option<Value> {
        self.data.get().and_then(Result::ok)
    }
}

pub fn load(path: impl Fn() -> Option<String> + 'static) -> Loader {
    let l = Loader { data: RwSignal::new(None), version: RwSignal::new(0), seq: RwSignal::new(0), loading: RwSignal::new(false) };
    Effect::new(move |_| {
        l.version.track();
        let Some(p) = path() else { return };
        let n = l.seq.get_untracked() + 1;
        l.seq.set(n);
        l.loading.set(true);
        spawn_local(async move {
            let r = get(&p).await;
            // A later request for another path wins.
            if l.seq.try_get_untracked() == Some(n) {
                l.data.try_set(Some(r));
                l.loading.try_set(false);
            }
        });
    });
    l
}

/// Percent-encodes a query value.
pub fn enc(s: &str) -> String {
    js_sys::encode_uri_component(s).as_string().unwrap_or_default()
}
