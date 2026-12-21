//! Argus Alerter web UI server.
//!
//! Serves the WebAssembly front end, signs users in, and forwards `/api/*` to the daemon's web API
//! (`web_api_listen`) with the API token. The token never reaches the browser: users sign in with their own account
//! (`users.json`, Argon2id hashes) and get a server-side session kept in an `HttpOnly`, `SameSite=Strict` cookie.
//! Calls that change something must also carry `X-ARGUS: 1`, which a cross-site form cannot send.
//!
//! Roles: `admin` does everything; `viewer` reads everything except the configuration file (it holds secrets) and
//! may validate, test and convert rules, never change them.
//!
//! Environment:
//! - `ARGUS_API_URL`: the daemon web API, default `http://127.0.0.1:3030`
//! - `ARGUS_API_TOKEN` (or `ARGUS_WEB_API_TOKEN`): the daemon's `web_api_token`, required
//! - `ARGUS_DATA`: folder of `users.json`, default `data`
//! - `ARGUS_ADMIN_USER` / `ARGUS_ADMIN_PASSWORD`: the first admin, created when there is no account yet (without a
//!   password, a random one is printed once and must be changed at first sign-in)
//! - `ARGUS_LISTEN`: address to serve on, default `0.0.0.0:8080`
//! - `ARGUS_STATIC`: folder of the built front end, default `app/dist`
//! - `ARGUS_COOKIE_SECURE`: `1` to mark the session cookie `Secure` (behind HTTPS)
//! - `ARGUS_SESSION_HOURS`: session lifetime, default 12
//!
//! `argus-web user list | add NAME admin|viewer | passwd NAME | role NAME admin|viewer | del NAME` manages the accounts
//! from the command line (the password is read from `ARGUS_PASSWORD` or the first line of standard input).

mod services;
mod users;

use axum::body::Body;
use axum::extract::{Path, Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get, post, put};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::json;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tower_http::services::{ServeDir, ServeFile};
use tower_http::set_header::SetResponseHeaderLayer;
use users::{Role, Store, User};

const COOKIE: &str = "argus_session";
/// Failed sign-ins of one name before it is locked for `LOCK`.
const MAX_FAILS: u32 = 5;
const LOCK: Duration = Duration::from_secs(15 * 60);

struct Session {
    user: String,
    expires: Instant,
}

struct App {
    api: String,
    token: String,
    client: reqwest::Client,
    users: Arc<Store>,
    services: Arc<services::Store>,
    sessions: Mutex<HashMap<String, Session>>,
    /// Name -> (failed sign-ins, time of the first one).
    fails: Mutex<HashMap<String, (u32, Instant)>>,
    secure: bool,
    lifetime: Duration,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl App {
    /// The signed-in user of the request, read again from the accounts so a role change or a deletion applies at
    /// once.
    fn user(&self, headers: &HeaderMap) -> Option<(String, User)> {
        let id = cookie(headers, COOKIE)?;
        let name = {
            let mut s = lock(&self.sessions);
            let now = Instant::now();
            s.retain(|_, v| v.expires > now);
            s.get(&id)?.user.clone()
        };
        Some((id, self.users.get(&name)?))
    }

    fn open_session(&self, user: &str) -> String {
        let id = format!("{}{}", uuid::Uuid::new_v4().simple(), uuid::Uuid::new_v4().simple());
        lock(&self.sessions).insert(id.clone(), Session { user: user.into(), expires: Instant::now() + self.lifetime });
        id
    }

    /// Ends the sessions of `user`, except `keep`.
    fn end_sessions(&self, user: &str, keep: Option<&str>) {
        lock(&self.sessions).retain(|id, s| s.user != user || Some(id.as_str()) == keep);
    }

    fn set_cookie(&self, value: &str, max_age: u64) -> HeaderValue {
        let secure = if self.secure { "; Secure" } else { "" };
        HeaderValue::from_str(&format!("{COOKIE}={value}; Path=/; HttpOnly; SameSite=Strict; Max-Age={max_age}{secure}")).expect("ascii cookie")
    }
}

fn cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|kv| kv.trim().split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| v.to_string())
}

fn error(status: StatusCode, msg: &str) -> Response {
    (status, Json(json!({"error": msg}))).into_response()
}

fn me(u: &User) -> serde_json::Value {
    json!({"authenticated": true, "user": u.name, "role": u.role.as_str(), "must_change": u.must_change})
}

/// Argon2 is slow on purpose: off the async threads.
async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    tokio::task::spawn_blocking(f).await.expect("blocking task")
}

#[derive(Deserialize)]
struct Login {
    username: String,
    password: String,
}

async fn login(State(app): State<Arc<App>>, Json(b): Json<Login>) -> Response {
    let name = b.username.trim().to_string();
    {
        let mut f = lock(&app.fails);
        f.retain(|_, (_, since)| since.elapsed() < LOCK);
        if f.get(&name).is_some_and(|(n, _)| *n >= MAX_FAILS) {
            return error(StatusCode::TOO_MANY_REQUESTS, "too many failed sign-ins: try again in 15 minutes");
        }
    }
    let store = app.users.clone();
    let (n, pw) = (name.clone(), b.password);
    match blocking(move || store.verify(&n, &pw)).await {
        Some(u) => {
            lock(&app.fails).remove(&name);
            let id = app.open_session(&u.name);
            eprintln!("sign-in: {}", u.name);
            let mut res = Json(me(&u)).into_response();
            res.headers_mut().insert(header::SET_COOKIE, app.set_cookie(&id, app.lifetime.as_secs()));
            res
        }
        None => {
            lock(&app.fails).entry(name.clone()).or_insert((0, Instant::now())).0 += 1;
            eprintln!("failed sign-in for {name:?}");
            tokio::time::sleep(Duration::from_millis(600)).await;
            error(StatusCode::UNAUTHORIZED, "wrong user name or password")
        }
    }
}

async fn logout(State(app): State<Arc<App>>, headers: HeaderMap) -> Response {
    if let Some(id) = cookie(&headers, COOKIE) {
        lock(&app.sessions).remove(&id);
    }
    let mut res = Json(json!({"ok": true})).into_response();
    res.headers_mut().insert(header::SET_COOKIE, app.set_cookie("", 0));
    res
}

async fn session(State(app): State<Arc<App>>, headers: HeaderMap) -> Response {
    match app.user(&headers) {
        Some((_, u)) => Json(me(&u)).into_response(),
        None => Json(json!({"authenticated": false})).into_response(),
    }
}

#[derive(Deserialize)]
struct NewPassword {
    current: String,
    new: String,
}

/// Changes the password of the signed-in user; their other sessions end.
async fn password(State(app): State<Arc<App>>, headers: HeaderMap, Json(b): Json<NewPassword>) -> Response {
    let Some((id, u)) = app.user(&headers) else { return error(StatusCode::UNAUTHORIZED, "not signed in") };
    if b.current == b.new {
        return error(StatusCode::BAD_REQUEST, "the new password must differ from the current one");
    }
    let store = app.users.clone();
    let name = u.name.clone();
    let r = blocking(move || match store.verify(&name, &b.current) {
        None => Err(anyhow::anyhow!("the current password is wrong")),
        Some(_) => store.set_password(&name, &b.new, false),
    })
    .await;
    match r {
        Ok(()) => {
            app.end_sessions(&u.name, Some(&id));
            eprintln!("password changed: {}", u.name);
            Json(me(&app.users.get(&u.name).unwrap_or(u))).into_response()
        }
        Err(e) => error(StatusCode::BAD_REQUEST, &e.to_string()),
    }
}

// ---- accounts (admin) ----

fn admin(app: &App, headers: &HeaderMap) -> Result<User, Response> {
    match app.user(headers) {
        Some((_, u)) if u.must_change => Err(error(StatusCode::FORBIDDEN, "change your password first")),
        Some((_, u)) if u.role == Role::Admin => Ok(u),
        Some(_) => Err(error(StatusCode::FORBIDDEN, "admin only")),
        None => Err(error(StatusCode::UNAUTHORIZED, "not signed in")),
    }
}

async fn list_users(State(app): State<Arc<App>>, headers: HeaderMap) -> Response {
    if let Err(r) = admin(&app, &headers) {
        return r;
    }
    let sessions: Vec<String> = lock(&app.sessions).values().map(|s| s.user.clone()).collect();
    let list: Vec<_> = app
        .users
        .list()
        .into_iter()
        .map(|u| {
            let active = sessions.iter().filter(|s| **s == u.name).count();
            json!({"name": u.name, "role": u.role.as_str(), "must_change": u.must_change, "created": u.created, "password_changed": u.password_changed, "sessions": active})
        })
        .collect();
    Json(json!({"users": list})).into_response()
}

#[derive(Deserialize)]
struct NewUser {
    name: String,
    role: String,
    password: String,
}

async fn create_user(State(app): State<Arc<App>>, headers: HeaderMap, Json(b): Json<NewUser>) -> Response {
    let by = match admin(&app, &headers) {
        Ok(u) => u,
        Err(r) => return r,
    };
    let role = match Role::parse(&b.role) {
        Ok(r) => r,
        Err(e) => return error(StatusCode::BAD_REQUEST, &e.to_string()),
    };
    let store = app.users.clone();
    let name = b.name.trim().to_string();
    let n = name.clone();
    // A password set by an admin is temporary: the user chooses their own at first sign-in.
    match blocking(move || store.add(&n, role, &b.password, true)).await {
        Ok(()) => {
            eprintln!("user {name} ({}) created by {}", role.as_str(), by.name);
            Json(json!({"ok": true})).into_response()
        }
        Err(e) => error(StatusCode::BAD_REQUEST, &e.to_string()),
    }
}

#[derive(Deserialize)]
struct ChangeUser {
    role: Option<String>,
    password: Option<String>,
}

async fn update_user(State(app): State<Arc<App>>, Path(name): Path<String>, headers: HeaderMap, Json(b): Json<ChangeUser>) -> Response {
    let by = match admin(&app, &headers) {
        Ok(u) => u,
        Err(r) => return r,
    };
    if app.users.get(&name).is_none() {
        return error(StatusCode::NOT_FOUND, &format!("no user {name}"));
    }
    if let Some(r) = b.role.as_deref() {
        let r = match Role::parse(r) {
            Ok(r) => r,
            Err(e) => return error(StatusCode::BAD_REQUEST, &e.to_string()),
        };
        if let Err(e) = app.users.set_role(&name, r) {
            return error(StatusCode::BAD_REQUEST, &e.to_string());
        }
        eprintln!("user {name} is now {} (by {})", r.as_str(), by.name);
    }
    if let Some(pw) = b.password {
        let store = app.users.clone();
        let n = name.clone();
        if let Err(e) = blocking(move || store.set_password(&n, &pw, true)).await {
            return error(StatusCode::BAD_REQUEST, &e.to_string());
        }
        app.end_sessions(&name, None);
        eprintln!("password of {name} reset by {}", by.name);
    }
    Json(json!({"ok": true})).into_response()
}

async fn delete_user(State(app): State<Arc<App>>, Path(name): Path<String>, headers: HeaderMap) -> Response {
    let by = match admin(&app, &headers) {
        Ok(u) => u,
        Err(r) => return r,
    };
    if by.name == name {
        return error(StatusCode::BAD_REQUEST, "you cannot delete your own account");
    }
    match app.users.delete(&name) {
        Ok(()) => {
            app.end_sessions(&name, None);
            eprintln!("user {name} deleted by {}", by.name);
            Json(json!({"ok": true})).into_response()
        }
        Err(e) => error(StatusCode::BAD_REQUEST, &e.to_string()),
    }
}

// ---- service accounts (admin) ----

async fn list_services(State(app): State<Arc<App>>, headers: HeaderMap) -> Response {
    if let Err(r) = admin(&app, &headers) {
        return r;
    }
    let list: Vec<_> = app.services.list().into_iter().map(|(s, used)| json!({"name": s.name, "prefix": s.prefix, "created": s.created, "created_by": s.created_by, "last_used": used})).collect();
    Json(json!({"services": list})).into_response()
}

#[derive(Deserialize)]
struct NewService {
    name: String,
}

/// The key is in the answer once; the server keeps only its hash.
async fn create_service(State(app): State<Arc<App>>, headers: HeaderMap, Json(b): Json<NewService>) -> Response {
    let by = match admin(&app, &headers) {
        Ok(u) => u,
        Err(r) => return r,
    };
    let name = b.name.trim().to_string();
    match app.services.add(&name, &by.name) {
        Ok(key) => {
            eprintln!("service account {name} created by {}", by.name);
            Json(json!({"ok": true, "key": key})).into_response()
        }
        Err(e) => error(StatusCode::BAD_REQUEST, &e.to_string()),
    }
}

async fn rotate_service(State(app): State<Arc<App>>, Path(name): Path<String>, headers: HeaderMap) -> Response {
    let by = match admin(&app, &headers) {
        Ok(u) => u,
        Err(r) => return r,
    };
    match app.services.rotate(&name) {
        Ok(key) => {
            eprintln!("key of service account {name} rotated by {}", by.name);
            Json(json!({"ok": true, "key": key})).into_response()
        }
        Err(e) => error(StatusCode::NOT_FOUND, &e.to_string()),
    }
}

async fn delete_service(State(app): State<Arc<App>>, Path(name): Path<String>, headers: HeaderMap) -> Response {
    let by = match admin(&app, &headers) {
        Ok(u) => u,
        Err(r) => return r,
    };
    match app.services.delete(&name) {
        Ok(()) => {
            eprintln!("service account {name} deleted by {}", by.name);
            Json(json!({"ok": true})).into_response()
        }
        Err(e) => error(StatusCode::NOT_FOUND, &e.to_string()),
    }
}

// ---- API proxy ----

/// The API key of a request: `Authorization: Bearer argus_...` or `X-API-Key: argus_...`.
fn api_key(headers: &HeaderMap) -> Option<String> {
    let bearer = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).and_then(|v| v.strip_prefix("Bearer "));
    let key = bearer.or_else(|| headers.get("x-api-key").and_then(|v| v.to_str().ok()))?.trim();
    key.starts_with(services::PREFIX).then(|| key.to_string())
}

/// What a `viewer` may call besides reading: checks and conversions that change nothing.
const VIEWER_POSTS: &[&str] = &["/api/v1/rule/validate", "/api/v1/rule/test", "/api/v1/playbook/validate", "/api/v1/sigma/convert"];

/// Whether `role` may make this call. The configuration file holds secrets (passwords, the API token): admin only.
fn allowed(role: Role, method: &Method, path: &str) -> bool {
    if role == Role::Admin {
        return true;
    }
    if path == "/api/v1/config" || path.starts_with("/api/v1/config/") || path.starts_with("/api/v1/config?") {
        return false;
    }
    *method == Method::GET || (*method == Method::POST && VIEWER_POSTS.contains(&path.split('?').next().unwrap_or(path)))
}

/// Forwards `/api/...` to the daemon with the API token and the user's name, streaming the answer (the live feed is
/// a stream).
async fn proxy(State(app): State<Arc<App>>, req: Request) -> Response {
    // An API key is used alone: the session cookie is not read when a key is sent.
    let (who, role) = if let Some(key) = api_key(req.headers()) {
        match app.services.verify(&key) {
            Some(name) => (format!("service:{name}"), Role::Viewer),
            None => return error(StatusCode::UNAUTHORIZED, "invalid API key"),
        }
    } else {
        let Some((_, user)) = app.user(req.headers()) else { return error(StatusCode::UNAUTHORIZED, "not signed in") };
        if user.must_change {
            return error(StatusCode::FORBIDDEN, "change your password first");
        }
        (user.name, user.role)
    };
    let method = req.method().clone();
    let path = req.uri().path_and_query().map(|p| p.as_str().to_string()).unwrap_or_default();
    if !allowed(role, &method, &path) {
        return error(StatusCode::FORBIDDEN, "read-only account");
    }
    let content_type = req.headers().get(header::CONTENT_TYPE).cloned();
    let body = match axum::body::to_bytes(req.into_body(), 64 << 20).await {
        Ok(b) => b,
        Err(_) => return error(StatusCode::PAYLOAD_TOO_LARGE, "request too large"),
    };
    let mut out = app.client.request(method, format!("{}{path}", app.api)).bearer_auth(&app.token).header("x-argus-user", &who).body(body);
    if let Some(ct) = content_type {
        out = out.header(header::CONTENT_TYPE, ct);
    }
    match out.send().await {
        Ok(r) => {
            let status = r.status();
            if status == StatusCode::UNAUTHORIZED {
                return error(StatusCode::BAD_GATEWAY, "the daemon refused the API token: check ARGUS_API_TOKEN against web_api_token");
            }
            let mut res = Response::builder().status(status);
            for h in [header::CONTENT_TYPE, header::CACHE_CONTROL] {
                if let Some(v) = r.headers().get(&h) {
                    res = res.header(h, v);
                }
            }
            res.header("x-accel-buffering", "no").body(Body::from_stream(r.bytes_stream())).unwrap_or_else(|_| error(StatusCode::BAD_GATEWAY, "bad answer"))
        }
        Err(e) => error(StatusCode::BAD_GATEWAY, &format!("cannot reach the Argus Alerter API: {e}")),
    }
}

/// Every call that changes something carries `X-ARGUS: 1`: a cross-site form or image cannot add it.
async fn csrf(req: Request, next: axum::middleware::Next) -> Response {
    let p = req.uri().path();
    // A call with an API key carries its credential itself: a cross-site page cannot send that header.
    if api_key(req.headers()).is_some() {
        return next.run(req).await;
    }
    if req.method() != Method::GET && req.method() != Method::HEAD && (p.starts_with("/api/") || p.starts_with("/ui/")) && req.headers().get("x-argus").and_then(|v| v.to_str().ok()) != Some("1") {
        return error(StatusCode::FORBIDDEN, "missing X-ARGUS header");
    }
    next.run(req).await
}

/// `'sha256-...'` of every inline `<script>` of the page (Trunk's loader), so the CSP needs no 'unsafe-inline'.
fn inline_script_hashes(html: &str) -> String {
    use base64::Engine;
    use sha2::Digest;
    let mut out = String::new();
    let mut rest = html;
    while let Some(i) = rest.find("<script") {
        let after = &rest[i..];
        let Some(open_end) = after.find('>') else { break };
        let tag = &after[..open_end];
        let body_start = &after[open_end + 1..];
        let Some(close) = body_start.find("</script>") else { break };
        if !tag.contains("src=") {
            let digest = sha2::Sha256::digest(&body_start.as_bytes()[..close]);
            out.push_str(&format!(" 'sha256-{}'", base64::engine::general_purpose::STANDARD.encode(digest)));
        }
        rest = &body_start[close..];
    }
    out
}

/// The Content-Security-Policy, rebuilt when index.html changes (a new `trunk build` changes the loader script and
/// so its hash, without restarting the server).
struct Csp {
    index: std::path::PathBuf,
    cached: Mutex<Option<(std::time::SystemTime, HeaderValue)>>,
}

impl Csp {
    fn value(&self) -> HeaderValue {
        let mtime = std::fs::metadata(&self.index).and_then(|m| m.modified()).ok();
        let mut cached = self.cached.lock().unwrap_or_else(|e| e.into_inner());
        if let (Some(m), Some((at, v))) = (mtime, cached.as_ref())
            && *at == m
        {
            return v.clone();
        }
        let hashes = inline_script_hashes(&std::fs::read_to_string(&self.index).unwrap_or_default());
        let v = HeaderValue::from_str(&format!("default-src 'self'; script-src 'self' 'wasm-unsafe-eval'{hashes}; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"))
            .unwrap_or_else(|_| HeaderValue::from_static("default-src 'self'"));
        if let Some(m) = mtime {
            *cached = Some((m, v.clone()));
        }
        v
    }
}

async fn with_csp(State(csp): State<Arc<Csp>>, req: Request, next: axum::middleware::Next) -> Response {
    let mut res = next.run(req).await;
    res.headers_mut().insert(header::CONTENT_SECURITY_POLICY, csp.value());
    // index.html names the hashed assets of one build: never serve a stale copy.
    if res.headers().get(header::CONTENT_TYPE).is_some_and(|t| t.as_bytes().starts_with(b"text/html")) {
        res.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    }
    res
}

fn env(name: &str, default: &str) -> String {
    std::env::var(name).ok().filter(|v| !v.is_empty()).unwrap_or_else(|| default.to_string())
}

/// The account commands: `argus-web user ...`.
fn user_command(store: &Store, args: &[String]) -> anyhow::Result<()> {
    let password = || -> anyhow::Result<String> {
        if let Ok(p) = std::env::var("ARGUS_PASSWORD") {
            return Ok(p);
        }
        eprint!("password: ");
        let mut line = String::new();
        std::io::stdin().read_line(&mut line)?;
        Ok(line.trim_end_matches(['\r', '\n']).to_string())
    };
    match args.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        ["list"] => {
            for u in store.list() {
                println!("{}\t{}{}", u.name, u.role.as_str(), if u.must_change { "\t(must change password)" } else { "" });
            }
        }
        ["add", name, role] => store.add(name, Role::parse(role)?, &password()?, false)?,
        ["passwd", name] => store.set_password(name, &password()?, false)?,
        ["role", name, role] => store.set_role(name, Role::parse(role)?)?,
        ["del", name] => store.delete(name)?,
        _ => anyhow::bail!("usage: argus-web user list | add NAME admin|viewer | passwd NAME | role NAME admin|viewer | del NAME"),
    }
    Ok(())
}

/// The service account commands: `argus-web service ...`; a key is printed once.
fn service_command(store: &services::Store, args: &[String]) -> anyhow::Result<()> {
    match args.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        ["list"] => {
            for (s, _) in store.list() {
                println!("{}\t{}…", s.name, s.prefix);
            }
        }
        ["add", name] => println!("{}", store.add(name, "cli")?),
        ["rotate", name] => println!("{}", store.rotate(name)?),
        ["del", name] => store.delete(name)?,
        _ => anyhow::bail!("usage: argus-web service list | add NAME | rotate NAME | del NAME"),
    }
    Ok(())
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let data = std::path::PathBuf::from(env("ARGUS_DATA", "data"));
    let store = Arc::new(Store::open(&data.join("users.json"))?);
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("user") {
        // Running sessions read the file only at start: restart the server after a change made here.
        return user_command(&store, &args[1..]);
    }
    let services = Arc::new(services::Store::open(&data.join("services.json"))?);
    if args.first().map(String::as_str) == Some("service") {
        return service_command(&services, &args[1..]);
    }
    if store.is_empty() {
        let name = env("ARGUS_ADMIN_USER", "admin");
        match std::env::var("ARGUS_ADMIN_PASSWORD").ok().filter(|p| !p.is_empty()) {
            Some(pw) => {
                store.add(&name, Role::Admin, &pw, false)?;
                println!("created the admin account {name:?} from ARGUS_ADMIN_PASSWORD");
            }
            None => {
                let pw = users::random_password(20);
                store.add(&name, Role::Admin, &pw, true)?;
                println!("created the admin account {name:?} with the temporary password {pw} (to change at first sign-in)");
            }
        }
    }
    let token = std::env::var("ARGUS_API_TOKEN")
        .ok()
        .or_else(|| std::env::var("ARGUS_WEB_API_TOKEN").ok())
        .filter(|t| !t.is_empty())
        .ok_or_else(|| anyhow::anyhow!("set ARGUS_API_TOKEN to the daemon's web_api_token"))?;
    let api = env("ARGUS_API_URL", "http://127.0.0.1:3030").trim_end_matches('/').to_string();
    let listen = env("ARGUS_LISTEN", "0.0.0.0:8080");
    let dir = env("ARGUS_STATIC", "app/dist");
    let hours: u64 = env("ARGUS_SESSION_HOURS", "12").parse().unwrap_or(12);
    let app = Arc::new(App {
        api: api.clone(),
        token,
        // No timeout on the whole request: the live feed stays open.
        client: reqwest::Client::builder().connect_timeout(Duration::from_secs(5)).build()?,
        users: store,
        services,
        sessions: Mutex::default(),
        fails: Mutex::default(),
        secure: matches!(env("ARGUS_COOKIE_SECURE", "0").as_str(), "1" | "true" | "yes"),
        lifetime: Duration::from_secs(hours * 3600),
    });
    let index = format!("{dir}/index.html");
    let static_files = ServeDir::new(&dir).fallback(ServeFile::new(&index));
    let csp = Arc::new(Csp { index: index.clone().into(), cached: Mutex::default() });
    let router = Router::new()
        .route("/ui/login", post(login))
        .route("/ui/logout", post(logout))
        .route("/ui/session", get(session))
        .route("/ui/password", post(password))
        .route("/ui/users", get(list_users).post(create_user))
        .route("/ui/users/{name}", put(update_user).delete(delete_user))
        .route("/ui/services", get(list_services).post(create_service))
        .route("/ui/services/{name}", put(rotate_service).delete(delete_service))
        .route("/api/{*rest}", any(proxy))
        .fallback_service(static_files)
        .with_state(app)
        .layer(axum::middleware::from_fn(csrf))
        .layer(axum::middleware::from_fn_with_state(csp, with_csp))
        .layer(SetResponseHeaderLayer::overriding(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff")))
        .layer(SetResponseHeaderLayer::overriding(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY")))
        .layer(SetResponseHeaderLayer::overriding(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer")));
    let listener = tokio::net::TcpListener::bind(&listen).await?;
    println!("Argus Alerter web UI on http://{listen} (API {api}, files {dir}, accounts {})", data.join("users.json").display());
    axum::serve(listener, router)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_cookie() {
        let mut h = HeaderMap::new();
        h.insert(header::COOKIE, HeaderValue::from_static("a=1; argus_session=xyz; b=2"));
        assert_eq!(cookie(&h, COOKIE).as_deref(), Some("xyz"));
        assert_eq!(cookie(&h, "c"), None);
    }

    #[test]
    fn viewers_read_but_never_change() {
        let (g, p, d) = (Method::GET, Method::POST, Method::DELETE);
        assert!(allowed(Role::Viewer, &g, "/api/v1/rules"));
        assert!(allowed(Role::Viewer, &p, "/api/v1/rule/test"));
        assert!(allowed(Role::Viewer, &p, "/api/v1/rule/validate?x=1"));
        assert!(!allowed(Role::Viewer, &p, "/api/v1/rule"));
        assert!(!allowed(Role::Viewer, &p, "/api/v1/rule/test-alert"));
        assert!(!allowed(Role::Viewer, &p, "/api/v1/rules/enable"));
        assert!(!allowed(Role::Viewer, &d, "/api/v1/rule?path=x"));
        assert!(!allowed(Role::Viewer, &g, "/api/v1/config"));
        assert!(!allowed(Role::Viewer, &p, "/api/v1/config/validate"));
        assert!(allowed(Role::Admin, &p, "/api/v1/config"));
    }

    #[test]
    fn reads_api_keys_from_either_header() {
        let mut h = HeaderMap::new();
        assert_eq!(api_key(&h), None);
        h.insert(header::AUTHORIZATION, HeaderValue::from_static("Bearer argus_abc"));
        assert_eq!(api_key(&h).as_deref(), Some("argus_abc"));
        h.clear();
        h.insert("x-api-key", HeaderValue::from_static("argus_def"));
        assert_eq!(api_key(&h).as_deref(), Some("argus_def"));
        // Anything else (a session token, another scheme) is not an API key.
        h.clear();
        h.insert(header::AUTHORIZATION, HeaderValue::from_static("Bearer something"));
        assert_eq!(api_key(&h), None);
    }

    #[test]
    fn hashes_inline_scripts_only() {
        let h = inline_script_hashes("<script type=\"module\">a</script><script src=\"x.js\"></script>");
        // sha256("a")
        assert_eq!(h, " 'sha256-ypeBEsobvcr6wjGzmiPcTaeG7/gUfE5yuYB3ha/uSLs='");
    }
}
