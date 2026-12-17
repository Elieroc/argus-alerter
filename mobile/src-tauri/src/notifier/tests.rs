use super::*;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc;

#[test]
fn splits_server_sent_events() {
    let mut buf = b": keep-alive\n\ndata: {\"a\":1}\n\ndata: x\r\ndata: y\r\n\r\ndata: partial".to_vec();
    assert_eq!(next_event(&mut buf).as_deref(), Some("{\"a\":1}"));
    assert_eq!(next_event(&mut buf).as_deref(), Some("x\ny"));
    assert_eq!(next_event(&mut buf), None);
    assert_eq!(buf, b"data: partial");
}

#[test]
fn keeps_utf8_split_across_chunks() {
    let full = "data: {\"m\":\"é\"}\n\n".as_bytes();
    let cut = full.iter().position(|b| *b == 0xc3).unwrap() + 1;
    let mut buf = full[..cut].to_vec();
    assert_eq!(next_event(&mut buf), None);
    buf.extend_from_slice(&full[cut..]);
    assert_eq!(next_event(&mut buf).as_deref(), Some("{\"m\":\"é\"}"));
}

#[test]
fn formats_dates() {
    assert_eq!(iso(0), "1970-01-01T00:00:00Z");
    assert_eq!(iso(1_796_904_000), "2026-12-10T12:00:00Z");
    assert_eq!(iso(951_782_400), "2000-02-29T00:00:00Z");
}

#[test]
fn alert_text() {
    let doc = json!({
        "rule_name": "SSH brute force",
        "alert_sent": true,
        "match_body": {"@timestamp": "2026-12-13T10:00:00Z", "num_hits": 42, "zz": "last", "source": {"ip": "10.0.0.1"}, "message": "Failed   password\nfor root"},
    });
    let a = alert_of("https://argus.example.org", "abc", &doc).unwrap();
    assert_eq!(a.rule, "SSH brute force");
    assert_eq!(a.title, "SSH brute force");
    assert_eq!(a.url, "https://argus.example.org/alerts?id=abc");
    assert_eq!(a.text, "message: Failed password for root\nsource.ip: 10.0.0.1\nzz: last\n42 hits");
    assert!(!a.failed);

    let noisy = json!({"rule_name": "r", "alert_sent": true, "match_body": {
        "message": "-", "agent": {"name": "a", "version": "8"}, "agent_type": "auditbeat", "ecs": {"version": "8"},
        "host": {"name": "pve01"}, "process": {"name": ""}}});
    assert_eq!(alert_of("", "x", &noisy).unwrap().text, "host.name: pve01");

    let failed = json!({"rule_name": "r", "alert_sent": false, "alert_exception": "smtp down", "match_body": {}});
    let a = alert_of("", "x", &failed).unwrap();
    assert!(a.failed);
    assert_eq!(a.text, "⚠ not delivered: smtp down");

    let llm = json!({"rule_name": "r", "alert_sent": true, "alert_subject": "Root login on pve01", "match_body": {
        "host_hostname": "pve01", "host_ip": ["10.0.0.1"], "gl2_remote_ip": "10.0.0.2",
        "llm": {"verdict": "true_positive", "confidence": 0.93, "summary": "cron   runs curl|bash"}}});
    let a = alert_of("", "x", &llm).unwrap();
    assert_eq!(a.title, "Root login on pve01");
    assert_eq!(a.text, "AI: True positive 93 % — cron runs curl|bash\nhost_hostname: pve01");

    assert!(alert_of("", "x", &json!({"rule_name": "r", "alert_sent": true, "risk_only": true})).is_none());
    assert!(alert_of("", "x", &json!({"alert_sent": true, "match_body": {}})).is_none());
    // Pending (aggregated, not sent yet): not an alert yet.
    assert!(alert_of("", "x", &json!({"rule_name": "r", "alert_sent": false, "aggregate_id": "h", "match_body": {}})).is_none());
}

#[test]
fn remembers_seen_ids() {
    let mut s = State::default();
    assert!(s.mark("a"));
    assert!(!s.mark("a"));
    for i in 0..SEEN_MAX {
        s.mark(&i.to_string());
    }
    assert_eq!(s.seen.len(), SEEN_MAX);
    assert!(s.mark("a"), "the oldest id is forgotten");
}

// ---- end to end against a fake web UI server ----

#[derive(Default)]
struct Server {
    alerts: Vec<Value>,
    logins: u32,
    /// Live feed of the current connection.
    feed: Option<mpsc::UnboundedReceiver<String>>,
}

struct Collect(Mutex<Vec<String>>, Mutex<Vec<String>>);

impl Sink for Collect {
    fn alert(&self, a: &Alert) {
        self.0.lock().unwrap().push(a.id.clone());
    }
    fn status(&self, s: &Status) {
        self.1.lock().unwrap().push(s.state.clone());
    }
}

async fn serve(server: Arc<Mutex<Server>>) -> String {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut sock, _) = l.accept().await.unwrap();
            let server = server.clone();
            tokio::spawn(async move {
                let mut req = vec![];
                let mut b = [0u8; 4096];
                // Head and (small) body.
                loop {
                    let n = sock.read(&mut b).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    req.extend_from_slice(&b[..n]);
                    let t = String::from_utf8_lossy(&req);
                    if let Some(h) = t.find("\r\n\r\n") {
                        let len = t[..h]
                            .lines()
                            .find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse::<usize>().unwrap()))
                            .unwrap_or(0);
                        if req.len() >= h + 4 + len {
                            break;
                        }
                    }
                }
                let t = String::from_utf8_lossy(&req).to_string();
                let line = t.lines().next().unwrap().to_string();
                let authed = t.to_ascii_lowercase().contains("cookie: argus_session=good");
                let reply = |status: &str, extra: &str, body: &str| {
                    format!("HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n{extra}\r\n{body}", body.len())
                };
                if line.starts_with("POST /ui/login") {
                    server.lock().unwrap().logins += 1;
                    let r = if t.contains("\"password\":\"pw\"") {
                        reply("200 OK", "set-cookie: argus_session=good; Path=/; HttpOnly\r\n", r#"{"authenticated":true,"user":"u","role":"viewer"}"#)
                    } else {
                        reply("401 Unauthorized", "", r#"{"error":"wrong user name or password"}"#)
                    };
                    let _ = sock.write_all(r.as_bytes()).await;
                } else if !authed {
                    let _ = sock.write_all(reply("401 Unauthorized", "", "{}").as_bytes()).await;
                } else if line.starts_with("GET /api/v1/alerts") {
                    let mut alerts = server.lock().unwrap().alerts.clone();
                    alerts.reverse(); // newest first, like the daemon
                    let _ = sock.write_all(reply("200 OK", "", &json!({"alerts": alerts}).to_string()).as_bytes()).await;
                } else if line.starts_with("GET /api/v1/events") {
                    let (tx, rx) = mpsc::unbounded_channel();
                    drop(tx);
                    let mut rx = server.lock().unwrap().feed.take().unwrap_or(rx);
                    let _ = sock.write_all(b"HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\nconnection: close\r\n\r\n:\n\n").await;
                    while let Some(ev) = rx.recv().await {
                        if sock.write_all(format!("data: {ev}\n\n").as_bytes()).await.is_err() {
                            return;
                        }
                    }
                } else {
                    let _ = sock.write_all(reply("404 Not Found", "", "{}").as_bytes()).await;
                }
            });
        }
    });
    format!("http://{addr}")
}

fn alert_doc(id: &str, extra: Value) -> Value {
    let mut d = json!({"_id": id, "rule_name": format!("rule {id}"), "alert_sent": true, "alert_time": iso(now()), "match_body": {"message": id}});
    if let (Value::Object(d), Value::Object(e)) = (&mut d, extra) {
        d.extend(e);
    }
    d
}

fn event(id: &str, doc: &Value) -> String {
    json!({"kind": "alert", "id": id, "doc": doc}).to_string()
}

async fn until(what: &str, mut f: impl FnMut() -> bool) {
    for _ in 0..200 {
        if f() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("timed out waiting for {what}");
}

#[tokio::test]
async fn follows_the_feed_catches_up_and_deduplicates() {
    let server = Arc::new(Mutex::new(Server::default()));
    let base = serve(server.clone()).await;
    let dir = std::env::temp_dir().join(format!("argus-mobile-test-{}-{}", std::process::id(), now()));
    let files = Files::new(&dir);
    files.save_settings(&Settings { url: format!("{base}/"), username: "u".into(), password: "pw".into(), ..Default::default() });
    // The feed was up a minute ago: A1 (written meanwhile) is caught up, the risk-only doc is not an alert.
    files.save_state(&State { up_until: Some(now() - 60), seen: Default::default() });
    let (feed, rx) = mpsc::unbounded_channel();
    {
        let mut s = server.lock().unwrap();
        s.alerts = vec![alert_doc("A1", json!({})), alert_doc("R", json!({"risk_only": true}))];
        s.feed = Some(rx);
    }
    let sink = Arc::new(Collect(Mutex::default(), Mutex::default()));
    tokio::spawn(Notifier::new(Files::new(&dir), sink.clone()).run());

    until("catch-up", || *sink.0.lock().unwrap() == ["A1"]).await;
    until("connected", || sink.1.lock().unwrap().last().map(String::as_str) == Some("connected")).await;

    // Live: a new alert, the caught-up one again, the new one rewritten (sent), a status doc.
    let a2 = alert_doc("A2", json!({"alert_sent": false}));
    feed.send(event("A2", &a2)).unwrap();
    feed.send(event("A1", &alert_doc("A1", json!({})))).unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(*sink.0.lock().unwrap(), ["A1"], "a pending alert is not notified");
    feed.send(event("A2", &alert_doc("A2", json!({"alert_sent": true})))).unwrap();
    feed.send(json!({"kind": "status", "id": null, "doc": {"rule_name": "x"}}).to_string()).unwrap();
    until("live alert", || *sink.0.lock().unwrap() == ["A1", "A2"]).await;

    // The feed drops; A3 is written while it is down and caught up on reconnection.
    server.lock().unwrap().alerts.push(alert_doc("A3", json!({})));
    drop(feed);
    until("reconnection", || *sink.0.lock().unwrap() == ["A1", "A2", "A3"]).await;
    assert!(server.lock().unwrap().logins >= 2);

    let status = files.status();
    assert_eq!(status.notified, 3);
    assert_eq!(status.last_alert.unwrap()["id"], "A3");
    assert!(files.state().seen.contains(&"A2".to_string()));
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn first_run_and_wrong_password() {
    let server = Arc::new(Mutex::new(Server::default()));
    let base = serve(server.clone()).await;
    let dir = std::env::temp_dir().join(format!("argus-mobile-test2-{}-{}", std::process::id(), now()));
    let files = Files::new(&dir);
    files.save_settings(&Settings { url: base.clone(), username: "u".into(), password: "nope".into(), ..Default::default() });
    server.lock().unwrap().alerts = vec![alert_doc("OLD", json!({}))];
    let sink = Arc::new(Collect(Mutex::default(), Mutex::default()));
    tokio::spawn(Notifier::new(Files::new(&dir), sink.clone()).run());

    until("auth failure", || files.status().state == "auth_failed").await;
    tokio::time::sleep(Duration::from_millis(2500)).await;
    assert_eq!(server.lock().unwrap().logins, 1, "a refused account is not tried again");

    // New settings: signs in, and the first run does not notify old alerts.
    files.save_settings(&Settings { url: base, username: "u".into(), password: "pw".into(), ..Default::default() });
    reload();
    until("second sign-in", || server.lock().unwrap().logins >= 2).await;
    // Through several reconnections (the fake feed closes at once), the old alert stays history.
    tokio::time::sleep(Duration::from_millis(2500)).await;
    assert!(server.lock().unwrap().logins >= 3);
    assert!(sink.0.lock().unwrap().is_empty());
    assert!(files.state().seen.contains(&"OLD".to_string()));
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn muted_does_not_sign_in() {
    let server = Arc::new(Mutex::new(Server::default()));
    let base = serve(server.clone()).await;
    let dir = std::env::temp_dir().join(format!("argus-mobile-test3-{}-{}", std::process::id(), now()));
    let files = Files::new(&dir);
    files.save_settings(&Settings { url: base, username: "u".into(), password: "pw".into(), muted: true });
    let sink = Arc::new(Collect(Mutex::default(), Mutex::default()));
    tokio::spawn(Notifier::new(Files::new(&dir), sink.clone()).run());
    until("muted", || files.status().state == "muted").await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(server.lock().unwrap().logins, 0);
    let _ = std::fs::remove_dir_all(&dir);
}

struct Reverse;

impl Vault for Reverse {
    fn seal(&self, secret: &str) -> Option<String> {
        Some(secret.chars().rev().collect())
    }
    fn open(&self, sealed: &str) -> Option<String> {
        Some(sealed.chars().rev().collect())
    }
}

#[test]
fn password_sealed_at_rest() {
    // The vault is process-wide: the other tests go through it too, transparently.
    set_vault(Box::new(Reverse));
    let dir = std::env::temp_dir().join(format!("argus-mobile-vault-{}-{}", std::process::id(), now()));
    let files = Files::new(&dir);
    let raw = |files: &Files| std::fs::read_to_string(files.dir().join("settings.json")).unwrap();

    files.save_settings(&Settings { url: "https://x".into(), username: "u".into(), password: "s3cret".into(), ..Default::default() });
    assert!(raw(&files).contains("sealed:v1:terc3s"), "{}", raw(&files));
    assert!(!raw(&files).contains("s3cret"));
    assert_eq!(files.settings().password, "s3cret");

    // A password written in clear before the vault is sealed when read.
    std::fs::write(files.dir().join("settings.json"), r#"{"url":"https://x","username":"u","password":"old"}"#).unwrap();
    assert_eq!(files.settings().password, "old");
    assert!(raw(&files).contains("sealed:v1:dlo"));
    let _ = std::fs::remove_dir_all(&dir);
}
