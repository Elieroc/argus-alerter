//! config.yaml (Astryx `Settings Panels`): one tab per area (LLM, Elasticsearch, scheduling, rules, notifications,
//! web API) with a form over its options, which rewrites only the lines of the keys it changes, and the raw YAML; both
//! validated by the daemon before they are saved. The LLM tab also switches the triage, and the
//! scheduling tab the detection, on and off at once.

use crate::api;
use crate::editor::Editor;
use crate::i18n::t;
use crate::pages::rule_edit::Diff;
use crate::ui::{Badge, Banner, Dialog, Icon, Spinner, Switch, err_toast, ok_toast, s};
use leptos::prelude::*;
use leptos::task::spawn_local;
use serde_json::{Value, json};

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Text,
    Secret,
    Number,
    Bool,
    Duration,
    List,
    Choice(&'static [&'static str]),
}

struct Field {
    key: &'static str,
    kind: Kind,
}

const fn fd(key: &'static str, kind: Kind) -> Field {
    Field { key, kind }
}

const SECTIONS: [(&str, &str, &[Field]); 9] = [
    ("cfg.llm", "cfg.llm_sub", &[fd("llm.provider", Kind::Choice(&["anthropic", "openai", "deepseek", "openai_compatible"])), fd("llm.model", Kind::Text), fd("llm.api_key", Kind::Secret), fd("llm.url", Kind::Text), fd("llm.max_tokens", Kind::Number), fd("llm.timeout", Kind::Duration), fd("llm.max_concurrent", Kind::Number), fd("llm.max_triages_per_hour", Kind::Number), fd("llm.max_result_chars", Kind::Number), fd("llm.price_input", Kind::Number), fd("llm.price_output", Kind::Number), fd("llm.proxy", Kind::Text), fd("llm.ca_certs", Kind::Text)]),
    ("cfg.llm_logs", "cfg.llm_logs_sub", &[fd("llm.tools.search_logs.indices", Kind::List), fd("llm.tools.search_logs.max_range_days", Kind::Number), fd("llm.tools.search_logs.max_hits", Kind::Number)]),
    ("cfg.llm_ti", "cfg.llm_ti_sub", &[fd("llm.tools.virustotal.api_key", Kind::Secret), fd("llm.tools.virustotal.rate_per_minute", Kind::Number), fd("llm.tools.abuseipdb.api_key", Kind::Secret), fd("llm.tools.shodan.api_key", Kind::Secret), fd("llm.tools.misp.url", Kind::Text), fd("llm.tools.misp.api_key", Kind::Secret), fd("llm.tools.misp.verify_ssl", Kind::Bool), fd("llm.tools.cache_ttl_hours", Kind::Number)]),
    ("cfg.es", "cfg.es_sub", &[fd("es_host", Kind::Text), fd("es_port", Kind::Number), fd("use_ssl", Kind::Bool), fd("verify_certs", Kind::Bool), fd("es_username", Kind::Text), fd("es_password", Kind::Secret), fd("es_api_key", Kind::Secret), fd("es_url_prefix", Kind::Text), fd("ca_certs", Kind::Text)]),
    ("cfg.wb", "cfg.wb_sub", &[fd("writeback_index", Kind::Text), fd("alert_time_limit", Kind::Duration), fd("old_query_limit", Kind::Duration)]),
    ("cfg.sched", "cfg.sched_sub", &[fd("run_every", Kind::Duration), fd("buffer_time", Kind::Duration), fd("max_threads", Kind::Number), fd("max_query_size", Kind::Number), fd("scroll_keepalive", Kind::Text), fd("use_pit", Kind::Bool)]),
    ("cfg.rules", "cfg.rules_sub", &[fd("rules_folder", Kind::Text), fd("scan_subdirectories", Kind::Bool), fd("sigma_folders", Kind::List), fd("skip_invalid", Kind::Bool), fd("disable_rules_on_error", Kind::Bool), fd("show_disabled_rules", Kind::Bool)]),
    ("cfg.notify", "cfg.notify_sub", &[fd("notify_email", Kind::List), fd("from_addr", Kind::Text), fd("smtp_host", Kind::Text), fd("notify_all_errors", Kind::Bool)]),
    ("cfg.web", "cfg.web_sub", &[fd("web_api_listen", Kind::Text), fd("web_api_history", Kind::Text)]),
];

/// The tabs of the form: `(id, label, icon, indexes in SECTIONS)`, then the YAML tab.
const TABS: [(&str, &str, &str, &[usize]); 6] = [
    ("llm", "cfg.llm", "sparkles", &[0, 1, 2]),
    ("es", "cfg.es", "database", &[3, 4]),
    ("run", "cfg.sched", "clock", &[5]),
    ("rules", "cfg.rules", "rules", &[6]),
    ("notify", "cfg.notify", "mail", &[7]),
    ("web", "cfg.web", "globe", &[8]),
];

/// Sets the top-level `key` of a YAML text to `value` (flow style), or removes it when `value` is `None`; the other
/// lines, comments included, stay as they are.
pub fn set_top_key(text: &str, key: &str, value: Option<&Value>) -> String {
    let lines: Vec<&str> = text.split('\n').collect();
    let starts = |l: &str| l.strip_prefix(key).is_some_and(|r| r.trim_start().starts_with(':'));
    let new_line = value.map(|v| format!("{key}: {}", serde_json::to_string(v).unwrap_or_default()));
    let Some(i) = lines.iter().position(|l| starts(l)) else {
        let mut out = text.trim_end_matches('\n').to_string();
        if let Some(l) = new_line {
            if !out.is_empty() {
                out.push('\n');
            }
            out.push_str(&l);
        }
        out.push('\n');
        return out;
    };
    // The block of the key: the lines after it that are indented, or list items, or blank before more of those.
    let mut end = i + 1;
    while end < lines.len() {
        let l = lines[end];
        let nested = l.starts_with(' ') || l.starts_with('\t') || l.starts_with("- ") || l == "-";
        let blank_inside = l.trim().is_empty() && lines[end + 1..].iter().find(|x| !x.trim().is_empty()).is_some_and(|x| x.starts_with(' ') || x.starts_with("- "));
        if nested || blank_inside {
            end += 1;
        } else {
            break;
        }
    }
    let mut out: Vec<String> = lines[..i].iter().map(|s| s.to_string()).collect();
    out.extend(new_line);
    out.extend(lines[end..].iter().map(|s| s.to_string()));
    out.join("\n")
}

/// Whether a YAML block holds nothing but blank lines and comments.
fn empty_block(t: &str) -> bool {
    t.lines().all(|l| l.trim().is_empty() || l.trim_start().starts_with('#'))
}

/// [`set_top_key`] for a nested key (`llm.tools.misp.url`): only the lines of that key change. A block left empty is
/// removed with its key.
pub fn set_path(text: &str, path: &[&str], value: Option<&Value>) -> String {
    let [key, rest @ ..] = path else { return text.to_string() };
    if rest.is_empty() {
        return set_top_key(text, key, value);
    }
    let lines: Vec<&str> = text.split('\n').collect();
    let after = |l: &str| l.strip_prefix(key).and_then(|r| r.trim_start().strip_prefix(':')).map(|r| r.trim().to_string());
    let found = lines.iter().enumerate().find_map(|(i, l)| after(l).map(|r| (i, r)));
    let (start, mut end, inline) = match found {
        Some((i, r)) => (i, i + 1, (!r.is_empty() && !r.starts_with('#')).then_some(r)),
        None if value.is_none() => return text.to_string(),
        None => (lines.len(), lines.len(), None),
    };
    while end < lines.len() && (lines[end].trim().is_empty() || lines[end].starts_with(' ')) {
        end += 1;
    }
    while end > start + 1 && lines[end - 1].trim().is_empty() {
        end -= 1;
    }
    let body = &lines[(start + 1).min(end)..end];
    let indent = body.iter().filter(|l| !l.trim().is_empty() && !l.trim_start().starts_with('#')).map(|l| l.len() - l.trim_start().len()).next().unwrap_or(2);
    // A block written on the key's line (`llm: {..}`) is rewritten one key per line.
    let sub = match &inline {
        Some(flow) => parse(flow).as_object().map(|o| o.iter().map(|(k, v)| format!("{k}: {v}")).collect::<Vec<_>>().join("\n")).unwrap_or_default(),
        None => body.iter().map(|l| l.get(indent..).unwrap_or_else(|| l.trim_start())).collect::<Vec<_>>().join("\n"),
    };
    let new = set_path(&sub, rest, value);
    let mut out: Vec<String> = lines[..start].iter().map(|s| s.to_string()).collect();
    if !empty_block(&new) {
        while out.len() == lines.len() && out.last().is_some_and(|l| l.is_empty()) {
            out.pop();
        }
        out.push(if inline.is_some() || start == lines.len() { format!("{key}:") } else { lines[start].to_string() });
        let pad = " ".repeat(indent);
        out.extend(new.trim_end_matches('\n').split('\n').map(|l| if l.is_empty() { String::new() } else { format!("{pad}{l}") }));
    }
    out.extend(lines[end..].iter().map(|s| s.to_string()));
    let mut out = out.join("\n").trim_end_matches('\n').to_string();
    out.push('\n');
    out
}

fn parse(text: &str) -> Value {
    serde_yaml_ng::from_str::<Value>(text).unwrap_or(Value::Null)
}

/// `{minutes: 5}` as (5, "minutes").
fn duration_parts(v: &Value) -> (String, String) {
    match v.as_object().and_then(|o| o.iter().next()) {
        Some((u, n)) => (n.to_string(), u.clone()),
        None => (String::new(), "minutes".into()),
    }
}

#[component]
fn FieldRow(field: &'static Field, text: RwSignal<String>) -> impl IntoView {
    let current = Memo::new(move |_| field.key.split('.').fold(parse(&text.get()), |v, k| v[k].clone()));
    let set = move |v: Option<Value>| text.update(|t| *t = set_path(t, &field.key.split('.').collect::<Vec<_>>(), v.as_ref()));
    let input = match field.kind {
        Kind::Bool => view! {
            <select class="select" prop:value=move || match current.get() { Value::Bool(true) => "true", Value::Bool(false) => "false", _ => "" }
                on:change=move |e| set(match event_target_value(&e).as_str() { "true" => Some(json!(true)), "false" => Some(json!(false)), _ => None })>
                <option value="">{move || t("cfg.default")}</option>
                <option value="true">"true"</option>
                <option value="false">"false"</option>
            </select>
        }.into_any(),
        Kind::Duration => view! {
            <div class="hstack gap-2">
                <input class="input fill" type="number" min="0" prop:value=move || duration_parts(&current.get()).0
                    on:change=move |e| {
                        let n = event_target_value(&e);
                        let unit = duration_parts(&current.get_untracked()).1;
                        set(n.parse::<f64>().ok().map(|n| json!({unit: if n.fract() == 0.0 { json!(n as i64) } else { json!(n) }})));
                    }/>
                <select class="select" prop:value=move || duration_parts(&current.get()).1
                    on:change=move |e| {
                        let unit = event_target_value(&e);
                        let n = duration_parts(&current.get_untracked()).0;
                        if let Ok(n) = n.parse::<f64>() { set(Some(json!({unit: if n.fract() == 0.0 { json!(n as i64) } else { json!(n) }}))); }
                    }>
                    {["seconds", "minutes", "hours", "days", "weeks"].into_iter().map(|u| view! { <option value=u>{u}</option> }).collect_view()}
                </select>
            </div>
        }.into_any(),
        Kind::List => view! {
            <input class="input" placeholder="a, b" prop:value=move || match current.get() {
                    Value::Array(a) => a.iter().map(|x| x.as_str().map(String::from).unwrap_or_else(|| x.to_string())).collect::<Vec<_>>().join(", "),
                    Value::Null => String::new(),
                    v => v.as_str().map(String::from).unwrap_or_else(|| v.to_string()),
                }
                on:change=move |e| {
                    let items: Vec<String> = event_target_value(&e).split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect();
                    set((!items.is_empty()).then(|| json!(items)));
                }/>
        }.into_any(),
        Kind::Choice(options) => view! {
            <select class="select" prop:value=move || current.get().as_str().unwrap_or_default().to_string()
                on:change=move |e| set(Some(event_target_value(&e)).filter(|v| !v.is_empty()).map(Value::from))>
                <option value="">{move || t("cfg.default")}</option>
                {options.iter().map(|o| view! { <option value=*o selected=current.get_untracked() == *o>{*o}</option> }).collect_view()}
            </select>
        }.into_any(),
        kind => view! {
            <input class="input" step="any" type=match kind { Kind::Secret => "password", Kind::Number => "number", _ => "text" } autocomplete="off"
                prop:value=move || match current.get() { Value::Null => String::new(), Value::String(s) => s, v => v.to_string() }
                on:change=move |e| {
                    let v = event_target_value(&e);
                    set(if v.is_empty() { None } else if kind == Kind::Number { v.parse::<f64>().ok().map(|n| if n.fract() == 0.0 { json!(n as i64) } else { json!(n) }) } else { Some(json!(v)) });
                }/>
        }.into_any(),
    };
    view! {
        <label class="field">
            <span class="hstack gap-2"><span class="label mono">{field.key}</span>{move || current.get().is_null().then(|| view! { <span class="supporting secondary">{t("cfg.unset")}</span> })}</span>
            {input}
            <span class="hint">{move || t(&format!("cfgh.{}", field.key))}</span>
        </label>
    }
}

/// One tiny request to the provider, with the `llm:` block as it is in the form, saved or not.
#[component]
fn LlmTest(text: RwSignal<String>) -> impl IntoView {
    let busy = RwSignal::new(false);
    let result: RwSignal<Option<Value>> = RwSignal::new(None);
    let test = move |_| {
        busy.set(true);
        result.set(None);
        spawn_local(async move {
            let r = api::post("/llm/test", &json!({"content": text.get_untracked()})).await;
            result.set(Some(r.unwrap_or_else(|e| json!({"ok": false, "error": e}))));
            busy.set(false);
        });
    };
    view! {
        <div class="card-body vstack gap-3">
            <div class="hstack gap-3 wrap">
                <button class="btn outline sm" disabled=move || busy.get() on:click=test><Icon name="play" size=16/>{move || t("cfg.llm_test")}</button>
                {move || busy.get().then(|| view! { <Spinner/> })}
                {move || result.get().filter(|r| r["ok"] == Value::Bool(true)).map(|r| view! { <Badge label=format!("{} · {} · {} ms", t("cfg.llm_ok"), s(&r, "model"), r["ms"]) variant="success".to_string()/> })}
            </div>
            {move || result.get().filter(|r| r["ok"] != Value::Bool(true)).map(|r| view! { <Banner variant="error" text=s(&r, "error")/> })}
        </div>
    }
}

/// The LLM triage on or off, at once: `llm.enabled` written to config.yaml (only that line), which the daemon applies
/// without a restart.
#[component]
fn LlmSwitch(text: RwSignal<String>, saved: RwSignal<String>) -> impl IntoView {
    let info = api::load(|| Some("/llm".into()));
    let on = RwSignal::new(None::<bool>);
    Effect::new(move |_| {
        if let Some(i) = info.ok() {
            on.set(i["enabled"].as_bool());
        }
    });
    let configured = move || parse(&saved.get())["llm"].is_object();
    let busy = RwSignal::new(false);
    let toggle = move |want: bool| {
        if on.get_untracked().is_none_or(|cur| cur == want) {
            return;
        }
        let value = (!want).then(|| json!(false));
        let content = set_path(&saved.get_untracked(), &["llm", "enabled"], value.as_ref());
        busy.set(true);
        spawn_local(async move {
            match api::send("PUT", "/config", &json!({"content": content})).await {
                Ok(r) => {
                    saved.set(content);
                    text.update(|t| *t = set_path(t, &["llm", "enabled"], value.as_ref()));
                    on.set(Some(r["llm_enabled"].as_bool().unwrap_or(want)));
                    ok_toast(t(if want { "cfg.llm_on_done" } else { "cfg.llm_off_done" }));
                }
                Err(e) => err_toast(e),
            }
            busy.set(false);
        });
    };
    view! {
        <section class="card">
            <div class="card-body hstack gap-4 llm-switch">
                <span class="llm-switch-icon" class:off=move || on.get() == Some(false)><Icon name="sparkles" size=22/></span>
                <div class="vstack fill" style="min-width: 0">
                    <span class="h4">{move || t("cfg.llm_switch")}</span>
                    <span class="supporting secondary">{move || match (configured(), on.get()) {
                        (false, _) => t("cfg.llm_switch_none"),
                        (_, Some(false)) => t("cfg.llm_switch_off"),
                        _ => t("cfg.llm_switch_on"),
                    }}</span>
                </div>
                {move || busy.get().then(|| view! { <Spinner/> })}
                <Switch checked=Signal::derive(move || on.get() == Some(true)) on_change=toggle label=t("cfg.llm_switch").to_string()
                    disabled=Signal::derive(move || busy.get() || on.get().is_none() || !configured())/>
            </div>
        </section>
    }
}

/// Detection on or off, at once: `detection_enabled` written to config.yaml (only that line), which the daemon
/// applies without a restart.
#[component]
fn DetectionSwitch(text: RwSignal<String>, saved: RwSignal<String>) -> impl IntoView {
    let info = api::load(|| Some("/health".into()));
    let on = RwSignal::new(None::<bool>);
    Effect::new(move |_| {
        if let Some(i) = info.ok() {
            on.set(i["detection"].as_bool());
        }
    });
    let busy = RwSignal::new(false);
    let toggle = move |want: bool| {
        if on.get_untracked().is_none_or(|cur| cur == want) {
            return;
        }
        let value = (!want).then(|| json!(false));
        let content = set_top_key(&saved.get_untracked(), "detection_enabled", value.as_ref());
        busy.set(true);
        spawn_local(async move {
            match api::send("PUT", "/config", &json!({"content": content})).await {
                Ok(r) => {
                    saved.set(content);
                    text.update(|t| *t = set_top_key(t, "detection_enabled", value.as_ref()));
                    on.set(Some(r["detection"].as_bool().unwrap_or(want)));
                    ok_toast(t(if want { "cfg.detect_on_done" } else { "cfg.detect_off_done" }));
                }
                Err(e) => err_toast(e),
            }
            busy.set(false);
        });
    };
    view! {
        <section class="card">
            <div class="card-body hstack gap-4 llm-switch">
                <span class="llm-switch-icon" class:off=move || on.get() == Some(false)><Icon name="play" size=22/></span>
                <div class="vstack fill" style="min-width: 0">
                    <span class="h4">{move || t("cfg.detect_switch")}</span>
                    <span class="supporting secondary">{move || if on.get() == Some(false) { t("cfg.detect_switch_off") } else { t("cfg.detect_switch_on") }}</span>
                </div>
                {move || busy.get().then(|| view! { <Spinner/> })}
                <Switch checked=Signal::derive(move || on.get() == Some(true)) on_change=toggle label=t("cfg.detect_switch").to_string()
                    disabled=Signal::derive(move || busy.get() || on.get().is_none())/>
            </div>
        </section>
    }
}

#[component]
pub fn ConfigPage() -> impl IntoView {
    let text = RwSignal::new(String::new());
    let saved = RwSignal::new(String::new());
    let path = RwSignal::new(String::new());
    let tab = RwSignal::new("llm".to_string());
    let check: RwSignal<Option<Value>> = RwSignal::new(None);
    let error = RwSignal::new(None::<String>);
    let restart = RwSignal::new(false);
    let confirm = RwSignal::new(false);
    let busy = RwSignal::new(false);
    spawn_local(async move {
        match api::get("/config").await {
            Ok(v) => {
                text.set(s(&v, "content"));
                saved.set(s(&v, "content"));
                path.set(s(&v, "path"));
            }
            Err(e) => error.set(Some(e)),
        }
    });
    Effect::new(move |_| {
        let c = text.get();
        if c.is_empty() || c == saved.get_untracked() {
            check.set(None);
            return;
        }
        set_timeout(move || {
            if text.get_untracked() != c { return; }
            spawn_local(async move {
                let r = api::post("/config/validate", &json!({"content": c})).await;
                check.set(Some(r.unwrap_or_else(|e| json!({"ok": false, "error": e}))));
            });
        }, std::time::Duration::from_millis(600));
    });
    let dirty = move || text.get() != saved.get();
    let valid = move || check.get().is_some_and(|c| c["ok"] == Value::Bool(true));
    let save = move || {
        busy.set(true);
        spawn_local(async move {
            match api::send("PUT", "/config", &json!({"content": text.get_untracked()})).await {
                Ok(r) => {
                    saved.set(text.get_untracked());
                    restart.set(r["restart_required"] != Value::Bool(false));
                    confirm.set(false);
                    check.set(None);
                    ok_toast(t("cfg.saved"));
                }
                Err(e) => err_toast(e),
            }
            busy.set(false);
        });
    };
    view! {
        <div class="page">
            {move || error.get().map(|e| view! { <Banner variant="error" text=e/> })}
            {move || restart.get().then(|| view! { <Banner variant="warning" text=t("cfg.restart").to_string()/> })}
            <div class="hstack gap-3 wrap">
                <span class="supporting secondary mono fill">{move || path.get()}</span>
                {move || match check.get() {
                    Some(c) if c["ok"] == Value::Bool(true) => view! { <Badge label=format!("{} · {}", t("edit.valid"), c["changed"].as_array().map(|a| a.len()).unwrap_or(0)) variant="success".to_string()/> }.into_any(),
                    Some(_) => view! { <Badge label=t("edit.invalid").to_string() variant="error".to_string()/> }.into_any(),
                    None if dirty() => view! { <Spinner/> }.into_any(),
                    None => view! { <span></span> }.into_any(),
                }}
                <button class="btn ghost" disabled=move || !dirty() on:click=move |_| text.set(saved.get_untracked())>{move || t("cfg.reset")}</button>
                <button class="btn primary" disabled=move || !dirty() || !valid() on:click=move |_| confirm.set(true)><Icon name="check" size=16/>{move || t("save")}</button>
            </div>
            {move || check.get().filter(|c| c["ok"] != Value::Bool(true)).map(|c| view! { <Banner variant="error" text=s(&c, "error")/> })}
            {move || check.get().filter(|c| c["ok"] == Value::Bool(true)).and_then(|c| c["changed"].as_array().cloned()).filter(|a| !a.is_empty()).map(|a| view! {
                <div class="hstack gap-1 wrap supporting"><span class="secondary">{t("cfg.changed")}</span>{a.into_iter().map(|k| view! { <span class="token mono">{k.as_str().unwrap_or_default().to_string()}</span> }).collect_view()}</div>
            })}
            <div class="tabs cfg-tabs" role="tablist">
                {TABS.iter().map(|(id, label, icon, idx)| {
                    // A dot on a tab whose keys differ from the saved file.
                    let changed = move || {
                        let (a, b) = (parse(&text.get()), parse(&saved.get()));
                        idx.iter().flat_map(|i| SECTIONS[*i].2.iter()).any(|f| {
                            let get = |v: &Value| f.key.split('.').fold(v.clone(), |v, k| v[k].clone());
                            get(&a) != get(&b)
                        })
                    };
                    view! {
                        <button role="tab" aria-selected=move || (tab.get() == *id).to_string() on:click=move |_| tab.set(id.to_string())>
                            <Icon name=icon size=16/>{move || t(label)}{move || changed().then(|| view! { <span class="tab-dot"></span> })}
                        </button>
                    }
                }).collect_view()}
                <button role="tab" aria-selected=move || (tab.get() == "yaml").to_string() on:click=move |_| tab.set("yaml".into())><Icon name="code" size=16/>"YAML"</button>
            </div>
            <Show when=move || text.get().is_empty() && error.get().is_none()><div class="empty"><Spinner/></div></Show>
            {TABS.iter().map(|(id, _, _, idx)| view! {
                <Show when=move || tab.get() == *id && !text.get().is_empty()>
                    <div class="vstack gap-4">
                        {(*id == "llm").then(|| view! { <LlmSwitch text=text saved=saved/> })}
                        {(*id == "run").then(|| view! { <DetectionSwitch text=text saved=saved/> })}
                        {idx.iter().map(|i| {
                            let (title, sub, fields) = &SECTIONS[*i];
                            view! {
                                <section class="card">
                                    <div class="card-head"><div class="vstack"><h2 class="h4">{move || t(title)}</h2><span class="supporting secondary">{move || t(sub)}</span></div></div>
                                    <div class="card-body grid grid-3">{fields.iter().map(|f| view! { <FieldRow field=f text=text/> }).collect_view()}</div>
                                    {(*title == "cfg.llm").then(|| view! { <LlmTest text=text/> })}
                                </section>
                            }
                        }).collect_view()}
                        <Banner variant="info" text=t("cfg.other").to_string()/>
                    </div>
                </Show>
            }).collect_view()}
            <Show when=move || tab.get() == "yaml" && !text.get().is_empty()>
                <Editor value=text label="config.yaml".to_string() min_lines=30/>
            </Show>
        </div>
        <Dialog title=Signal::derive(|| t("cfg.confirm").to_string()) open=confirm wide=true
            footer=move || view! {
                <button class="btn ghost" on:click=move |_| confirm.set(false)>{t("cancel")}</button>
                <button class="btn primary" disabled=move || busy.get() on:click=move |_| save()><Icon name="check" size=16/>{t("save")}</button>
            }>
            <Banner variant="warning" text=t("cfg.confirm_text").to_string()/>
            <Diff old=saved new=text/>
        </Dialog>
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rewrites_one_key_and_keeps_the_rest() {
        let t = "# es\nes_host: a\nrun_every:\n  minutes: 1\n\nbuffer_time:\n  minutes: 15\nlist:\n- x\n- y\n";
        assert_eq!(set_top_key(t, "es_host", Some(&json!("b"))), "# es\nes_host: \"b\"\nrun_every:\n  minutes: 1\n\nbuffer_time:\n  minutes: 15\nlist:\n- x\n- y\n");
        assert_eq!(set_top_key(t, "run_every", Some(&json!({"minutes": 5}))), "# es\nes_host: a\nrun_every: {\"minutes\":5}\n\nbuffer_time:\n  minutes: 15\nlist:\n- x\n- y\n");
        assert_eq!(set_top_key(t, "list", None), "# es\nes_host: a\nrun_every:\n  minutes: 1\n\nbuffer_time:\n  minutes: 15\n");
        assert_eq!(set_top_key("a: 1\n", "b", Some(&json!(true))), "a: 1\nb: true\n");
        // A key that only starts like another one is left alone.
        assert_eq!(set_top_key("es_hosts: x\n", "es_host", Some(&json!("y"))), "es_hosts: x\nes_host: \"y\"\n");
    }

    #[test]
    fn rewrites_nested_keys() {
        let t = "a: 1\nllm:\n  # key\n  model: m\n  tools:\n    misp: {url: u}\nb: 2\n";
        assert_eq!(set_path(t, &["llm", "model"], Some(&json!("n"))), "a: 1\nllm:\n  # key\n  model: \"n\"\n  tools:\n    misp: {url: u}\nb: 2\n");
        assert_eq!(set_path(t, &["llm", "tools", "misp", "url"], None), "a: 1\nllm:\n  # key\n  model: m\nb: 2\n");
        assert_eq!(set_path("a: 1\n", &["llm", "tools", "shodan", "api_key"], Some(&json!("k"))), "a: 1\nllm:\n  tools:\n    shodan:\n      api_key: \"k\"\n");
        assert_eq!(set_path("a: 1\n", &["llm", "model"], None), "a: 1\n");
        assert_eq!(set_path("llm: {model: m}\n", &["llm", "url"], Some(&json!("u"))), "llm:\n  model: \"m\"\n  url: \"u\"\n");
    }
}
