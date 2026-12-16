//! Form view of a rule: the same YAML as the code editor, edited field by field. The options of the rule type come
//! from the daemon's catalogue (`GET /rule-types/{type}`) with their value type (string, integer, number, boolean,
//! timedelta, list, object), so each gets its own control and its value is checked as it is typed. Options the form
//! does not know stay editable as YAML under "Other options". Every change rewrites the YAML text, which stays the
//! one source of truth (the form loses YAML comments).

use crate::api::{self, enc};
use crate::corr_tree;
use crate::i18n::t;
use crate::ui::{Banner, Icon, err_toast};
use leptos::prelude::*;
use leptos::task::spawn_local;
use serde_json::Value as J;
use serde_yaml_ng::{Mapping, Value as Y};

pub const ALERTERS: [&str; 44] = [
    "alerta", "alertmanager", "chatwork", "command", "datadog", "debug", "dingtalk", "discord", "email", "exotel", "flashduty", "gelf", "gitter", "googlechat", "hivealerter", "indexer", "iris", "jira", "lark", "line", "matrixhookshot", "mattermost", "ms_power_automate", "opsgenie", "pagerduty", "pagertree", "post", "post2", "rocketchat", "servicenow", "ses", "slack", "smseagle", "sns", "sqs", "stomp", "telegram", "tencent_sms", "twilio", "victorops", "webex_webhook", "workwechat", "yzj", "zabbix",
];
const UNITS: [&str; 5] = ["seconds", "minutes", "hours", "days", "weeks"];
const UNIT_SECS: [f64; 5] = [1.0, 60.0, 3600.0, 86400.0, 604800.0];

/// Options of every rule type, in the order shown: (key, value type, section).
const COMMON: [(&str, &str, &str); 14] = [
    ("name", "string", "general"),
    ("description", "text", "general"),
    ("index", "string", "general"),
    ("priority", "integer", "general"),
    ("is_enabled", "boolean", "general"),
    ("run_every", "timedelta", "schedule"),
    ("realert", "timedelta", "schedule"),
    ("buffer_time", "timedelta", "schedule"),
    ("timestamp_field", "string", "schedule"),
    ("query_key", "string|list", "schedule"),
    ("alert_subject", "string", "alert"),
    ("alert_text", "text", "alert"),
    ("alert_text_type", "string", "alert"),
    ("include", "list", "alert"),
];
const SPECIAL: [&str; 4] = ["type", "filter", "alert", "exceptions"];

pub fn parse(text: &str) -> Option<Y> {
    match serde_yaml_ng::from_str::<Y>(text) {
        Ok(Y::Mapping(m)) => Some(Y::Mapping(m)),
        Ok(Y::Null) => Some(Y::Mapping(Mapping::new())),
        _ => None,
    }
}

fn get(doc: &Y, path: &[String]) -> Y {
    path.iter().fold(doc, |v, k| v.get(k.as_str()).unwrap_or(&Y::Null)).clone()
}

/// Sets (or with `None` removes) the value at `path` and rewrites the text.
fn write(content: RwSignal<String>, path: &[String], value: Option<Y>) {
    let Some(mut doc) = parse(&content.get_untracked()) else { return };
    let mut cur = &mut doc;
    for k in &path[..path.len() - 1] {
        if !cur.is_mapping() {
            *cur = Y::Mapping(Mapping::new());
        }
        let m = cur.as_mapping_mut().expect("mapping");
        cur = m.entry(Y::String(k.clone())).or_insert(Y::Mapping(Mapping::new()));
    }
    if !cur.is_mapping() {
        *cur = Y::Mapping(Mapping::new());
    }
    let m = cur.as_mapping_mut().expect("mapping");
    let last = path.last().expect("non-empty path").as_str();
    match value {
        Some(v) => match m.get_mut(last) {
            Some(slot) => *slot = v,
            None => drop(m.insert(Y::String(last.into()), v)),
        },
        None => drop(m.shift_remove(last)),
    }
    content.set(serde_yaml_ng::to_string(&doc).unwrap_or_default());
}

pub fn show(v: &Y) -> String {
    match v {
        Y::Null => String::new(),
        Y::String(s) => s.clone(),
        Y::Bool(b) => b.to_string(),
        Y::Number(n) => n.to_string(),
        other => serde_yaml_ng::to_string(other).unwrap_or_default().trim_end().to_string(),
    }
}

fn number(f: f64) -> Y {
    if f.fract() == 0.0 && f.abs() < 9e15 { Y::Number((f as i64).into()) } else { Y::Number(f.into()) }
}

/// A timedelta as (amount, unit): its only unit, or the total in the largest unit that divides it.
fn timedelta(v: &Y) -> Option<(f64, &'static str)> {
    let m = v.as_mapping()?;
    let entries: Vec<(usize, f64)> = m.iter().filter_map(|(k, v)| Some((UNITS.iter().position(|u| Some(*u) == k.as_str())?, v.as_f64()?))).collect();
    if let [(i, n)] = entries[..] {
        return Some((n, UNITS[i]));
    }
    let secs: f64 = entries.iter().map(|(i, n)| UNIT_SECS[*i] * n).sum();
    let i = (0..5).rev().find(|i| (secs / UNIT_SECS[*i]).fract() == 0.0).unwrap_or(0);
    (!entries.is_empty()).then(|| (secs / UNIT_SECS[i], UNITS[i]))
}

pub fn timedelta_text(v: &Y) -> String {
    timedelta(v).map(|(n, u)| format!("{n} {}", t(&format!("unit.{u}")))).unwrap_or_default()
}

/// One value per line; a whole number becomes a number.
fn lines_to_list(text: &str) -> Vec<Y> {
    text.lines().map(str::trim).filter(|l| !l.is_empty()).map(|l| l.parse::<i64>().map(|n| Y::Number(n.into())).unwrap_or_else(|_| Y::String(l.into()))).collect()
}

/// A field of the catalogue: name, value type, description, allowed values, default, required.
#[derive(Clone)]
struct Opt {
    name: String,
    kind: String,
    desc: String,
    choices: Vec<String>,
    default: Option<String>,
    required: bool,
}

fn opts(cat: &J) -> Vec<Opt> {
    let mut out = Vec::new();
    for (list, required) in [("required", true), ("optional", false)] {
        for f in cat[list].as_array().into_iter().flatten() {
            let s = |k: &str| f[k].as_str().unwrap_or_default().to_string();
            out.push(Opt {
                name: s("name"),
                kind: s("type"),
                desc: s("description") + &f["required_if"].as_str().map(|c| format!(" (required if {c})")).unwrap_or_default(),
                choices: f["enum"].as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_default(),
                default: (!f["default"].is_null()).then(|| f["default"].to_string().trim_matches('"').to_string()),
                required: required && f.get("required_if").is_none(),
            });
        }
    }
    out
}

fn common(key: &str, kind: &str) -> Opt {
    Opt {
        name: key.into(),
        kind: kind.into(),
        desc: t(&format!("form.d.{key}")).to_string(),
        choices: if key == "alert_text_type" { ["alert_text_only", "alert_text_jinja", "exclude_fields", "aggregation_summary_only"].map(String::from).to_vec() } else { vec![] },
        default: None,
        required: key == "name",
    }
}

#[component]
pub fn RuleForm(content: RwSignal<String>, #[prop(into)] doc: Signal<Option<Y>>) -> impl IntoView {
    let ty = Memo::new(move |_| doc.get().and_then(|d| d["type"].as_str().map(String::from)).unwrap_or_default());
    let types: RwSignal<Vec<String>> = RwSignal::new(vec![]);
    let catalog: RwSignal<Option<J>> = RwSignal::new(None);
    spawn_local(async move {
        if let Ok(v) = api::get("/rule-types").await {
            types.set(v.as_array().into_iter().flatten().filter_map(|x| x["type"].as_str().map(String::from)).collect());
        }
    });
    Effect::new(move |_| {
        let ty = ty.get();
        catalog.set(None);
        if ty.is_empty() {
            return;
        }
        spawn_local(async move {
            let c = api::get(&format!("/rule-types/{}", enc(&ty))).await.ok();
            if ty == ty_untracked(doc) {
                catalog.try_set(c);
            }
        });
    });
    let comments = move || content.with(|c| c.lines().any(|l| l.trim_start().starts_with('#') || l.contains(" #")));
    let type_opts = Memo::new(move |_| catalog.get().map(|c| opts(&c)).unwrap_or_default().into_iter().map(|o| o.name).collect::<Vec<_>>());
    let section = move |sec: &'static str| {
        COMMON
            .iter()
            .filter(move |(_, _, s)| *s == sec)
            .map(move |(k, kind, _)| {
                let k = *k;
                // An option the type documents itself is shown with the type's options.
                view! { <Show when=move || !type_opts.get().iter().any(|o| o == k)><Field content=content doc=doc path=vec![k.to_string()] opt=common(k, kind)/></Show> }
            })
            .collect_view()
    };
    let parsed = Memo::new(move |_| doc.with(Option::is_some));
    move || {
        if !parsed.get() {
            return view! { <Banner variant="error" text=t("form.yaml_invalid").to_string()/> }.into_any();
        }
        view! {
            <div class="rule-form">
                <Show when=comments><Banner variant="info" text=t("form.comments").to_string()/></Show>
                <section class="form-section">
                    {head("file", "form.general", "form.general_sub")}
                    <div class="form-grid">
                        <label class="field">
                            <span class="label hstack gap-1"><span class="mono">"type"</span><span class="t-error">"*"</span></span>
                            <select class="select" on:change=move |e| write(content, &["type".into()], Some(Y::String(event_target_value(&e))))>
                                {move || {
                                    let cur = ty.get();
                                    let mut all = types.get();
                                    if !all.contains(&cur) {
                                        all.insert(0, cur.clone());
                                    }
                                    all.into_iter().map(|x| { let sel = x == cur; view! { <option value=x.clone() selected=sel>{x.clone()}</option> } }).collect_view()
                                }}
                            </select>
                            <span class="hint">{move || catalog.get().map(|c| c["summary"].as_str().unwrap_or_default().to_string())}</span>
                        </label>
                        {section("general")}
                    </div>
                </section>
                <section class="form-section">
                    {head("search", "form.query", "form.query_sub")}
                    <FilterInput content=content doc=doc path=vec!["filter".into()]/>
                </section>
                <section class="form-section">
                    <header class="form-head">
                        <span class="form-icon"><Icon name="layers" size=16/></span>
                        <div class="vstack fill">
                            <span class="form-title hstack gap-2">
                                <span class="token mono">{move || ty.get()}</span>{move || t("form.type_opts")}
                                {move || catalog.get().map(|c| view! { <a class="link supporting" href=c["doc"].as_str().unwrap_or_default().to_string() target="_blank" rel="noopener"><Icon name="external" size=14/></a> })}
                            </span>
                            <span class="hint">{move || t("form.type_sub")}</span>
                        </div>
                    </header>
                    {move || match catalog.get() {
                        None => view! { <span class="supporting secondary">{t("form.no_catalog")}</span> }.into_any(),
                        Some(c) => {
                            let o = opts(&c);
                            if o.is_empty() {
                                return view! { <span class="supporting secondary">{t("form.no_type_opts")}</span> }.into_any();
                            }
                            let one_of = c["one_of"].as_array().cloned().unwrap_or_default();
                            view! {
                                {(!one_of.is_empty()).then(|| view! {
                                    <span class="hint">{format!("{} {}", t("form.one_of"), one_of.iter().map(|g| g.as_array().map(|a| a.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>().join(" / ")).unwrap_or_default()).collect::<Vec<_>>().join(" ; "))}</span>
                                })}
                                <div class="form-grid">
                                    {o.into_iter().map(|o| {
                                        if o.name == "correlation_leaves" {
                                            view! { <div class="span-all"><LeavesEditor content=content doc=doc/></div> }.into_any()
                                        } else {
                                            view! { <Field content=content doc=doc path=vec![o.name.clone()] opt=o/> }.into_any()
                                        }
                                    }).collect_view()}
                                </div>
                            }.into_any()
                        }
                    }}
                </section>
                <ExceptionsEditor content=content doc=doc/>
                <section class="form-section">
                    {head("clock", "form.schedule", "form.schedule_sub")}
                    <div class="form-grid">{section("schedule")}</div>
                </section>
                <section class="form-section">
                    {head("bell", "form.alerting", "form.alerting_sub")}
                    <div class="form-grid">
                        <AlertInput content=content doc=doc/>
                        {section("alert")}
                    </div>
                </section>
                <section class="form-section">
                    {head("code", "form.other", "form.other_hint")}
                    <OtherInput content=content doc=doc known=type_opts/>
                </section>
            </div>
        }
        .into_any()
    }
}

fn ty_untracked(doc: Signal<Option<Y>>) -> String {
    doc.get_untracked().and_then(|d| d["type"].as_str().map(String::from)).unwrap_or_default()
}

fn is_mono(key: &str) -> bool {
    key.ends_with("key") || key.ends_with("field") || key.ends_with("_fields") || key == "index" || key.starts_with("metric_agg") || key == "include"
}

/// Label, control and help of one option.
#[component]
fn Field(content: RwSignal<String>, #[prop(into)] doc: Signal<Option<Y>>, path: Vec<String>, opt: Opt) -> impl IntoView {
    let path = StoredValue::new(path);
    let cur = move || doc.get().map(|d| get(&d, &path.get_value())).unwrap_or(Y::Null);
    let error = RwSignal::new(None::<&'static str>);
    let set = move |v: Option<Y>| write(content, &path.get_value(), v);
    let key = opt.name.clone();
    let mono = is_mono(&key);
    let wide = matches!(opt.kind.as_str(), "text" | "object" | "string|object" | "list") || opt.desc.len() > 140 || key == "alert_subject";
    let kind = if !matches!(opt.kind.as_str(), "string" | "text" | "integer" | "number" | "boolean" | "timedelta" | "list" | "string|list") { "yaml".to_string() } else { opt.kind.clone() };
    let placeholder = opt.default.clone().map(|d| format!("{} {d}", t("form.default"))).unwrap_or_default();
    let control = match kind.as_str() {
        "string" if !opt.choices.is_empty() => {
            let choices = opt.choices.clone();
            view! {
                <select class="select" on:change=move |e| { let v = event_target_value(&e); set((!v.is_empty()).then_some(Y::String(v))) }>
                    <option value="" selected=move || cur().is_null()>{format!("— {placeholder}")}</option>
                    {choices.into_iter().map(|c| { let (c2, v) = (c.clone(), c.clone()); view! { <option value=v selected=move || show(&cur()) == c2>{c}</option> } }).collect_view()}
                </select>
            }
            .into_any()
        }
        "string" => view! {
            <input class="input" class:mono=mono placeholder=placeholder prop:value=move || show(&cur())
                on:input=move |e| { let v = event_target_value(&e); set((!v.is_empty()).then_some(Y::String(v))) }/>
        }
        .into_any(),
        "text" => view! {
            <textarea class="textarea" rows="3" prop:value=move || show(&cur())
                on:input=move |e| { let v = event_target_value(&e); set((!v.is_empty()).then_some(Y::String(v))) }></textarea>
        }
        .into_any(),
        "integer" | "number" => {
            let int = kind == "integer";
            view! {
                <input class="input num" inputmode=if int { "numeric" } else { "decimal" } placeholder=placeholder class:is-invalid=move || error.get().is_some()
                    prop:value=move || show(&cur())
                    on:input=move |e| {
                        let v = event_target_value(&e);
                        let v = v.trim();
                        if v.is_empty() {
                            error.set(None);
                            return set(None);
                        }
                        let parsed = if int { v.parse::<i64>().ok().map(|n| Y::Number(n.into())) } else { v.parse::<f64>().ok().filter(|f| f.is_finite()).map(number) };
                        match parsed {
                            Some(n) => { error.set(None); set(Some(n)) }
                            None => error.set(Some(if int { "form.want_int" } else { "form.want_num" })),
                        }
                    }/>
            }
            .into_any()
        }
        "boolean" => view! {
            <select class="select" on:change=move |e| { let v = event_target_value(&e); set(match v.as_str() { "true" => Some(Y::Bool(true)), "false" => Some(Y::Bool(false)), _ => None }) }>
                <option value="" selected=move || !matches!(cur(), Y::Bool(_))>{format!("— {placeholder}")}</option>
                <option value="true" selected=move || cur() == Y::Bool(true)>"true"</option>
                <option value="false" selected=move || cur() == Y::Bool(false)>"false"</option>
            </select>
        }
        .into_any(),
        "timedelta" => {
            let unit = RwSignal::new(timedelta(&doc.get_untracked().map(|d| get(&d, &path.get_value())).unwrap_or(Y::Null)).map(|x| x.1).unwrap_or("minutes"));
            let amount = move || timedelta(&cur()).map(|x| x.0);
            let put = move |n: f64, u: &str| {
                let mut m = Mapping::new();
                m.insert(Y::String(u.into()), number(n));
                set(Some(Y::Mapping(m)))
            };
            view! {
                <div class="hstack gap-2">
                    <input class="input num fill" inputmode="decimal" placeholder=placeholder class:is-invalid=move || error.get().is_some()
                        prop:value=move || amount().map(|n| n.to_string()).unwrap_or_default()
                        on:input=move |e| {
                            let v = event_target_value(&e);
                            if v.trim().is_empty() {
                                error.set(None);
                                return set(None);
                            }
                            match v.trim().parse::<f64>() {
                                Ok(n) if n >= 0.0 && n.is_finite() => { error.set(None); put(n, unit.get_untracked()) }
                                _ => error.set(Some("form.want_dur")),
                            }
                        }/>
                    <select class="select" on:change=move |e| {
                        let u = event_target_value(&e);
                        let u = UNITS.iter().find(|x| **x == u).copied().unwrap_or("minutes");
                        unit.set(u);
                        if let Some(n) = amount() { put(n, u) }
                    }>
                        {UNITS.iter().map(|u| view! { <option value=*u selected=move || timedelta(&cur()).map(|x| x.1).unwrap_or(unit.get()) == *u>{move || t(&format!("unit.{u}"))}</option> }).collect_view()}
                    </select>
                </div>
            }
            .into_any()
        }
        "list" | "string|list" => {
            let one = kind == "string|list";
            view! {
                <textarea class="textarea" class:mono=mono rows=move || cur().as_sequence().map(|s| s.len()).unwrap_or(1).clamp(2, 8).to_string()
                    placeholder=t("form.one_per_line")
                    prop:value=move || match cur() { Y::Sequence(s) => s.iter().map(show).collect::<Vec<_>>().join("\n"), v => show(&v) }
                    on:change=move |e| {
                        let mut l = lines_to_list(&event_target_value(&e));
                        set(match l.len() {
                            0 => None,
                            1 if one => Some(l.remove(0)),
                            _ => Some(Y::Sequence(l)),
                        })
                    }></textarea>
            }
            .into_any()
        }
        _ => view! { <YamlInput value=Signal::derive(cur) on_set=set error=error/> }.into_any(),
    };
    let required = opt.required;
    let desc = opt.desc.clone();
    view! {
        <label class="field" class:span-all=wide>
            <span class="label hstack gap-1">
                <span class="mono">{key}</span>
                {required.then(|| view! { <span class="t-error" title=t("form.required")>"*"</span> })}
                <span class="fill"></span>
                <span class="kind">{opt.kind.clone()}</span>
            </span>
            {control}
            {move || error.get().map(|e| view! { <span class="hint t-error">{t(e)}</span> })}
            {(!desc.is_empty()).then(|| view! { <span class="hint">{desc}</span> })}
        </label>
    }
}

/// A YAML value in a text area, checked when it loses focus.
#[component]
fn YamlInput(
    #[prop(into)] value: Signal<Y>,
    on_set: impl Fn(Option<Y>) + Copy + Send + Sync + 'static,
    error: RwSignal<Option<&'static str>>,
    #[prop(optional)] rows: Option<usize>,
    #[prop(optional)] placeholder: &'static str,
) -> impl IntoView {
    let text = move || match value.get() {
        Y::Null => String::new(),
        v => serde_yaml_ng::to_string(&v).unwrap_or_default(),
    };
    view! {
        <textarea class="textarea mono" spellcheck="false" placeholder=placeholder class:is-invalid=move || error.get().is_some()
            rows=move || rows.unwrap_or_else(|| text().lines().count().clamp(3, 16)).to_string()
            prop:value=text
            on:change=move |e| {
                let v = event_target_value(&e);
                if v.trim().is_empty() {
                    error.set(None);
                    return on_set(None);
                }
                match serde_yaml_ng::from_str::<Y>(&v) {
                    Ok(y) => { error.set(None); on_set(Some(y)) }
                    Err(_) => error.set(Some("form.want_yaml")),
                }
            }></textarea>
    }
}

fn simple_query(f: &Y) -> Option<String> {
    match f {
        Y::Null => Some(String::new()),
        Y::Sequence(s) if s.is_empty() => Some(String::new()),
        Y::Sequence(s) if s.len() == 1 => {
            let qs = s[0].get("query")?.get("query_string")?;
            (s[0].as_mapping()?.len() == 1 && s[0]["query"].as_mapping()?.len() == 1 && qs.as_mapping()?.len() == 1).then(|| qs["query"].as_str().map(String::from)).flatten()
        }
        _ => None,
    }
}

/// `filter`: a Lucene query in one line when it is one `query_string`, else the Query DSL list as YAML.
#[component]
fn FilterInput(content: RwSignal<String>, #[prop(into)] doc: Signal<Option<Y>>, path: Vec<String>) -> impl IntoView {
    let path = StoredValue::new(path);
    let cur = move || doc.get().map(|d| get(&d, &path.get_value())).unwrap_or(Y::Null);
    let as_yaml = RwSignal::new(false);
    let simple = Memo::new(move |_| simple_query(&cur()).is_some());
    let error = RwSignal::new(None::<&'static str>);
    let set = move |v: Option<Y>| write(content, &path.get_value(), v);
    let lucene = move |q: String| {
        if q.is_empty() {
            return set(None);
        }
        let mut qs = Mapping::new();
        qs.insert("query".into(), Y::String(q));
        let mut query = Mapping::new();
        query.insert("query_string".into(), Y::Mapping(qs));
        let mut item = Mapping::new();
        item.insert("query".into(), Y::Mapping(query));
        set(Some(Y::Sequence(vec![Y::Mapping(item)])))
    };
    view! {
        <div class="field">
            <span class="label hstack gap-2">
                <span class="mono">"filter"</span>
                <span class="fill"></span>
                <button type="button" class="btn ghost sm" on:click=move |_| as_yaml.update(|x| *x = !*x)>
                    {move || if as_yaml.get() || !simple.get() { "Query DSL (YAML)" } else { "Lucene" }}
                </button>
            </span>
            {move || if simple.get() && !as_yaml.get() {
                view! {
                    <div class="input-icon">
                        <Icon name="search" size=16/>
                        <input class="input mono" placeholder="event.outcome: failure AND user.name: admin*" prop:value=move || simple_query(&cur()).unwrap_or_default()
                            on:input=move |e| lucene(event_target_value(&e))/>
                    </div>
                    <span class="hint">{t("form.lucene_hint")}</span>
                }.into_any()
            } else {
                view! {
                    <YamlInput value=Signal::derive(cur) on_set=set error=error/>
                    {move || error.get().map(|e| view! { <span class="hint t-error">{t(e)}</span> })}
                    <span class="hint">{t("form.dsl_hint")}</span>
                }.into_any()
            }}
        </div>
    }
}

/// `alert`: the alerters as chips, from the 44 the daemon knows; a list with options stays YAML.
#[component]
fn AlertInput(content: RwSignal<String>, #[prop(into)] doc: Signal<Option<Y>>) -> impl IntoView {
    let cur = move || doc.get().map(|d| d["alert"].clone()).unwrap_or(Y::Null);
    let names = Memo::new(move |_| -> Option<Vec<String>> {
        match cur() {
            Y::Null => Some(vec![]),
            Y::String(s) => Some(vec![s]),
            Y::Sequence(s) => s.iter().map(|x| x.as_str().map(String::from)).collect(),
            _ => None,
        }
    });
    let put = move |l: Vec<String>| write(content, &["alert".into()], (!l.is_empty()).then(|| Y::Sequence(l.into_iter().map(Y::String).collect())));
    let error = RwSignal::new(None::<&'static str>);
    view! {
        <div class="field span-all">
            <span class="label hstack gap-1"><span class="mono">"alert"</span><span class="fill"></span><span class="kind">"list"</span></span>
            {move || match names.get() {
                None => view! { <YamlInput value=Signal::derive(cur) on_set=move |v| write(content, &["alert".into()], v) error=error/> }.into_any(),
                Some(list) => {
                    let l2 = list.clone();
                    view! {
                        <div class="chips">
                            {list.iter().cloned().map(|a| {
                                let l = list.clone();
                                let a2 = a.clone();
                                view! { <span class="chip mono">{a}<button type="button" aria-label=t("delete") on:click=move |_| put(l.iter().filter(|x| **x != a2).cloned().collect())><Icon name="x" size=12/></button></span> }
                            }).collect_view()}
                            <select class="select chip-add" on:change=move |e| {
                                let v = event_target_value(&e);
                                if !v.is_empty() { let mut l = l2.clone(); l.push(v); put(l) }
                            }>
                                <option value="" selected>{format!("+ {}", t("form.add_alerter"))}</option>
                                {ALERTERS.iter().filter(|a| !list.iter().any(|x| x == *a)).map(|a| view! { <option value=*a>{*a}</option> }).collect_view()}
                            </select>
                        </div>
                    }.into_any()
                }
            }}
            {move || error.get().map(|e| view! { <span class="hint t-error">{t(e)}</span> })}
            <span class="hint">{t("form.d.alert")}</span>
        </div>
    }
}

/// The options the form does not show, as one YAML mapping.
#[component]
fn OtherInput(content: RwSignal<String>, #[prop(into)] doc: Signal<Option<Y>>, #[prop(into)] known: Signal<Vec<String>>) -> impl IntoView {
    let is_known = move |k: &str| SPECIAL.contains(&k) || COMMON.iter().any(|c| c.0 == k) || known.with(|kn| kn.iter().any(|x| x == k));
    let others = move || -> Mapping {
        doc.get().and_then(|d| d.as_mapping().cloned()).unwrap_or_default().into_iter().filter(|(k, _)| !k.as_str().is_some_and(is_known)).collect()
    };
    let error = RwSignal::new(None::<&'static str>);
    let set = move |v: Option<Y>| {
        let new = match v {
            None => Mapping::new(),
            Some(Y::Mapping(m)) => m,
            Some(_) => return error.set(Some("form.want_map")),
        };
        let Some(Y::Mapping(mut m)) = parse(&content.get_untracked()) else { return };
        m.retain(|k, _| k.as_str().is_some_and(is_known));
        m.extend(new.into_iter().filter(|(k, _)| !k.as_str().is_some_and(is_known)));
        content.set(serde_yaml_ng::to_string(&Y::Mapping(m)).unwrap_or_default());
    };
    view! {
        <YamlInput value=Signal::derive(move || { let o = others(); if o.is_empty() { Y::Null } else { Y::Mapping(o) } }) on_set=set error=error/>
        {move || error.get().map(|e| view! { <span class="hint t-error">{t(e)}</span> })}
    }
}

/// Header of a form section: icon, title, one line of help.
fn head(icon: &'static str, title: &'static str, sub: &'static str) -> impl IntoView {
    view! {
        <header class="form-head">
            <span class="form-icon"><Icon name=icon size=16/></span>
            <div class="vstack fill">
                <span class="form-title">{move || t(title)}</span>
                <span class="hint">{move || t(sub)}</span>
            </div>
        </header>
    }
}

/// `exceptions`: one card per entry (name, reason, expires, then a Sigma `match` or a raw `query`).
#[component]
fn ExceptionsEditor(content: RwSignal<String>, #[prop(into)] doc: Signal<Option<Y>>) -> impl IntoView {
    let raw = move || doc.get().map(|d| d["exceptions"].clone()).unwrap_or(Y::Null);
    // None when `exceptions` is set but is not a list: then it stays YAML.
    let count = Memo::new(move |_| match raw() {
        Y::Null => Some(0),
        Y::Sequence(s) => Some(s.len()),
        _ => None,
    });
    let mutate = move |f: &dyn Fn(&mut Vec<Y>)| {
        let Some(Y::Mapping(mut m)) = parse(&content.get_untracked()) else { return };
        let mut list = m.get("exceptions").and_then(|l| l.as_sequence().cloned()).unwrap_or_default();
        f(&mut list);
        if list.is_empty() {
            m.shift_remove("exceptions");
        } else {
            m.insert("exceptions".into(), Y::Sequence(list));
        }
        content.set(serde_yaml_ng::to_string(&Y::Mapping(m)).unwrap_or_default());
    };
    let set = move |i: usize, key: &'static str, v: Option<Y>| {
        mutate(&|l: &mut Vec<Y>| {
            let Some(Y::Mapping(e)) = l.get_mut(i) else { return };
            match &v {
                Some(v) => drop(e.insert(key.into(), v.clone())),
                None => drop(e.shift_remove(key)),
            }
        })
    };
    let add = move |_| {
        mutate(&|l: &mut Vec<Y>| {
            let taken = |n: &str| l.iter().any(|e| e["name"].as_str() == Some(n));
            let name = (1..).map(|i| format!("exception_{i}")).find(|n| !taken(n)).expect("a free name");
            let mut e = Mapping::new();
            e.insert("name".into(), Y::String(name));
            l.push(Y::Mapping(e));
        })
    };
    let today = String::from(js_sys::Date::new_0().to_iso_string()).chars().take(10).collect::<String>();
    let today = StoredValue::new(today);
    let error = RwSignal::new(None::<&'static str>);
    view! {
        <section class="form-section">
            <header class="form-head">
                <span class="form-icon"><Icon name="shield" size=16/></span>
                <div class="vstack fill">
                    <span class="form-title hstack gap-2">{move || t("form.exceptions")}{move || (count.get().unwrap_or(0) > 0).then(|| view! { <span class="badge">{count.get()}</span> })}</span>
                    <span class="hint">{move || t("form.exceptions_sub")}</span>
                </div>
                <button type="button" class="btn outline sm" on:click=add disabled=move || count.get().is_none()><Icon name="plus" size=14/>{move || t("form.ex_add")}</button>
            </header>
            {move || match count.get() {
                None => view! {
                    <Banner variant="warning" text=t("form.ex_bad").to_string()/>
                    <YamlInput value=Signal::derive(raw) on_set=move |v| write(content, &["exceptions".into()], v) error=error/>
                    {move || error.get().map(|e| view! { <span class="hint t-error">{t(e)}</span> })}
                }.into_any(),
                Some(0) => view! { <div class="form-empty"><Icon name="shield" size=16/>{t("form.ex_none")}</div> }.into_any(),
                Some(n) => view! {
                    <div class="leaf-list">
                        {(0..n).map(|i| view! { <ExceptionCard i=i raw=Signal::derive(raw) set=set mutate=mutate today=today/> }).collect_view()}
                    </div>
                }.into_any(),
            }}
        </section>
    }
}

#[component]
fn ExceptionCard(
    i: usize,
    #[prop(into)] raw: Signal<Y>,
    set: impl Fn(usize, &'static str, Option<Y>) + Copy + Send + Sync + 'static,
    mutate: impl Fn(&dyn Fn(&mut Vec<Y>)) + Copy + Send + Sync + 'static,
    today: StoredValue<String>,
) -> impl IntoView {
    let field = move |k: &str| raw.with(|r| r.get(i).map(|e| e[k].clone()).unwrap_or(Y::Null));
    let text = move |k: &'static str| move |e: leptos::ev::Event| { let v = event_target_value(&e); set(i, k, (!v.trim().is_empty()).then_some(Y::String(v))) };
    // `query` when the entry has one, else `match`; switching moves the value over.
    let kind = Memo::new(move |_| if field("query").is_null() { "match" } else { "query" });
    let switch = move |to: &'static str| {
        if kind.get_untracked() == to {
            return;
        }
        let from = kind.get_untracked();
        mutate(&move |l: &mut Vec<Y>| {
            let Some(Y::Mapping(e)) = l.get_mut(i) else { return };
            let v = e.shift_remove(from).unwrap_or_else(|| Y::Mapping(Mapping::new()));
            e.insert(to.into(), v);
        })
    };
    let expired = move || { let e = show(&field("expires")); !e.is_empty() && e.get(..10).is_some_and(|d| today.with_value(|t| d < t.as_str())) };
    let error = RwSignal::new(None::<&'static str>);
    view! {
        <div class="leaf-card ex-card" class:is-expired=expired style=format!("--leaf-color: {}", crate::ui::color(i))>
            <div class="hstack gap-2">
                <span class="leaf-dot"></span>
                <input class="input mono leaf-name" aria-label="name" prop:value=move || show(&field("name")) on:input=text("name")/>
                {move || expired().then(|| view! { <span class="badge warning">{t("form.ex_expired")}</span> })}
                <span class="fill"></span>
                <button type="button" class="btn ghost sm" title=t("delete") on:click=move |_| mutate(&move |l: &mut Vec<Y>| { if i < l.len() { l.remove(i); } })><Icon name="trash" size=14/></button>
            </div>
            <div class="ex-meta">
                <label class="field">
                    <span class="label">{move || t("form.ex_reason")}<span class="kind"> " reason"</span></span>
                    <input class="input" placeholder="weekly vulnerability scan" prop:value=move || show(&field("reason")) on:input=text("reason")/>
                </label>
                <label class="field">
                    <span class="label">{move || t("form.ex_expires")}<span class="kind"> " expires"</span></span>
                    <input class="input mono" placeholder="2026-12-31" prop:value=move || show(&field("expires")) on:input=text("expires")/>
                </label>
            </div>
            <div class="field">
                <span class="label hstack gap-2">
                    <div class="segmented" role="group">
                        <button type="button" aria-pressed=move || (kind.get() == "match").to_string() on:click=move |_| switch("match")>{move || t("form.ex_match")}</button>
                        <button type="button" aria-pressed=move || (kind.get() == "query").to_string() on:click=move |_| switch("query")>{move || t("form.ex_query")}</button>
                    </div>
                </span>
                {move || {
                    let k = kind.get();
                    let placeholder = if k == "match" { "user.name|startswith: svc_\nhost.name: [bastion01, bastion02]" } else { "range:\n  process.pid: {lt: 10}" };
                    view! { <YamlInput value=Signal::derive(move || field(k)) on_set=move |v| set(i, k, v) error=error placeholder=placeholder/> }
                }}
                {move || error.get().map(|e| view! { <span class="hint t-error">{t(e)}</span> })}
                <span class="hint">{move || if kind.get() == "match" { t("form.ex_match_hint") } else { t("form.ex_query_hint") }}</span>
            </div>
        </div>
    }
}

/// `correlation_leaves`: one card per leaf (name, filter, num_events, index, query_key), renamed in the query too.
#[component]
fn LeavesEditor(content: RwSignal<String>, #[prop(into)] doc: Signal<Option<Y>>) -> impl IntoView {
    let names = Memo::new(move |_| doc.get().and_then(|d| d["correlation_leaves"].as_mapping().map(|m| m.keys().filter_map(|k| k.as_str().map(String::from)).collect::<Vec<_>>())).unwrap_or_default());
    let mutate = move |f: &dyn Fn(&mut Mapping) -> Result<(), &'static str>| {
        let Some(Y::Mapping(mut m)) = parse(&content.get_untracked()) else { return };
        let mut leaves = m.get("correlation_leaves").and_then(|l| l.as_mapping().cloned()).unwrap_or_default();
        if let Err(e) = f(&mut leaves) {
            return err_toast(t(e));
        }
        m.insert("correlation_leaves".into(), Y::Mapping(leaves));
        content.set(serde_yaml_ng::to_string(&Y::Mapping(m)).unwrap_or_default());
    };
    let rename = move |old: String, new: String| {
        let new = new.trim().to_string();
        if new == old {
            return;
        }
        if new.is_empty() || !new.chars().all(corr_tree::is_name_char) || ["AND", "OR", "XOR", "THEN", "NOT"].contains(&new.to_ascii_uppercase().as_str()) {
            return err_toast(t("corr.bad_name"));
        }
        let o2 = old.clone();
        let n2 = new.clone();
        mutate(&move |l: &mut Mapping| {
            if l.contains_key(n2.as_str()) {
                return Err("corr.name_taken");
            }
            *l = std::mem::take(l).into_iter().map(|(k, v)| if k.as_str() == Some(o2.as_str()) { (Y::String(n2.clone()), v) } else { (k, v) }).collect();
            Ok(())
        });
        if let Some(q) = doc.get_untracked().and_then(|d| d["correlation_query"].as_str().map(String::from)) {
            write(content, &["correlation_query".into()], Some(Y::String(corr_tree::rename(&q, &old, &new))));
        }
    };
    let add = move |_| {
        mutate(&|l: &mut Mapping| {
            let name = (1..).map(|i| format!("leaf_{i}")).find(|n| !l.contains_key(n.as_str())).expect("a free name");
            let leaf: Y = serde_yaml_ng::from_str("filter:\n- query:\n    query_string:\n      query: '*'\n").expect("valid");
            l.insert(Y::String(name), leaf);
            Ok(())
        })
    };
    view! {
        <div class="field">
            <span class="label hstack gap-1">
                <span class="mono">"correlation_leaves"</span><span class="t-error">"*"</span><span class="fill"></span>
                <button type="button" class="btn outline sm" on:click=add><Icon name="plus" size=14/>{t("corr.add_leaf")}</button>
            </span>
            <span class="hint">{t("corr.leaves_hint")}</span>
            <div class="leaf-list">
                {move || names.get().into_iter().enumerate().map(|(i, name)| {
                    let n1 = name.clone();
                    let n2 = name.clone();
                    let base = vec!["correlation_leaves".to_string(), name.clone()];
                    let p = |k: &str| { let mut v = base.clone(); v.push(k.into()); v };
                    view! {
                        <div class="leaf-card" style=format!("--leaf-color: {}", crate::ui::color(i))>
                            <div class="hstack gap-2">
                                <span class="leaf-dot"></span>
                                <input class="input mono leaf-name" aria-label=t("corr.leaf_name") prop:value=name.clone() on:change=move |e| rename(n1.clone(), event_target_value(&e))/>
                                <span class="fill"></span>
                                <button type="button" class="btn ghost sm" title=t("delete") on:click=move |_| { let n = n2.clone(); mutate(&move |l: &mut Mapping| { l.shift_remove(n.as_str()); Ok(()) }) }><Icon name="trash" size=14/></button>
                            </div>
                            <FilterInput content=content doc=doc path=p("filter")/>
                            <div class="form-grid">
                                <Field content=content doc=doc path=p("num_events") opt=Opt { name: "num_events".into(), kind: "integer".into(), desc: t("corr.d.num_events").into(), choices: vec![], default: Some("1".into()), required: false }/>
                                <Field content=content doc=doc path=p("index") opt=Opt { name: "index".into(), kind: "string".into(), desc: t("corr.d.index").into(), choices: vec![], default: None, required: false }/>
                                <Field content=content doc=doc path=p("query_key") opt=Opt { name: "query_key".into(), kind: "string|list".into(), desc: t("corr.d.query_key").into(), choices: vec![], default: None, required: false }/>
                            </div>
                        </div>
                    }
                }).collect_view()}
            </div>
        </div>
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timedeltas() {
        let y = |s: &str| serde_yaml_ng::from_str::<Y>(s).unwrap();
        assert_eq!(timedelta(&y("{minutes: 5}")), Some((5.0, "minutes")));
        assert_eq!(timedelta(&y("{hours: 1, minutes: 30}")), Some((90.0, "minutes")));
        assert_eq!(timedelta(&y("{days: 1, hours: 24}")), Some((2.0, "days")));
        assert_eq!(timedelta(&Y::Null), None);
    }

    #[test]
    fn lucene_shortcut() {
        let y = |s: &str| serde_yaml_ng::from_str::<Y>(s).unwrap();
        assert_eq!(simple_query(&y("[{query: {query_string: {query: 'a: b'}}}]")), Some("a: b".into()));
        assert_eq!(simple_query(&y("[{query: {query_string: {query: 'a', analyze_wildcard: true}}}]")), None);
        assert_eq!(simple_query(&y("[{term: {a: b}}]")), None);
        assert_eq!(lines_to_list("a\n\n 12 \n"), vec![Y::String("a".into()), Y::Number(12.into())]);
    }
}
