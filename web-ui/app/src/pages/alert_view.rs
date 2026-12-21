//! The alert window (a centred dialog over the list, or a page of its own at `/alerts/view?id=`): what fired and why (subject, rule, ATT&CK, entities, key fields), the LLM triage, every field
//! of the event, the raw JSON, and the actions (triage, case, silence, open the rule). Arrows go to the previous
//! and next alert of the list.

use crate::api::{enc, load};
use crate::i18n::t;
use crate::pages::llm::{Analysis, verdict_label, verdict_variant};
use crate::pages::playbook::Playbook;
use crate::pages::silences::SilenceDialog;
use crate::pages::triage::{CaseDialog, TriageButtons, alert_triage, triage_label, triage_variant};
use crate::ui::{Badge, Dot, Icon, ago, arr, copy, err_toast, ok_toast, s, state_view, when};
use leptos::prelude::*;
use leptos::task::spawn_local;
use leptos_router::hooks::use_navigate;
use serde_json::Value;

/// Every leaf of the event as `(dotted key, text)`, `_` fields and the LLM block left out.
pub fn flat_fields(v: &Value) -> Vec<(String, String)> {
    fn walk(prefix: &str, v: &Value, out: &mut Vec<(String, String)>) {
        match v {
            Value::Object(o) => {
                for (k, x) in o {
                    if prefix.is_empty() && (k.starts_with('_') || k == "llm") {
                        continue;
                    }
                    walk(&if prefix.is_empty() { k.clone() } else { format!("{prefix}.{k}") }, x, out);
                }
            }
            Value::Array(a) if a.iter().all(|x| !x.is_object() && !x.is_array()) => {
                out.push((prefix.to_string(), a.iter().map(|x| x.as_str().map(String::from).unwrap_or_else(|| x.to_string())).collect::<Vec<_>>().join(", ")));
            }
            Value::Array(a) => a.iter().enumerate().for_each(|(i, x)| walk(&format!("{prefix}[{i}]"), x, out)),
            Value::Null => {}
            Value::String(x) => out.push((prefix.to_string(), x.clone())),
            x => out.push((prefix.to_string(), x.to_string())),
        }
    }
    let mut out = vec![];
    walk("", v, &mut out);
    out
}

/// The fields an analyst reads first: who, where, what ran, what was touched.
pub fn key_fields(fields: &[(String, String)]) -> Vec<(String, String)> {
    const WORDS: [&str; 16] = ["host", "user", "_ip", "source", "destination", "command", "process", "file", "url", "domain", "action", "outcome", "message", "port", "agent_name", "rule"];
    let mut out: Vec<(String, String)> = fields
        .iter()
        .filter(|(k, v)| {
            let k = k.to_lowercase();
            !v.is_empty() && v != "-" && WORDS.iter().any(|w| k.contains(w)) && !k.starts_with("gl2_") && k != "host_ip" && !k.contains("_os_") && !k.contains("selinux") && v.len() <= 300 && !k.contains("version") && !k.ends_with("_id") && !k.contains("timestamp")
        })
        .cloned()
        .collect();
    out.sort_by_key(|(k, _)| {
        let k = k.to_lowercase();
        WORDS.iter().position(|w| k.contains(w)).unwrap_or(99)
    });
    out.truncate(14);
    out
}

fn mitre_url(id: &str) -> String {
    format!("https://attack.mitre.org/techniques/{}/", id.replace('.', "/"))
}

#[component]
pub fn AlertDrawer(
    selected: RwSignal<Option<String>>,
    /// The alert ids of the list, in order, for the previous / next buttons.
    #[prop(into)]
    order: Signal<Vec<String>>,
    /// Runs after a change (triage, case).
    changed: Callback<()>,
    /// Filters the list on a field: `("rule" | "technique" | "entity", value)`.
    #[prop(optional)]
    on_filter: Option<Callback<(String, String)>>,
    /// A page of its own (a new browser tab) instead of a dialog over a list.
    #[prop(optional)]
    page: bool,
) -> impl IntoView {
    let detail = load(move || selected.get().map(|id| format!("/alert?id={}", enc(&id))));
    let rules = load(|| Some("/rules".into()));
    let tab = RwSignal::new("summary".to_string());
    // The read-only steps of the playbook run on demand: what the run returned, until another alert is opened.
    let pb_run = RwSignal::new(None::<Value>);
    let pb_running = RwSignal::new(false);
    let ai_run = RwSignal::new(None::<Value>);
    let ai_running = RwSignal::new(false);
    Effect::new(move |_| { selected.track(); pb_run.set(None); ai_run.set(None); });
    let field_q = RwSignal::new(String::new());
    let navigate = use_navigate();
    let silence_open = RwSignal::new(false);
    let silence_rule = RwSignal::new(String::new());
    let silence_qk = RwSignal::new(String::new());
    let case_open = RwSignal::new(false);
    let rule_info = move |name: &str| rules.ok().and_then(|v| arr(&v, "rules").into_iter().find(|r| r["name"] == name).map(|r| (s(&r, "path"), s(&r, "query_key"))));
    // The playbook the rule points to (`omega.playbook`), empty when it has none.
    let rule_playbook = move |name: &str| rules.ok().and_then(|v| arr(&v, "rules").into_iter().find(|r| r["name"] == name).map(|r| s(&r["omega"], "playbook"))).unwrap_or_default();
    let refresh = Callback::new(move |_| {
        detail.refresh();
        changed.run(());
    });
    let ids = Signal::derive(move || selected.get().into_iter().collect::<Vec<_>>());
    let step = move |d: i64| {
        let Some(cur) = selected.get_untracked() else { return };
        let o = order.get_untracked();
        if let Some(i) = o.iter().position(|x| *x == cur) {
            let j = i as i64 + d;
            if j >= 0 && (j as usize) < o.len() {
                selected.set(Some(o[j as usize].clone()));
            }
        }
    };
    let pos = move || {
        let o = order.get();
        selected.get().and_then(|c| o.iter().position(|x| *x == c)).map(|i| (i, o.len()))
    };
    // j / k or the arrow keys move through the list; Escape closes.
    let handle = window_event_listener(leptos::ev::keydown, move |e| {
        if page || selected.get_untracked().is_none() || case_open.get_untracked() || silence_open.get_untracked() {
            return;
        }
        let tag = e.target().and_then(|t| wasm_bindgen::JsCast::dyn_into::<web_sys::Element>(t).ok()).map(|el| el.tag_name()).unwrap_or_default();
        if matches!(tag.as_str(), "INPUT" | "TEXTAREA" | "SELECT") {
            return;
        }
        match e.key().as_str() {
            "ArrowDown" | "j" => { e.prevent_default(); step(1) }
            "ArrowUp" | "k" => { e.prevent_default(); step(-1) }
            "Escape" => selected.set(None),
            _ => {}
        }
    });
    on_cleanup(move || handle.remove());
    let suggested = Signal::derive(move || detail.ok().map(|d| {
        let a = &d["alert"];
        let subj = s(a, "alert_subject");
        if subj.is_empty() { s(a, "rule_name") } else { subj }
    }).unwrap_or_default());

    view! {
        <Show when=move || selected.get().is_some()>
            <div class=if page { "alert-page-wrap" } else { "scrim alert-scrim" } on:click=move |_| if !page { selected.set(None) }>
                <aside class=if page { "alert-modal page" } else { "alert-modal" } role=if page { "region" } else { "dialog" } aria-modal=(!page).to_string() on:click=|e| e.stop_propagation()>
                    <div class="drawer-head">
                        <div class="vstack fill" style="min-width: 0">
                            <span class="supporting secondary truncate">{move || detail.ok().map(|d| s(&d["alert"], "rule_name")).unwrap_or_default()}</span>
                            <div class="h3 drawer-title">{move || suggested.get()}</div>
                        </div>
                        {(!page).then(|| view! {
                            <span class="supporting secondary num">{move || pos().map(|(i, n)| format!("{} / {n}", i + 1))}</span>
                            <button class="btn ghost icon sm" title=move || t("prev") disabled=move || pos().is_none_or(|(i, _)| i == 0) on:click=move |_| step(-1)><Icon name="chevron-up"/></button>
                            <button class="btn ghost icon sm" title=move || t("next") disabled=move || pos().is_none_or(|(i, n)| i + 1 >= n) on:click=move |_| step(1)><Icon name="chevron-down"/></button>
                            <a class="btn ghost icon sm" title=move || t("alert.new_tab") target="_blank" rel="noopener" href=move || selected.get().map(|id| format!("/alerts/view?id={}", enc(&id))).unwrap_or_default()><Icon name="external"/></a>
                            <button class="btn ghost icon sm" aria-label=move || t("close") on:click=move |_| selected.set(None)><Icon name="x"/></button>
                        })}
                    </div>
                    <div class="drawer-body">
                        {move || state_view(&detail)}
                        {
                            let navigate = navigate.clone();
                            move || detail.ok().map(|d| {
                                let a = d["alert"].clone();
                                let children = arr(&d, "children");
                                let name = s(&a, "rule_name");
                                let found = rule_info(&name);
                                let pb_id = rule_playbook(&name);
                                let alert_id = s(&a, "_id");
                                let navigate = navigate.clone();
                                let body = a["match_body"].clone();
                                let llm = body["llm"].clone();
                                let has_llm = llm.is_object();
                                let fields = flat_fields(&body);
                                let keys = key_fields(&fields);
                                let n_fields = fields.len();
                                let json_text = serde_json::to_string_pretty(&a).unwrap_or_default();
                                let json_copy = json_text.clone();
                                let qk_value = found.as_ref().and_then(|(_, qk)| (!qk.is_empty()).then(|| s(&body, qk))).unwrap_or_default();
                                let sent = a["alert_sent"] == Value::Bool(true);
                                let tri = alert_triage(&a);
                                let tri_sig = Signal::derive({ let tri = tri.clone(); move || tri.clone() });
                                let tri_info = a["triage"].clone();
                                let case_id = s(&a, "case_id");
                                let alerters: Vec<String> = a["alerters_sent"].as_array().map(|x| x.iter().filter_map(|v| v.as_str().map(String::from)).collect()).unwrap_or_default();
                                let techniques: Vec<String> = a["mitre_attack"]["techniques"].as_array().into_iter().flatten().chain(llm["mitre"].as_array().into_iter().flatten()).filter_map(|v| v.as_str().map(String::from)).collect::<std::collections::BTreeSet<_>>().into_iter().collect();
                                let tactics: Vec<String> = a["mitre_attack"]["tactics"].as_array().into_iter().flatten().filter_map(|v| v.as_str().map(String::from)).collect();
                                let risks = arr(&a, "risk_objects");
                                let iocs = arr(&llm, "iocs");
                                let exception = s(&a, "alert_exception");
                                // The values the playbook puts in: the fields of the event, then the alert's entities for what is missing
                                // (a risk alert carries the address, host or account as an entity, not as a field).
                                let mut pb_values = fields.clone();
                                for r in &risks {
                                    let keys: &[&str] = match s(r, "type").as_str() { "ip" => &["source.ip", "source_ip"], "host" => &["host.name", "host_name"], "user" => &["user.name", "user_name"], _ => &[] };
                                    for k in keys {
                                        if !pb_values.iter().any(|(x, _)| x == k) {
                                            pb_values.push((k.to_string(), s(r, "value")));
                                        }
                                    }
                                }
                                let pb_sv = StoredValue::new(pb_values);
                                let fields_sv = StoredValue::new(fields);
                                let filter = move |k: &str, v: String| if let Some(f) = on_filter { f.run((k.to_string(), v)); selected.set(None); };
                                view! {
                                    <div class="hstack gap-2 wrap">
                                        {if sent { view! { <Badge label=t("alert.sent").to_string() variant="success".to_string()/> }.into_any() } else { view! { <Badge label=t("alert.failed").to_string() variant="error".to_string()/> }.into_any() }}
                                        <span title=tri_info["at"].as_str().map(|at| format!("{} · {}", s(&tri_info, "by"), when(at))).unwrap_or_default()>
                                            <Badge label=format!("{} · {}", t("triage.title"), triage_label(&tri)) variant=triage_variant(&tri).to_string()/>
                                        </span>
                                        {llm["verdict"].as_str().map(|v| view! { <Badge label=format!("{} · {}", t("llm.verdict"), verdict_label(v)) variant=verdict_variant(v).to_string()/> })}
                                        {llm["severity"].as_str().map(|v| view! { <Badge label=format!("{} {v}", t("llm.severity")) variant="neutral".to_string()/> })}
                                        {(!case_id.is_empty()).then(|| {
                                            let navigate = navigate.clone();
                                            let cid = case_id.clone();
                                            view! { <button class="badge purple link-plain" on:click=move |_| navigate(&format!("/cases/view?id={}", enc(&cid)), Default::default())><Icon name="folder" size=12/>{t("case.open_case")}</button> }
                                        })}
                                        {(!children.is_empty()).then(|| view! { <Badge label=format!("+{} {}", children.len(), t("alert.grouped_n")) variant="purple".to_string()/> })}
                                    </div>
                                    {(!exception.is_empty()).then(|| view! { <crate::ui::Banner variant="error" text=exception.clone()/> })}
                                    <div class="vstack gap-2 admin-only">
                                        <span class="label">{t("triage.title")}</span>
                                        <TriageButtons ids=ids done=refresh current=tri_sig/>
                                    </div>
                                    <div class="hstack gap-2 wrap">
                                        <button class="btn outline sm admin-only" on:click=move |_| case_open.set(true)><Icon name="folder" size=16/>{if case_id.is_empty() { t("case.create_or_add") } else { t("case.move") }}</button>
                                        {found.clone().map(|(path, _)| {
                                            let p2 = path.clone();
                                            let navigate = navigate.clone();
                                            let nav_exc = navigate.clone();
                                            view! {
                                                <button class="btn outline sm" on:click=move |_| navigate(&format!("/rules/edit?path={}", enc(&p2)), Default::default())><Icon name="edit" size=16/>{t("alerts.open_rule")}</button>
                                                <button class="btn outline sm admin-only" on:click=move |_| nav_exc(&format!("/alerts/exception?id={}", enc(&selected.get_untracked().unwrap_or_default())), Default::default())><Icon name="sparkles" size=16/>{t("alerts.exception")}</button>
                                                <button class="btn outline sm admin-only" on:click=move |_| { silence_rule.set(path.clone()); silence_qk.set(qk_value.clone()); silence_open.set(true); }><Icon name="bell-off" size=16/>{t("alerts.silence")}</button>
                                            }
                                        })}
                                        {on_filter.map(|_| { let name = name.clone(); view! { <button class="btn outline sm" on:click=move |_| filter("rule", name.clone())><Icon name="filter" size=16/>{t("alerts.same_rule")}</button> } })}
                                        {(page && on_filter.is_none()).then(|| view! { <a class="btn outline sm" href=format!("/alerts?rule={}&triage=all&from=now-30d", enc(&name))><Icon name="filter" size=16/>{t("alerts.same_rule")}</a> })}
                                        <button class="btn outline sm" on:click=move |_| copy(&json_copy)><Icon name="copy" size=16/>{t("copy")}</button>
                                    </div>
                                    <div class="tabs" role="tablist">
                                        <button role="tab" aria-selected=move || (tab.get() == "summary").to_string() on:click=move |_| tab.set("summary".into())>{t("alert.tab_summary")}</button>
                                        {has_llm.then(|| view! { <button role="tab" aria-selected=move || (tab.get() == "llm").to_string() on:click=move |_| tab.set("llm".into())>{t("nav.llm")}</button> })}
                                        {(!pb_id.is_empty()).then(|| view! { <button role="tab" aria-selected=move || (tab.get() == "playbook").to_string() on:click=move |_| tab.set("playbook".into())>{t("pb.title")}</button> })}
                                        <button role="tab" aria-selected=move || (tab.get() == "fields").to_string() on:click=move |_| tab.set("fields".into())>{format!("{} ({n_fields})", t("alert.tab_fields"))}</button>
                                        {(!children.is_empty()).then(|| view! { <button role="tab" aria-selected=move || (tab.get() == "grouped").to_string() on:click=move |_| tab.set("grouped".into())>{format!("{} ({})", t("alert.grouped"), children.len())}</button> })}
                                        <button role="tab" aria-selected=move || (tab.get() == "json").to_string() on:click=move |_| tab.set("json".into())>"JSON"</button>
                                    </div>
                                    {
                                        let llm = llm.clone();
                                        let children = children.clone();
                                        let a = a.clone();
                                        let pb_id = pb_id.clone();
                                        move || match tab.get().as_str() {
                                            "llm" if has_llm => view! { <Analysis llm=llm.clone()/> }.into_any(),
                                            "playbook" if !pb_id.is_empty() => {
                                                let stored = a["match_body"]["playbook"].clone();
                                                let results = Signal::derive(move || pb_run.get().unwrap_or_else(|| stored.clone()));
                                                let id = alert_id.clone();
                                                let run = Callback::new(move |_: ()| {
                                                    pb_running.set(true);
                                                    let id = id.clone();
                                                    spawn_local(async move {
                                                        match crate::api::post("/alert/playbook", &serde_json::json!({"id": id})).await {
                                                            Ok(v) => pb_run.set(Some(v)),
                                                            Err(e) => err_toast(e),
                                                        }
                                                        pb_running.set(false);
                                                    });
                                                });
                                                let stored_ai = a["match_body"]["llm"]["playbook"].clone();
                                                let ai = Signal::derive(move || ai_run.get().unwrap_or_else(|| stored_ai.clone()));
                                                let id = alert_id.clone();
                                                let on_ai = Callback::new(move |_: ()| {
                                                    ai_running.set(true);
                                                    let id = id.clone();
                                                    spawn_local(async move {
                                                        match crate::api::post("/alert/playbook/ai", &serde_json::json!({"id": id})).await {
                                                            Ok(v) => {
                                                                pb_run.set(Some(v["playbook"].clone()));
                                                                ai_run.set(Some(v["llm"]["playbook"].clone()));
                                                                ok_toast(crate::i18n::t("pb.ai_finished"));
                                                            }
                                                            Err(e) => err_toast(e),
                                                        }
                                                        ai_running.set(false);
                                                    });
                                                });
                                                view! { <Playbook id=pb_id.clone() values=pb_sv.get_value() progress=alert_id.clone() results=results on_run=run running=pb_running ai=ai on_ai=on_ai ai_running=ai_running/> }.into_any()
                                            }
                                            "fields" => view! {
                                                <div class="vstack gap-2">
                                                    <div class="input-icon">
                                                        <Icon name="search" size=16/>
                                                        <input class="input" type="search" placeholder=move || t("alert.filter_fields") prop:value=move || field_q.get() on:input=move |e| field_q.set(event_target_value(&e))/>
                                                    </div>
                                                    <table class="table fields-table">
                                                        <tbody>
                                                            {move || {
                                                                let q = field_q.get().to_lowercase();
                                                                fields_sv.get_value().into_iter().filter(|(k, v)| q.is_empty() || k.to_lowercase().contains(&q) || v.to_lowercase().contains(&q)).map(|(k, v)| {
                                                                    let v2 = v.clone();
                                                                    view! {
                                                                        <tr>
                                                                            <td class="mono secondary field-key">{k}</td>
                                                                            <td class="mono field-val">{v}</td>
                                                                            <td class="field-act"><button class="btn ghost icon sm" title=move || t("copy") on:click=move |_| copy(&v2)><Icon name="copy" size=14/></button></td>
                                                                        </tr>
                                                                    }
                                                                }).collect_view()
                                                            }}
                                                        </tbody>
                                                    </table>
                                                </div>
                                            }.into_any(),
                                            "grouped" => view! {
                                                <div class="vstack gap-2">
                                                    {children.iter().map(|c| view! { <div class="hstack gap-2 supporting"><Dot variant="info".to_string()/><span class="fill truncate">{crate::pages::alerts::match_summary(&c["match_body"])}</span><span class="secondary">{ago(&s(c, "@timestamp"))}</span></div> }).collect_view()}
                                                </div>
                                            }.into_any(),
                                            "json" => view! { <pre class="code-block">{json_text.clone()}</pre> }.into_any(),
                                            _ => view! {
                                                <div class="grid grid-2 drawer-grid">
                                                    <section class="vstack gap-2">
                                                        <span class="label">{t("alert.when")}</span>
                                                        <dl class="kv">
                                                            <dt>{t("alerts.match_time")}</dt><dd>{when(&s(&a, "match_time"))}</dd>
                                                            <dt>{t("alerts.time")}</dt><dd>{format!("{} ({})", when(&s(&a, "alert_time")), ago(&s(&a, "alert_time")))}</dd>
                                                            {(!alerters.is_empty()).then(|| view! { <dt>{t("alerts.alerters")}</dt><dd>{alerters.join(", ")}</dd> })}
                                                            {(a["retry_count"].as_u64().unwrap_or(0) > 0).then(|| view! { <dt>{t("alerts.retries")}</dt><dd>{a["retry_count"].as_u64().unwrap_or(0)}</dd> })}
                                                            {tri_info["note"].as_str().filter(|n| !n.is_empty()).map(|n| view! { <dt>{t("triage.note")}</dt><dd>{n.to_string()}</dd> })}
                                                            <dt>"ID"</dt><dd class="mono supporting">{s(&a, "_id")}</dd>
                                                        </dl>
                                                    </section>
                                                    <section class="vstack gap-2">
                                                        <span class="label">{t("alert.attack")}</span>
                                                        {(techniques.is_empty() && tactics.is_empty()).then(|| view! { <span class="supporting secondary">"—"</span> })}
                                                        <div class="hstack gap-1 wrap">
                                                            {tactics.iter().map(|x| view! { <span class="badge neutral">{x.clone()}</span> }).collect_view()}
                                                        </div>
                                                        <div class="hstack gap-1 wrap">
                                                            {techniques.iter().map(|x| {
                                                                let x2 = x.clone();
                                                                view! {
                                                                    <span class="token mono hstack gap-1">
                                                                        <a class="link" href=mitre_url(x) target="_blank" rel="noopener">{x.clone()}</a>
                                                                        {on_filter.map(|_| view! { <button class="btn ghost icon xs" title=move || t("alerts.filter_on") on:click=move |_| filter("technique", x2.clone())><Icon name="filter" size=12/></button> })}
                                                                    </span>
                                                                }
                                                            }).collect_view()}
                                                        </div>
                                                    </section>
                                                </div>
                                                {(!risks.is_empty() || !iocs.is_empty()).then(|| view! {
                                                    <section class="vstack gap-2">
                                                        <span class="label">{t("alert.entities")}</span>
                                                        <div class="hstack gap-2 wrap">
                                                            {risks.iter().map(|r| {
                                                                let v = s(r, "value");
                                                                let v2 = v.clone();
                                                                view! {
                                                                    <span class="entity">
                                                                        <span class="secondary">{s(r, "type")}</span>
                                                                        <span class="mono">{v}</span>
                                                                        {r["score"].as_f64().map(|sc| view! { <span class="badge orange">{format!("+{sc}")}</span> })}
                                                                        {on_filter.map(|_| view! { <button class="btn ghost icon xs" title=move || t("alerts.filter_on") on:click=move |_| filter("entity", v2.clone())><Icon name="filter" size=12/></button> })}
                                                                    </span>
                                                                }
                                                            }).collect_view()}
                                                            {iocs.iter().map(|r| view! {
                                                                <span class="entity"><span class="secondary">{s(r, "type")}</span><span class="mono">{s(r, "value")}</span><span class="badge purple">"IA"</span></span>
                                                            }).collect_view()}
                                                        </div>
                                                    </section>
                                                })}
                                                {(!pb_id.is_empty()).then(|| view! {
                                                    <section class="vstack gap-2 llm-brief">
                                                        <div class="hstack gap-2">
                                                            <Icon name="book" size=16/>
                                                            <span class="label fill">{t("pb.title")}</span>
                                                            <button class="btn outline sm" on:click=move |_| tab.set("playbook".into())>{t("pb.open")}<Icon name="chevron-right" size=14/></button>
                                                        </div>
                                                    </section>
                                                })}
                                                {has_llm.then(|| {
                                                    let v = s(&llm, "verdict");
                                                    view! {
                                                        <section class="vstack gap-2 llm-brief">
                                                            <div class="hstack gap-2">
                                                                <Icon name="sparkles" size=16/>
                                                                <span class="label fill">{t("nav.llm")}</span>
                                                                <Badge label=verdict_label(&v) variant=verdict_variant(&v).to_string()/>
                                                                <span class="supporting secondary">{format!("{:.0} %", llm["confidence"].as_f64().unwrap_or(0.0) * 100.0)}</span>
                                                            </div>
                                                            <p class="supporting">{s(&llm, "summary")}</p>
                                                            <button class="btn ghost sm" style="align-self: flex-start" on:click=move |_| tab.set("llm".into())>{t("alert.full_analysis")}<Icon name="chevron-right" size=14/></button>
                                                        </section>
                                                    }
                                                })}
                                                <section class="vstack gap-2">
                                                    <div class="hstack between">
                                                        <span class="label">{t("alert.key_fields")}</span>
                                                        <button class="btn ghost sm" on:click=move |_| tab.set("fields".into())>{format!("{} ({n_fields})", t("alert.all_fields"))}<Icon name="chevron-right" size=14/></button>
                                                    </div>
                                                    <dl class="kv kv-fields">
                                                        {keys.iter().map(|(k, v)| view! { <dt class="mono">{k.clone()}</dt><dd class="mono">{v.clone()}</dd> }).collect_view()}
                                                    </dl>
                                                </section>
                                            }.into_any(),
                                        }
                                    }
                                }
                            })
                        }
                    </div>
                </aside>
            </div>
        </Show>
        <SilenceDialog open=silence_open path=silence_rule qk=silence_qk on_done=move || {}/>
        <CaseDialog open=case_open ids=ids suggested=suggested done=refresh/>
    }
}

/// One alert in a page of its own (`/alerts/view?id=`), opened in a new tab from the alert window.
#[component]
pub fn AlertPage() -> impl IntoView {
    let query = leptos_router::hooks::use_query_map();
    let selected = RwSignal::new(None::<String>);
    Effect::new(move |_| selected.set(query.with(|q| q.get("id")).filter(|id| !id.is_empty())));
    view! {
        <div class="page">
            <a class="btn ghost sm" style="align-self: flex-start" href="/alerts"><Icon name="chevron-left" size=16/>{move || t("nav.alerts")}</a>
            <AlertDrawer selected=selected order=Signal::derive(Vec::new) changed=Callback::new(|_| {}) page=true/>
        </div>
    }
}
