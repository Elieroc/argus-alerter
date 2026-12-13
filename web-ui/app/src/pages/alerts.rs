//! Alerts (Astryx `Inbox Table` + `Incident Console`): filters, paginated table, detail drawer with the match and
//! actions (silence, open the rule, copy, export).

use crate::api::{enc, load};
use crate::i18n::t;
use crate::pages::llm::{Analysis, verdict_label, verdict_variant};
use crate::pages::silences::SilenceDialog;
use crate::ui::{Badge, Dot, Empty, Icon, ago, arr, copy, download, num, s, state_view, when};
use leptos::prelude::*;
use leptos_router::hooks::{use_navigate, use_query_map};
use serde_json::Value;

/// A short line from the match: a few of its fields.
pub fn match_summary(m: &Value) -> String {
    let Some(o) = m.as_object() else { return String::new() };
    o.iter()
        .filter(|(k, v)| !k.starts_with('_') && *k != "@timestamp" && !v.is_object() && !v.is_array() && !v.is_null())
        .take(4)
        .map(|(k, v)| format!("{k}={}", v.as_str().map(String::from).unwrap_or_else(|| v.to_string())))
        .collect::<Vec<_>>()
        .join(" · ")
}

fn csv_cell(s: &str) -> String {
    format!("\"{}\"", s.replace('"', "\"\""))
}

#[component]
pub fn Alerts() -> impl IntoView {
    let query = use_query_map();
    let q = RwSignal::new(String::new());
    let rule = RwSignal::new(query.get_untracked().get("rule").unwrap_or_default());
    let status = RwSignal::new(String::new());
    let from = RwSignal::new("now-24h".to_string());
    let page = RwSignal::new(0u64);
    let size = 50u64;
    let applied_q = RwSignal::new(String::new());
    // Debounced search text.
    Effect::new(move |_| {
        let v = q.get();
        set_timeout(move || if q.get_untracked() == v { applied_q.set(v.clone()); page.set(0); }, std::time::Duration::from_millis(350));
    });
    let list = load(move || {
        let mut p = format!("/alerts?size={size}&offset={}&from={}", page.get() * size, enc(&from.get()));
        if !rule.get().is_empty() {
            p.push_str(&format!("&rule={}", enc(&rule.get())));
        }
        if !status.get().is_empty() {
            p.push_str(&format!("&sent={}", status.get()));
        }
        if !applied_q.get().is_empty() {
            p.push_str(&format!("&q={}", enc(&applied_q.get())));
        }
        Some(p)
    });
    let rules = load(|| Some("/rules".into()));
    let selected = RwSignal::new(query.get_untracked().get("id"));
    let detail = load(move || selected.get().map(|id| format!("/alert?id={}", enc(&id))));
    let navigate = use_navigate();
    let silence_open = RwSignal::new(false);
    let silence_rule = RwSignal::new(String::new());
    let silence_qk = RwSignal::new(String::new());

    let data = move || list.ok().unwrap_or(Value::Null);
    let alerts = move || arr(&data(), "alerts");
    let total = move || data()["total"].as_u64().unwrap_or(0);
    let rule_path = move |name: &str| rules.ok().and_then(|v| arr(&v, "rules").into_iter().find(|r| r["name"] == name).map(|r| (s(&r, "path"), s(&r, "query_key"))));

    let export_csv = move |_| {
        let mut out = String::from("alert_time,rule_name,alert_sent,alerters_sent,alert_exception,match\n");
        for a in alerts() {
            out.push_str(&[s(&a, "alert_time"), s(&a, "rule_name"), s(&a, "alert_sent"), a["alerters_sent"].to_string(), s(&a, "alert_exception"), a["match_body"].to_string()].iter().map(|c| csv_cell(c)).collect::<Vec<_>>().join(","));
            out.push('\n');
        }
        download("alerts.csv", "text/csv", &out);
    };
    let export_json = move |_| download("alerts.json", "application/json", &serde_json::to_string_pretty(&alerts()).unwrap_or_default());

    view! {
        <div class="page">
            <div class="card">
                <div class="card-head wrap gap-2">
                    <div class="input-icon fill" style="min-width: calc(var(--spacing-12) * 5)">
                        <Icon name="search" size=16/>
                        <input class="input" type="search" placeholder=move || t("alerts.search") prop:value=move || q.get() on:input=move |e| q.set(event_target_value(&e))/>
                    </div>
                    <select class="select" aria-label=move || t("alerts.rule") on:change=move |e| { rule.set(event_target_value(&e)); page.set(0); } prop:value=move || rule.get()>
                        <option value="">{move || t("alerts.all_rules")}</option>
                        {move || arr(&data(), "rules").into_iter().map(|r| {
                            let n = s(&r, "name");
                            view! { <option value=n.clone()>{format!("{n} ({})", num(r["count"].as_f64().unwrap_or(0.0)))}</option> }
                        }).collect_view()}
                    </select>
                    <select class="select" aria-label=move || t("alerts.status") on:change=move |e| { status.set(event_target_value(&e)); page.set(0); }>
                        <option value="">{move || t("alerts.all_status")}</option>
                        <option value="true">{move || t("alert.sent")}</option>
                        <option value="false">{move || t("alert.failed")}</option>
                    </select>
                    <select class="select" aria-label=move || t("alerts.period") on:change=move |e| { from.set(event_target_value(&e)); page.set(0); }>
                        <option value="now-1h">{move || t("range.1h")}</option>
                        <option value="now-24h" selected>{move || t("range.24h")}</option>
                        <option value="now-7d">{move || t("range.7d")}</option>
                        <option value="now-30d">{move || t("range.30d")}</option>
                        <option value="now-365d">{move || t("range.1y")}</option>
                    </select>
                    <button class="btn ghost icon" title=move || t("refresh") on:click=move |_| list.refresh()><Icon name="refresh"/></button>
                    <button class="btn outline sm" on:click=export_csv><Icon name="download" size=16/>"CSV"</button>
                    <button class="btn outline sm" on:click=export_json><Icon name="download" size=16/>"JSON"</button>
                </div>
                {move || state_view(&list)}
                {move || (list.ok().is_some() && alerts().is_empty()).then(|| view! {
                    <Empty icon="bell" title=Signal::derive(|| t("alerts.none").to_string()) text=Signal::derive(|| t("alerts.none_text").to_string())/>
                })}
                <Show when=move || !alerts().is_empty()>
                    <div class="table-wrap">
                        <table class="table">
                            <thead><tr>
                                <th>{move || t("alerts.time")}</th>
                                <th>{move || t("alerts.rule")}</th>
                                <th>{move || t("alerts.status")}</th>
                                <th>{move || t("alerts.alerters")}</th>
                                <th>{move || t("llm.verdict")}</th>
                                <th>{move || t("alerts.match")}</th>
                            </tr></thead>
                            <tbody>
                                {move || alerts().into_iter().map(|a| {
                                    let id = s(&a, "_id");
                                    let id2 = id.clone();
                                    let sent = a["alert_sent"] == Value::Bool(true);
                                    let child = !a["aggregate_id"].is_null();
                                    let retries = a["retry_count"].as_u64().unwrap_or(0);
                                    let alerters: Vec<String> = a["alerters_sent"].as_array().map(|x| x.iter().filter_map(|v| v.as_str().map(String::from)).collect()).unwrap_or_else(|| a["alert_info"]["type"].as_str().map(|t| vec![t.to_string()]).unwrap_or_default());
                                    view! {
                                        <tr class="is-clickable" class:is-selected=move || selected.get().as_deref() == Some(id2.as_str()) on:click=move |_| selected.set(Some(id.clone()))>
                                            <td class="num" title=when(&s(&a, "alert_time"))>{ago(&s(&a, "alert_time"))}</td>
                                            <td class="label">{s(&a, "rule_name")}</td>
                                            <td>{if child { view! { <Badge label=t("alert.grouped").to_string() variant="purple".to_string()/> }.into_any() }
                                                else if sent { view! { <Badge label=t("alert.sent").to_string() variant="success".to_string()/> }.into_any() }
                                                else { view! { <Badge label={if retries > 0 { format!("{} · {retries}×", t("alert.failed")) } else { t("alert.pending").to_string() }} variant="error".to_string()/> }.into_any() }}</td>
                                            <td><div class="hstack gap-1 wrap">{alerters.into_iter().map(|x| view! { <span class="token">{x}</span> }).collect_view()}</div></td>
                                            <td>{a["match_body"]["llm"]["verdict"].as_str().map(|v| view! { <Badge label=verdict_label(v) variant=verdict_variant(v).to_string()/> })}</td>
                                            <td class="supporting secondary truncate" style="max-width: calc(var(--spacing-12) * 9)">{match_summary(&a["match_body"])}</td>
                                        </tr>
                                    }
                                }).collect_view()}
                            </tbody>
                        </table>
                    </div>
                    <div class="hstack between pad-4">
                        <span class="supporting secondary">{move || format!("{} – {} / {}", page.get() * size + 1, (page.get() * size + alerts().len() as u64), num(total() as f64))}</span>
                        <div class="hstack gap-2">
                            <button class="btn outline sm" disabled=move || page.get() == 0 on:click=move |_| page.update(|p| *p -= 1)><Icon name="chevron-left" size=16/>{move || t("prev")}</button>
                            <button class="btn outline sm" disabled=move || { (page.get() + 1) * size >= total() } on:click=move |_| page.update(|p| *p += 1)>{move || t("next")}<Icon name="chevron-right" size=16/></button>
                        </div>
                    </div>
                </Show>
            </div>
        </div>
        <Show when=move || selected.get().is_some()>
            <div class="scrim drawer-scrim" on:click=move |_| selected.set(None)>
                <aside class="drawer" role="dialog" aria-modal="true" on:click=|e| e.stop_propagation()>
                    <div class="dialog-head" style="border-block-end: var(--border-width) solid var(--color-border)">
                        <Icon name="bell"/>
                        <div class="h3 fill truncate">{move || detail.ok().map(|d| s(&d["alert"], "rule_name")).unwrap_or_default()}</div>
                        <button class="btn ghost icon sm" aria-label=move || t("close") on:click=move |_| selected.set(None)><Icon name="x"/></button>
                    </div>
                    <div class="drawer-body">
                        {move || state_view(&detail)}
                        {
                            let navigate = navigate.clone();
                            move || detail.ok().map(|d| {
                                let a = d["alert"].clone();
                                let children = arr(&d, "children");
                                let name = s(&a, "rule_name");
                                let found = rule_path(&name);
                                let navigate = navigate.clone();
                                let body_json = serde_json::to_string_pretty(&a["match_body"]).unwrap_or_default();
                                let body_json2 = body_json.clone();
                                let qk_value = found.as_ref().and_then(|(_, qk)| (!qk.is_empty()).then(|| s(&a["match_body"], qk))).unwrap_or_default();
                                let sent = a["alert_sent"] == Value::Bool(true);
                                view! {
                                    <div class="hstack gap-2 wrap">
                                        {if sent { view! { <Badge label=t("alert.sent").to_string() variant="success".to_string()/> }.into_any() } else { view! { <Badge label=t("alert.failed").to_string() variant="error".to_string()/> }.into_any() }}
                                        {(!children.is_empty()).then(|| view! { <Badge label=format!("+{} {}", children.len(), t("alert.grouped_n")) variant="purple".to_string()/> })}
                                    </div>
                                    <div class="hstack gap-2 wrap">
                                        {found.clone().map(|(path, _)| {
                                            let p2 = path.clone();
                                            let navigate = navigate.clone();
                                            view! {
                                                <button class="btn outline sm" on:click=move |_| navigate(&format!("/rules/edit?path={}", enc(&p2)), Default::default())><Icon name="edit" size=16/>{t("alerts.open_rule")}</button>
                                                <button class="btn outline sm admin-only" on:click=move |_| { silence_rule.set(path.clone()); silence_qk.set(qk_value.clone()); silence_open.set(true); }><Icon name="bell-off" size=16/>{t("alerts.silence")}</button>
                                            }
                                        })}
                                        <button class="btn outline sm" on:click=move |_| copy(&body_json2)><Icon name="copy" size=16/>{t("copy")}</button>
                                    </div>
                                    <dl class="kv">
                                        <dt>{t("alerts.time")}</dt><dd>{when(&s(&a, "alert_time"))}</dd>
                                        <dt>{t("alerts.match_time")}</dt><dd>{when(&s(&a, "match_time"))}</dd>
                                        <dt>{t("alerts.alerters")}</dt><dd>{a["alerters_sent"].as_array().map(|x| x.iter().filter_map(|v| v.as_str()).collect::<Vec<_>>().join(", ")).unwrap_or_else(|| s(&a["alert_info"], "type"))}</dd>
                                        <dt>{t("alerts.retries")}</dt><dd>{a["retry_count"].as_u64().unwrap_or(0)}</dd>
                                        <dt>"ID"</dt><dd class="mono">{s(&a, "_id")}</dd>
                                    </dl>
                                    {(!s(&a, "alert_exception").is_empty()).then(|| view! { <crate::ui::Banner variant="error" text=s(&a, "alert_exception")/> })}
                                    {a["match_body"]["llm"].is_object().then(|| view! {
                                        <div class="vstack gap-2">
                                            <span class="label">{t("nav.llm")}</span>
                                            <Analysis llm=a["match_body"]["llm"].clone()/>
                                        </div>
                                    })}
                                    <div class="vstack gap-2">
                                        <span class="label">{t("alerts.match")}</span>
                                        <pre class="code-block">{body_json}</pre>
                                    </div>
                                    {(!children.is_empty()).then(|| view! {
                                        <div class="vstack gap-2">
                                            <span class="label">{t("alert.grouped_n")}</span>
                                            {children.iter().map(|c| view! { <div class="hstack gap-2 supporting"><Dot variant="info".to_string()/><span class="fill truncate">{match_summary(&c["match_body"])}</span><span class="secondary">{ago(&s(c, "@timestamp"))}</span></div> }).collect_view()}
                                        </div>
                                    })}
                                }
                            })
                        }
                    </div>
                </aside>
            </div>
        </Show>
        <SilenceDialog open=silence_open path=silence_rule qk=silence_qk on_done=move || {}/>
    }
}
