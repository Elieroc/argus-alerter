//! Alerts (Astryx `Inbox Table` + `Incident Console`): filters kept in the URL, paginated table with selection,
//! bulk triage and cases, and the alert drawer.

use crate::api::{enc, load};
use crate::i18n::t;
use crate::pages::alert_view::AlertDrawer;
use crate::pages::llm::{verdict_label, verdict_variant};
use crate::pages::triage::{CaseDialog, TRIAGE, alert_triage, set_triage, triage_icon, triage_label, triage_variant};
use crate::ui::{Badge, Empty, Icon, ago, arr, download, num, s, state_view, when};
use leptos::prelude::*;
use leptos_router::NavigateOptions;
use leptos_router::hooks::{use_navigate, use_query_map};
use serde_json::Value;
use std::collections::BTreeSet;

/// A short line from the match: a few of its fields.
pub fn match_summary(m: &Value) -> String {
    let Some(o) = m.as_object() else { return String::new() };
    o.iter()
        .filter(|(k, v)| !k.starts_with('_') && *k != "@timestamp" && *k != "llm" && !v.is_object() && !v.is_array() && !v.is_null())
        .take(4)
        .map(|(k, v)| format!("{k}={}", v.as_str().map(String::from).unwrap_or_else(|| v.to_string())))
        .collect::<Vec<_>>()
        .join(" · ")
}

fn csv_cell(s: &str) -> String {
    format!("\"{}\"", s.replace('"', "\"\""))
}

/// The filters of the page, in the URL query string.
const KEYS: [&str; 9] = ["q", "rule", "sent", "from", "triage", "verdict", "case", "technique", "entity"];
const VERDICTS: [&str; 5] = ["true_positive", "needs_review", "benign_true_positive", "false_positive", "none"];

#[component]
pub fn Alerts() -> impl IntoView {
    let query = use_query_map();
    let init = query.get_untracked();
    let filters: Vec<(&'static str, RwSignal<String>)> = KEYS.iter().map(|k| (*k, RwSignal::new(init.get(k).unwrap_or_default()))).collect();
    let get = |k: &str| filters.iter().find(|(n, _)| *n == k).map(|(_, s)| *s).expect("filter");
    let (q, rule, sent, from, triage, verdict, case, technique, entity) = (get("q"), get("rule"), get("sent"), get("from"), get("triage"), get("verdict"), get("case"), get("technique"), get("entity"));
    // Default view: the alerts still to triage. `triage=all` in the URL shows every triage status.
    match init.get("triage").as_deref() {
        None => triage.set("new".into()),
        Some("all") => triage.set(String::new()),
        _ => {}
    }
    if from.get_untracked().is_empty() {
        from.set("now-24h".into());
    }
    let page = RwSignal::new(0u64);
    let size = 50u64;
    let applied_q = RwSignal::new(q.get_untracked());
    // Debounced search text.
    Effect::new(move |_| {
        let v = q.get();
        set_timeout(move || if q.get_untracked() == v && applied_q.get_untracked() != v { applied_q.set(v.clone()); page.set(0); }, std::time::Duration::from_millis(350));
    });
    let filters = StoredValue::new(filters);
    // The filters go to the URL (replace, no history entry) so a view can be shared or reloaded.
    let navigate = use_navigate();
    Effect::new(move |_| {
        let qs: Vec<String> = filters.with_value(|f| f.iter().filter_map(|(k, s)| {
            let v = if *k == "q" { applied_q.get() } else { s.get() };
            match (*k, v.as_str()) {
                ("triage", "") => Some("triage=all".to_string()),
                ("triage", "new") | ("from", "now-24h") | (_, "") => None,
                _ => Some(format!("{k}={}", enc(&v))),
            }
        }).collect());
        let url = if qs.is_empty() { "/alerts".to_string() } else { format!("/alerts?{}", qs.join("&")) };
        navigate(&url, NavigateOptions { replace: true, scroll: false, ..Default::default() });
    });
    let list = load(move || {
        let mut p = format!("/alerts?size={size}&offset={}&from={}", page.get() * size, enc(&from.get()));
        for (k, v) in [("rule", rule.get()), ("sent", sent.get()), ("triage", triage.get()), ("verdict", verdict.get()), ("case", case.get()), ("technique", technique.get()), ("entity", entity.get()), ("q", applied_q.get())] {
            if !v.is_empty() {
                p.push_str(&format!("&{k}={}", enc(&v)));
            }
        }
        Some(p)
    });
    let selected = RwSignal::new(query.get_untracked().get("id"));
    let sel: RwSignal<BTreeSet<String>> = RwSignal::new(BTreeSet::new());
    let last_click = RwSignal::new(None::<usize>);
    let case_open = RwSignal::new(false);

    let data = move || list.ok().unwrap_or(Value::Null);
    let alerts = move || arr(&data(), "alerts");
    let total = move || data()["total"].as_u64().unwrap_or(0);
    let order = Signal::derive(move || alerts().iter().map(|a| s(a, "_id")).collect::<Vec<_>>());
    let count_of = move |k: &str, name: &str| arr(&data(), k).iter().find(|b| b["name"] == name).and_then(|b| b["count"].as_u64());
    let refresh = Callback::new(move |_| list.refresh());
    let after_bulk = Callback::new(move |_| {
        sel.set(BTreeSet::new());
        list.refresh();
    });
    let on_filter = Callback::new(move |(k, v): (String, String)| {
        match k.as_str() {
            "rule" => rule.set(v),
            "technique" => technique.set(v),
            "entity" => entity.set(v),
            _ => {}
        }
        page.set(0);
    });
    let reset = move |_| {
        for s in [q, rule, sent, verdict, case, technique, entity] {
            s.set(String::new());
        }
        triage.set("new".into());
        applied_q.set(String::new());
        page.set(0);
    };
    let active = move || [rule, sent, verdict, case, technique, entity].iter().any(|s| !s.get().is_empty()) || triage.get() != "new" || !applied_q.get().is_empty();
    let sel_ids = Signal::derive(move || sel.get().into_iter().collect::<Vec<_>>());
    let suggested = Signal::derive(move || {
        let chosen = sel.get();
        let picked: Vec<Value> = alerts().into_iter().filter(|a| chosen.contains(&s(a, "_id"))).collect();
        let rules: BTreeSet<String> = picked.iter().map(|a| s(a, "rule_name")).collect();
        match picked.first() {
            Some(a) if rules.len() == 1 && !s(a, "alert_subject").is_empty() => s(a, "alert_subject"),
            _ => rules.into_iter().collect::<Vec<_>>().join(", "),
        }
    });

    let export_csv = move |_| {
        let mut out = String::from("alert_time,rule_name,alert_subject,alert_sent,triage,llm_verdict,case_id,alert_exception,match\n");
        for a in alerts() {
            out.push_str(&[s(&a, "alert_time"), s(&a, "rule_name"), s(&a, "alert_subject"), s(&a, "alert_sent"), alert_triage(&a), s(&a["match_body"]["llm"], "verdict"), s(&a, "case_id"), s(&a, "alert_exception"), a["match_body"].to_string()].iter().map(|c| csv_cell(c)).collect::<Vec<_>>().join(","));
            out.push('\n');
        }
        download("alerts.csv", "text/csv", &out);
    };
    let export_json = move |_| download("alerts.json", "application/json", &serde_json::to_string_pretty(&alerts()).unwrap_or_default());
    // A select bound to a filter; `opts` are (value, label).
    let select = move |sig: RwSignal<String>, aria: &'static str, all: &'static str, opts: Box<dyn Fn() -> Vec<(String, String)> + Send + Sync>| {
        view! {
            <select class="select" class:is-active=move || !sig.get().is_empty() aria-label=move || t(aria) on:change=move |e| { sig.set(event_target_value(&e)); page.set(0); } prop:value=move || sig.get()>
                <option value="">{move || t(all)}</option>
                {move || {
                    let mut o = opts();
                    let cur = sig.get();
                    if !cur.is_empty() && !o.iter().any(|(v, _)| *v == cur) {
                        o.push((cur.clone(), cur.clone()));
                    }
                    o.into_iter().map(|(v, l)| { let v2 = v.clone(); view! { <option value=v selected=move || sig.get() == v2>{l}</option> } }).collect_view()
                }}
            </select>
        }
    };
    let with_count = move |label: String, n: Option<u64>| match n { Some(n) => format!("{label} ({})", num(n as f64)), None => label };

    view! {
        <div class="page">
            <div class="card">
                <div class="card-head wrap gap-2">
                    <div class="input-icon fill" style="min-width: calc(var(--spacing-12) * 5)">
                        <Icon name="search" size=16/>
                        <input class="input" type="search" placeholder=move || t("alerts.search") prop:value=move || q.get() on:input=move |e| q.set(event_target_value(&e))/>
                    </div>
                    <select class="select" aria-label=move || t("alerts.period") on:change=move |e| { from.set(event_target_value(&e)); page.set(0); } prop:value=move || from.get()>
                        {[("now-1h", "range.1h"), ("now-24h", "range.24h"), ("now-7d", "range.7d"), ("now-30d", "range.30d"), ("now-365d", "range.1y")].into_iter().map(|(v, l)| view! { <option value=v selected=move || from.get() == v>{move || t(l)}</option> }).collect_view()}
                    </select>
                    <button class="btn ghost icon" title=move || t("refresh") on:click=move |_| list.refresh()><Icon name="refresh"/></button>
                    <button class="btn outline sm" on:click=export_csv><Icon name="download" size=16/>"CSV"</button>
                    <button class="btn outline sm" on:click=export_json><Icon name="download" size=16/>"JSON"</button>
                </div>
                <div class="filter-bar">
                    <Icon name="filter" size=16/>
                    {select(triage, "triage.title", "triage.all", Box::new(move || TRIAGE.iter().map(|v| (v.to_string(), with_count(triage_label(v), count_of("triage", v)))).collect()))}
                    {select(verdict, "llm.verdict", "alerts.all_verdicts", Box::new(move || VERDICTS.iter().map(|v| (v.to_string(), with_count(verdict_label(if *v == "none" { "" } else { v }), count_of("verdicts", v)))).collect()))}
                    {select(rule, "alerts.rule", "alerts.all_rules", Box::new(move || arr(&data(), "rules").iter().map(|r| (s(r, "name"), with_count(s(r, "name"), r["count"].as_u64()))).collect()))}
                    {select(technique, "alert.attack", "alerts.all_techniques", Box::new(move || arr(&data(), "techniques").iter().map(|r| (s(r, "name"), with_count(s(r, "name"), r["count"].as_u64()))).collect()))}
                    {select(case, "case.title_short", "alerts.any_case", Box::new(move || vec![("none".into(), t("alerts.no_case").into()), ("any".into(), with_count(t("alerts.in_case").into(), data()["in_case"].as_u64()))]))}
                    {select(sent, "alerts.status", "alerts.all_status", Box::new(move || vec![("true".into(), t("alert.sent").into()), ("false".into(), t("alert.failed").into())]))}
                    <div class="input-icon" style="width: calc(var(--spacing-12) * 4)">
                        <Icon name="user" size=16/>
                        <input class="input" class:is-active=move || !entity.get().is_empty() placeholder=move || t("alerts.entity") prop:value=move || entity.get() on:change=move |e| { entity.set(event_target_value(&e).trim().to_string()); page.set(0); }/>
                    </div>
                    <Show when=active>
                        <button class="btn ghost sm" on:click=reset><Icon name="x" size=14/>{move || t("alerts.clear_filters")}</button>
                    </Show>
                </div>
                <Show when=move || !sel.get().is_empty()>
                    <div class="bulk-bar admin-only">
                        <span class="label">{move || format!("{} {}", sel.get().len(), t("alerts.selected"))}</span>
                        <div class="hstack gap-1 wrap fill">
                            {["false_positive", "benign_true_positive", "true_positive", "acknowledged", "new"].into_iter().map(|st| view! {
                                <button class="btn outline sm" on:click=move |_| set_triage(sel.get_untracked().into_iter().collect(), st, after_bulk)><Icon name=triage_icon(st) size=14/>{move || triage_label(st)}</button>
                            }).collect_view()}
                            <button class="btn primary sm" on:click=move |_| case_open.set(true)><Icon name="folder" size=14/>{move || t("case.create_or_add")}</button>
                        </div>
                        <button class="btn ghost sm" on:click=move |_| sel.set(BTreeSet::new())><Icon name="x" size=14/>{move || t("alerts.unselect")}</button>
                    </div>
                </Show>
                {move || state_view(&list)}
                {move || (list.ok().is_some() && alerts().is_empty()).then(|| view! {
                    <Empty icon="bell" title=Signal::derive(|| t("alerts.none").to_string()) text=Signal::derive(|| t("alerts.none_text").to_string())/>
                })}
                <Show when=move || !alerts().is_empty()>
                    <div class="table-wrap">
                        <table class="table alerts-table">
                            <thead><tr>
                                <th class="col-check admin-only">
                                    <input type="checkbox" aria-label=move || t("alerts.select_page")
                                        prop:checked=move || { let s2 = sel.get(); !order.get().is_empty() && order.get().iter().all(|i| s2.contains(i)) }
                                        on:change=move |e| { let on = event_target_checked(&e); sel.update(|s2| for i in order.get_untracked() { if on { s2.insert(i); } else { s2.remove(&i); } }); }/>
                                </th>
                                <th>{move || t("alerts.time")}</th>
                                <th>{move || t("alerts.alert")}</th>
                                <th>{move || t("triage.title")}</th>
                                <th>{move || t("llm.verdict")}</th>
                                <th>{move || t("alert.attack")}</th>
                                <th>{move || t("alert.entities")}</th>
                                <th>{move || t("alerts.status")}</th>
                            </tr></thead>
                            <tbody>
                                {move || alerts().into_iter().enumerate().map(|(idx, a)| {
                                    let id = s(&a, "_id");
                                    let (id2, id3, id4) = (id.clone(), id.clone(), id.clone());
                                    let sent = a["alert_sent"] == Value::Bool(true);
                                    let child = !a["aggregate_id"].is_null();
                                    let retries = a["retry_count"].as_u64().unwrap_or(0);
                                    let tri = alert_triage(&a);
                                    let in_case = !s(&a, "case_id").is_empty();
                                    let techniques: Vec<String> = a["mitre_attack"]["techniques"].as_array().into_iter().flatten().filter_map(|v| v.as_str().map(String::from)).collect();
                                    let risks: Vec<String> = arr(&a, "risk_objects").iter().map(|r| s(r, "value")).collect::<BTreeSet<_>>().into_iter().collect();
                                    let subject = s(&a, "alert_subject");
                                    let rule_name = s(&a, "rule_name");
                                    view! {
                                        <tr class="is-clickable" class:is-selected=move || selected.get().as_deref() == Some(id2.as_str()) class:is-checked=move || sel.with(|s2| s2.contains(&id3))
                                            class:is-done=matches!(tri.as_str(), "false_positive" | "benign_true_positive")
                                            on:click=move |_| selected.set(Some(id.clone()))>
                                            <td class="col-check admin-only" on:click=|e| e.stop_propagation()>
                                                <input type="checkbox" prop:checked={ let i = id4.clone(); move || sel.with(|s2| s2.contains(&i)) }
                                                    on:click=move |e| {
                                                        let on = event_target_checked(&e);
                                                        let ord = order.get_untracked();
                                                        // Shift-click selects the range from the last click.
                                                        let range = match last_click.get_untracked() { Some(l) if e.shift_key() => (l.min(idx)..=l.max(idx)).collect::<Vec<_>>(), _ => vec![idx] };
                                                        sel.update(|s2| for i in range { if let Some(x) = ord.get(i) { if on { s2.insert(x.clone()); } else { s2.remove(x); } } });
                                                        last_click.set(Some(idx));
                                                    }/>
                                            </td>
                                            <td class="num" title=when(&s(&a, "alert_time"))>{ago(&s(&a, "alert_time"))}</td>
                                            <td class="alert-cell">{
                                                if subject.is_empty() {
                                                    view! { <span class="label">{rule_name}</span> }.into_any()
                                                } else {
                                                    let tip = subject.clone(); view! { <div class="vstack" title=tip><span class="alert-subject">{subject}</span><span class="supporting secondary truncate">{rule_name}</span></div> }.into_any()
                                                }
                                            }</td>
                                            <td class="row-break"></td>
                                            <td><div class="hstack gap-1">
                                                {(tri != "new").then(|| view! { <Badge label=triage_label(&tri) variant=triage_variant(&tri).to_string()/> })}
                                                {in_case.then(|| view! { <span class="badge purple" title=move || t("case.title_short")><Icon name="folder" size=12/></span> })}
                                            </div></td>
                                            <td>{a["match_body"]["llm"]["verdict"].as_str().map(|v| view! { <Badge label=verdict_label(v) variant=verdict_variant(v).to_string()/> })}</td>
                                            <td><div class="hstack gap-1 wrap">{techniques.into_iter().take(3).map(|x| view! { <span class="token mono">{x}</span> }).collect_view()}</div></td>
                                            <td class="supporting truncate" style="max-width: calc(var(--spacing-12) * 4)">{risks.join(", ")}</td>
                                            <td>{if child { view! { <span title=move || t("alert.grouped")><Badge label="∑".to_string() variant="purple".to_string()/></span> }.into_any() }
                                                else if sent { view! { <span class="t-success" title=move || t("alert.sent")><Icon name="check" size=16/></span> }.into_any() }
                                                else { view! { <Badge label={if retries > 0 { format!("{} · {retries}×", t("alert.failed")) } else { t("alert.pending").to_string() }} variant="error".to_string()/> }.into_any() }}</td>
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
        <AlertDrawer selected=selected order=order changed=refresh on_filter=on_filter/>
        <CaseDialog open=case_open ids=sel_ids suggested=suggested done=after_bulk/>
    }
}
