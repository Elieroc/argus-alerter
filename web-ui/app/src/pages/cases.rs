//! Cases: the list (status, severity, search) and one case: the threat it describes (rules, ATT&CK, observables,
//! first and last seen), its alerts, its observables and its timeline.

use crate::api::{self, enc, load};
use crate::i18n::t;
use crate::pages::alert_view::AlertDrawer;
use crate::pages::llm::{verdict_label, verdict_variant};
use crate::pages::triage::{CASE_STATUS, CaseDialog, SEVERITY, alert_triage, case_status_variant, set_triage, severity_variant, triage_icon, triage_label, triage_variant};
use crate::ui::{Badge, Dialog, Empty, Icon, ago, arr, copy, err_toast, num, ok_toast, s, state_view, when};
use leptos::prelude::*;
use leptos::task::spawn_local;
use leptos_router::components::A;
use leptos_router::hooks::{use_navigate, use_query_map};
use serde_json::{Value, json};
use std::collections::BTreeSet;

const VERDICTS: [&str; 4] = ["", "true_positive", "false_positive", "benign_true_positive"];
const OBS_TYPES: [&str; 8] = ["ip", "host", "user", "domain", "url", "hash", "email", "other"];

fn sev_label(v: &str) -> String {
    t(&format!("sev.{v}")).to_string()
}

fn status_label(v: &str) -> String {
    t(&format!("cstatus.{v}")).to_string()
}

fn case_verdict_label(v: &str) -> String {
    if v.is_empty() { t("case.undecided").to_string() } else { verdict_label(v) }
}

/// How long between two ISO times, in words.
fn span(a: &str, b: &str) -> String {
    match (crate::ui::parse_ms(a), crate::ui::parse_ms(b)) {
        (Some(x), Some(y)) => crate::ui::dur(((y - x) / 1000.0).abs()),
        _ => String::new(),
    }
}

#[component]
pub fn Cases() -> impl IntoView {
    let q = RwSignal::new(String::new());
    let applied = RwSignal::new(String::new());
    let view_status = RwSignal::new("active".to_string());
    let severity = RwSignal::new(String::new());
    let page = RwSignal::new(0u64);
    let size = 50u64;
    let new_open = RwSignal::new(false);
    Effect::new(move |_| {
        let v = q.get();
        set_timeout(move || if q.get_untracked() == v { applied.set(v.clone()); page.set(0); }, std::time::Duration::from_millis(300));
    });
    let list = load(move || {
        let status = match view_status.get().as_str() { "active" => "open,in_progress", "closed" => "closed", _ => "" };
        Some(format!("/cases?size={size}&offset={}&status={status}&severity={}&q={}", page.get() * size, enc(&severity.get()), enc(&applied.get())))
    });
    // The counts per status, whatever the filters.
    let counts = load(|| Some("/cases?size=0".to_string()));
    let data = move || list.ok().unwrap_or(Value::Null);
    let cases = move || arr(&data(), "cases");
    let total = move || data()["total"].as_u64().unwrap_or(0);
    let count = move |k: &str| counts.ok().and_then(|v| v["by_status"][k].as_u64()).unwrap_or(0);
    let nav = StoredValue::new(use_navigate());
    let done = Callback::new(move |_| { list.refresh(); counts.refresh(); });
    view! {
        <div class="page">
            <div class="grid grid-3 case-tiles">
                {[("open", "info"), ("in_progress", "warning"), ("closed", "neutral")].into_iter().map(|(k, v)| view! {
                    <button class="card tile is-interactive tile-button" on:click=move |_| { view_status.set(if k == "closed" { "closed".into() } else { "active".into() }); page.set(0); }>
                        <div class="tile-top"><crate::ui::Dot variant=v.to_string()/><span class="label">{move || status_label(k)}</span></div>
                        <div class="display-sm">{move || num(count(k) as f64)}</div>
                    </button>
                }).collect_view()}
            </div>
            <div class="card">
                <div class="card-head wrap gap-2">
                    <div class="input-icon fill" style="min-width: calc(var(--spacing-12) * 5)">
                        <Icon name="search" size=16/>
                        <input class="input" type="search" placeholder=move || t("case.search") prop:value=move || q.get() on:input=move |e| q.set(event_target_value(&e))/>
                    </div>
                    <crate::ui::Segmented options=vec![("active", "case.view_active"), ("closed", "cstatus.closed"), ("all", "case.view_all")] value=view_status/>
                    <select class="select" aria-label=move || t("case.severity") on:change=move |e| { severity.set(event_target_value(&e)); page.set(0); }>
                        <option value="">{move || t("case.all_severities")}</option>
                        {SEVERITY.into_iter().rev().map(|v| view! { <option value=v>{move || sev_label(v)}</option> }).collect_view()}
                    </select>
                    <button class="btn ghost icon" title=move || t("refresh") on:click=move |_| { list.refresh(); counts.refresh(); }><Icon name="refresh"/></button>
                    <button class="btn primary sm admin-only" on:click=move |_| new_open.set(true)><Icon name="plus" size=16/>{move || t("case.new")}</button>
                </div>
                {move || state_view(&list)}
                {move || (list.ok().is_some() && cases().is_empty()).then(|| view! {
                    <Empty icon="folder" title=Signal::derive(|| t("case.none").to_string()) text=Signal::derive(|| t("case.none_text").to_string())/>
                })}
                <Show when=move || !cases().is_empty()>
                    <div class="table-wrap">
                        <table class="table cases-table">
                            <thead><tr>
                                <th>"#"</th>
                                <th>{move || t("case.title")}</th>
                                <th>{move || t("case.severity")}</th>
                                <th>{move || t("case.status")}</th>
                                <th>{move || t("case.verdict")}</th>
                                <th class="num">{move || t("nav.alerts")}</th>
                                <th>{move || t("alert.attack")}</th>
                                <th>{move || t("case.assignee")}</th>
                                <th>{move || t("case.updated")}</th>
                            </tr></thead>
                            <tbody>
                                {move || cases().into_iter().map(|c| {
                                    let id = s(&c, "_id");
                                                                        let sev = s(&c, "severity");
                                    let st = s(&c, "status");
                                    let verdict = s(&c, "verdict");
                                    let techniques: Vec<String> = c["mitre"]["techniques"].as_array().into_iter().flatten().filter_map(|v| v.as_str().map(String::from)).collect();
                                    let tags: Vec<String> = c["tags"].as_array().into_iter().flatten().filter_map(|v| v.as_str().map(String::from)).collect();
                                    view! {
                                        <tr class="is-clickable" on:click=move |_| nav.with_value(|n| n(&format!("/cases/view?id={}", enc(&id)), Default::default()))>
                                            <td class="num secondary case-num">{format!("#{}", c["number"])}</td>
                                            <td class="case-title">
                                                <div class="vstack">
                                                    <span class="alert-subject">{s(&c, "title")}</span>
                                                    <div class="hstack gap-1 wrap">
                                                        {tags.into_iter().map(|x| view! { <span class="token">{x}</span> }).collect_view()}
                                                        <span class="supporting secondary truncate">{c["rules"].as_array().map(|r| r.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>().join(", ")).unwrap_or_default()}</span>
                                                    </div>
                                                </div>
                                            </td>
                                            <td class="row-break"></td>
                                            <td><Badge label=sev_label(&sev) variant=severity_variant(&sev).to_string()/></td>
                                            <td><Badge label=status_label(&st) variant=case_status_variant(&st).to_string()/></td>
                                            <td>{(!verdict.is_empty()).then(|| view! { <Badge label=verdict_label(&verdict) variant=verdict_variant(&verdict).to_string()/> })}</td>
                                            <td class="num"><span class="hstack gap-1 end"><Icon name="bell" size=14/>{c["alert_count"].as_u64().unwrap_or(0)}</span></td>
                                            <td><div class="hstack gap-1 wrap">{techniques.into_iter().take(3).map(|x| view! { <span class="token mono">{x}</span> }).collect_view()}</div></td>
                                            <td>{s(&c, "assignee")}</td>
                                            <td class="num case-when" title=when(&s(&c, "updated_at"))>{ago(&s(&c, "updated_at"))}</td>
                                        </tr>
                                    }
                                }).collect_view()}
                            </tbody>
                        </table>
                    </div>
                    <div class="hstack between pad-4">
                        <span class="supporting secondary">{move || format!("{} – {} / {}", page.get() * size + 1, page.get() * size + cases().len() as u64, num(total() as f64))}</span>
                        <div class="hstack gap-2">
                            <button class="btn outline sm" disabled=move || page.get() == 0 on:click=move |_| page.update(|p| *p -= 1)><Icon name="chevron-left" size=16/>{move || t("prev")}</button>
                            <button class="btn outline sm" disabled=move || { (page.get() + 1) * size >= total() } on:click=move |_| page.update(|p| *p += 1)>{move || t("next")}<Icon name="chevron-right" size=16/></button>
                        </div>
                    </div>
                </Show>
            </div>
        </div>
        <CaseDialog open=new_open ids=Signal::derive(Vec::new) suggested=Signal::derive(String::new) done=done/>
    }
}

/// Sends a change of the case and reloads it.
fn change(path: &'static str, method: &'static str, body: Value, reload: Callback<()>) {
    spawn_local(async move {
        match api::send(method, path, &body).await {
            Ok(_) => reload.run(()),
            Err(e) => err_toast(e),
        }
    });
}

#[component]
pub fn CaseView() -> impl IntoView {
    let query = use_query_map();
    let id = Memo::new(move |_| query.get().get("id").unwrap_or_default());
    let detail = load(move || (!id.get().is_empty()).then(|| format!("/case?id={}", enc(&id.get()))));
    let tab = RwSignal::new("alerts".to_string());
    let reload = Callback::new(move |_| detail.refresh());
    let case = move || detail.ok().map(|d| d["case"].clone()).unwrap_or(Value::Null);
    let alerts = move || detail.ok().map(|d| arr(&d, "alerts")).unwrap_or_default();
    let field = move |k: &str| s(&case(), k);
    let set = move |k: &'static str, v: Value| change("/case", "PUT", json!({"id": id.get_untracked(), k: v}), reload);
    let editing = RwSignal::new(false);
    let title_edit = RwSignal::new(String::new());
    let desc_edit = RwSignal::new(None::<String>);
    let comment = RwSignal::new(String::new());
    let selected = RwSignal::new(None::<String>);
    let sel: RwSignal<BTreeSet<String>> = RwSignal::new(BTreeSet::new());
    let obs_type = RwSignal::new("ip".to_string());
    let obs_value = RwSignal::new(String::new());
    let delete_open = RwSignal::new(false);
    let nav = StoredValue::new(use_navigate());
    let order = Signal::derive(move || alerts().iter().map(|a| s(a, "_id")).collect::<Vec<_>>());
    let after_bulk = Callback::new(move |_| { sel.set(BTreeSet::new()); detail.refresh(); });
    let me = move || api::me().get().user;

    let send_comment = move || {
        let text = comment.get_untracked();
        if text.trim().is_empty() {
            return;
        }
        comment.set(String::new());
        change("/case/comment", "POST", json!({"id": id.get_untracked(), "text": text}), reload);
    };
    let remove_selected = move |_| {
        let ids: Vec<String> = sel.get_untracked().into_iter().collect();
        change("/case/alerts", "POST", json!({"id": id.get_untracked(), "remove": ids}), after_bulk);
    };
    let add_obs = move || {
        let v = obs_value.get_untracked();
        if v.trim().is_empty() {
            return;
        }
        obs_value.set(String::new());
        change("/case/observables", "POST", json!({"id": id.get_untracked(), "add": [{"type": obs_type.get_untracked(), "value": v.trim()}]}), reload);
    };
    let delete = {
                move || {
                        spawn_local(async move {
                match api::send("DELETE", &format!("/case?id={}", enc(&id.get_untracked())), &json!({})).await {
                    Ok(_) => {
                        ok_toast(t("case.deleted"));
                        nav.with_value(|n| n("/cases", Default::default()));
                    }
                    Err(e) => err_toast(e),
                }
            });
        }
    };
    let delete = StoredValue::new(delete);

    view! {
        <div class="page">
            <div class="hstack gap-2">
                <A href="/cases" attr:class="btn ghost sm"><Icon name="chevron-left" size=16/>{move || t("nav.cases")}</A>
            </div>
            {move || state_view(&detail)}
            <Show when=move || detail.ok().is_some()>
                <div class="card card-pad case-head">
                    <div class="hstack gap-3 wrap">
                        <span class="display-sm secondary">{move || format!("#{}", case()["number"])}</span>
                        <Show when=move || editing.get() fallback=move || view! {
                            <h2 class="h2 fill">{move || field("title")}</h2>
                            <button class="btn ghost icon sm admin-only" title=move || t("edit") on:click=move |_| { title_edit.set(field("title")); editing.set(true); }><Icon name="edit" size=16/></button>
                        }>
                            <input class="input fill" prop:value=move || title_edit.get() on:input=move |e| title_edit.set(event_target_value(&e))
                                on:keydown=move |e| if e.key() == "Enter" { set("title", json!(title_edit.get_untracked())); editing.set(false); } else if e.key() == "Escape" { editing.set(false); }/>
                            <button class="btn primary sm" on:click=move |_| { set("title", json!(title_edit.get_untracked())); editing.set(false); }><Icon name="check" size=16/></button>
                        </Show>
                    </div>
                    <div class="hstack gap-2 wrap">
                        {move || { let v = field("severity"); view! { <Badge label=format!("{} · {}", t("case.severity"), sev_label(&v)) variant=severity_variant(&v).to_string()/> } }}
                        {move || { let v = field("status"); view! { <Badge label=status_label(&v) variant=case_status_variant(&v).to_string()/> } }}
                        {move || { let v = field("verdict"); (!v.is_empty()).then(|| view! { <Badge label=verdict_label(&v) variant=verdict_variant(&v).to_string()/> }) }}
                        <span class="supporting secondary">{move || format!("{} {} · {} · {} {}", t("case.created_by"), field("created_by"), when(&field("created_at")), t("case.updated"), ago(&field("updated_at")))}</span>
                    </div>
                    <div class="case-controls admin-only">
                        <label class="field">
                            <span class="label">{move || t("case.status")}</span>
                            <select class="select" on:change=move |e| set("status", json!(event_target_value(&e)))>
                                {CASE_STATUS.into_iter().map(|v| view! { <option value=v selected=move || field("status") == v>{move || status_label(v)}</option> }).collect_view()}
                            </select>
                        </label>
                        <label class="field">
                            <span class="label">{move || t("case.severity")}</span>
                            <select class="select" on:change=move |e| set("severity", json!(event_target_value(&e)))>
                                {SEVERITY.into_iter().map(|v| view! { <option value=v selected=move || field("severity") == v>{move || sev_label(v)}</option> }).collect_view()}
                            </select>
                        </label>
                        <label class="field">
                            <span class="label">{move || t("case.verdict")}</span>
                            <select class="select" on:change=move |e| set("verdict", json!(event_target_value(&e)))>
                                {VERDICTS.into_iter().map(|v| view! { <option value=v selected=move || field("verdict") == v>{move || case_verdict_label(v)}</option> }).collect_view()}
                            </select>
                        </label>
                        <label class="field">
                            <span class="label">{move || t("case.assignee")}</span>
                            <div class="hstack gap-1">
                                <input class="input" prop:value=move || field("assignee") on:change=move |e| set("assignee", json!(event_target_value(&e)))/>
                                <button class="btn outline sm" title=move || t("case.take") on:click=move |_| set("assignee", json!(me()))><Icon name="user" size=14/></button>
                            </div>
                        </label>
                        <label class="field">
                            <span class="label">{move || t("case.tags")}</span>
                            <input class="input" placeholder="phishing, lateral…" prop:value=move || case()["tags"].as_array().map(|a| a.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>().join(", ")).unwrap_or_default()
                                on:change=move |e| set("tags", json!(event_target_value(&e).split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect::<Vec<_>>()))/>
                        </label>
                    </div>
                    <Show when=move || field("status") == "closed" && field("verdict").is_empty()>
                        <crate::ui::Banner variant="info" text=Signal::derive(|| t("case.closed_no_verdict").to_string())/>
                    </Show>
                </div>
                <div class="case-grid">
                    <div class="card case-main">
                        <div class="tabs pad-x" role="tablist">
                            <button role="tab" aria-selected=move || (tab.get() == "alerts").to_string() on:click=move |_| tab.set("alerts".into())>{move || format!("{} ({})", t("nav.alerts"), alerts().len())}</button>
                            <button role="tab" aria-selected=move || (tab.get() == "observables").to_string() on:click=move |_| tab.set("observables".into())>{move || format!("{} ({})", t("case.observables"), case()["observables"].as_array().map_or(0, Vec::len))}</button>
                            <button role="tab" aria-selected=move || (tab.get() == "timeline").to_string() on:click=move |_| tab.set("timeline".into())>{move || format!("{} ({})", t("case.timeline"), case()["timeline"].as_array().map_or(0, Vec::len))}</button>
                        </div>
                        {move || match tab.get().as_str() {
                            "observables" => view! {
                                <div class="card-body vstack gap-3">
                                    <div class="hstack gap-2 admin-only">
                                        <select class="select" on:change=move |e| obs_type.set(event_target_value(&e))>
                                            {OBS_TYPES.into_iter().map(|v| view! { <option value=v selected=move || obs_type.get() == v>{v}</option> }).collect_view()}
                                        </select>
                                        <input class="input fill" placeholder=move || t("case.obs_value") prop:value=move || obs_value.get() on:input=move |e| obs_value.set(event_target_value(&e)) on:keydown=move |e| if e.key() == "Enter" { add_obs() }/>
                                        <button class="btn outline sm" on:click=move |_| add_obs()><Icon name="plus" size=16/>{move || t("case.obs_add")}</button>
                                    </div>
                                    {move || {
                                        let list = arr(&case(), "observables");
                                        if list.is_empty() {
                                            return view! { <span class="supporting secondary">{t("case.no_observables")}</span> }.into_any();
                                        }
                                                                                view! {
                                            <table class="table">
                                                <thead><tr><th>{t("case.obs_type")}</th><th>{t("case.obs_value")}</th><th class="num">{t("nav.alerts")}</th><th>{t("case.obs_source")}</th><th></th></tr></thead>
                                                <tbody>
                                                    {list.into_iter().map(|o| {
                                                        let (ty, v) = (s(&o, "type"), s(&o, "value"));
                                                        let (v2, v3, ty2, v4) = (v.clone(), v.clone(), ty.clone(), v.clone());
                                                                                                                view! {
                                                            <tr>
                                                                <td><span class="badge neutral">{ty}</span></td>
                                                                <td class="mono">{v}</td>
                                                                <td class="num">{o["count"].as_u64().filter(|n| *n > 0).map(|n| n.to_string())}</td>
                                                                <td class="supporting secondary">{move || t(&format!("obs.{}", s(&o, "source")))}</td>
                                                                <td>
                                                                    <div class="hstack gap-1 end">
                                                                        <button class="btn ghost icon sm" title=move || t("copy") on:click=move |_| copy(&v2)><Icon name="copy" size=14/></button>
                                                                        <button class="btn ghost icon sm" title=move || t("case.obs_hunt") on:click=move |_| nav.with_value(|n| n(&format!("/alerts?from=now-30d&triage=all&q={}", enc(&v3)), Default::default()))><Icon name="search" size=14/></button>
                                                                        <button class="btn ghost icon sm admin-only" title=move || t("delete") on:click=move |_| change("/case/observables", "POST", json!({"id": id.get_untracked(), "remove": [{"type": ty2.clone(), "value": v4.clone()}]}), reload)><Icon name="trash" size=14/></button>
                                                                    </div>
                                                                </td>
                                                            </tr>
                                                        }
                                                    }).collect_view()}
                                                </tbody>
                                            </table>
                                        }.into_any()
                                    }}
                                </div>
                            }.into_any(),
                            "timeline" => view! {
                                <div class="card-body vstack gap-3">
                                    <div class="vstack gap-2 admin-only">
                                        <textarea class="textarea" rows="3" placeholder=move || t("case.comment_ph") prop:value=move || comment.get() on:input=move |e| comment.set(event_target_value(&e))
                                            on:keydown=move |e| if e.key() == "Enter" && (e.ctrl_key() || e.meta_key()) { send_comment() }></textarea>
                                        <button class="btn primary sm" style="align-self: flex-end" disabled=move || comment.get().trim().is_empty() on:click=move |_| send_comment()><Icon name="send" size=14/>{move || t("case.comment")}</button>
                                    </div>
                                    <ol class="timeline">
                                        {move || arr(&case(), "timeline").into_iter().rev().map(|e| {
                                            let kind = s(&e, "kind");
                                            let comment = kind == "comment";
                                            let icon = match kind.as_str() { "comment" => "send", "created" => "plus", "status" => "activity", "severity" => "alert", "verdict" => "check", "assignee" => "user", k if k.starts_with("alerts") => "bell", k if k.starts_with("observable") => "target", _ => "edit" };
                                            let text = s(&e, "text");
                                            let what = match kind.as_str() {
                                                "status" => status_label(&text),
                                                "severity" => sev_label(&text),
                                                "verdict" => case_verdict_label(&text),
                                                _ => text.clone(),
                                            };
                                            view! {
                                                <li class=if comment { "tl-item is-comment" } else { "tl-item" }>
                                                    <span class="tl-icon"><Icon name=icon size=14/></span>
                                                    <div class="vstack fill" style="min-width: 0">
                                                        <div class="hstack gap-2 wrap">
                                                            <span class="label">{s(&e, "by")}</span>
                                                            <span class="supporting secondary">{t(&format!("tl.{kind}"))}</span>
                                                            <span class="supporting secondary" title=when(&s(&e, "at"))>{ago(&s(&e, "at"))}</span>
                                                        </div>
                                                        {if comment { view! { <p class="tl-comment">{what}</p> }.into_any() } else { view! { <span class="supporting">{what}</span> }.into_any() }}
                                                    </div>
                                                </li>
                                            }
                                        }).collect_view()}
                                    </ol>
                                </div>
                            }.into_any(),
                            _ => view! {
                                <div class="vstack">
                                    <Show when=move || !sel.get().is_empty()>
                                        <div class="bulk-bar admin-only">
                                            <span class="label">{move || format!("{} {}", sel.get().len(), t("alerts.selected"))}</span>
                                            <div class="hstack gap-1 wrap fill">
                                                {["false_positive", "benign_true_positive", "true_positive", "acknowledged", "new"].into_iter().map(|st| view! {
                                                    <button class="btn outline sm" on:click=move |_| set_triage(sel.get_untracked().into_iter().collect(), st, after_bulk)><Icon name=triage_icon(st) size=14/>{move || triage_label(st)}</button>
                                                }).collect_view()}
                                                <button class="btn outline sm" on:click=remove_selected><Icon name="x" size=14/>{move || t("case.remove_alerts")}</button>
                                            </div>
                                        </div>
                                    </Show>
                                    {move || alerts().is_empty().then(|| view! { <Empty icon="bell" title=Signal::derive(|| t("case.no_alerts").to_string()) text=Signal::derive(|| t("case.no_alerts_text").to_string())/> })}
                                    <div class="table-wrap">
                                        <table class="table alerts-table">
                                            <tbody>
                                                {move || alerts().into_iter().map(|a| {
                                                    let aid = s(&a, "_id");
                                                    let (a2, a3, a4) = (aid.clone(), aid.clone(), aid.clone());
                                                    let tri = alert_triage(&a);
                                                    let subject = s(&a, "alert_subject");
                                                    view! {
                                                        <tr class="is-clickable" class:is-checked=move || sel.with(|x| x.contains(&a2)) on:click=move |_| selected.set(Some(aid.clone()))>
                                                            <td class="col-check admin-only" on:click=|e| e.stop_propagation()>
                                                                <input type="checkbox" prop:checked=move || sel.with(|x| x.contains(&a3)) on:change=move |e| { let on = event_target_checked(&e); let i = a4.clone(); sel.update(|x| { if on { x.insert(i); } else { x.remove(&i); } }); }/>
                                                            </td>
                                                            <td class="num" title=when(&s(&a, "alert_time"))>{ago(&s(&a, "alert_time"))}</td>
                                                            <td class="alert-cell"><div class="vstack"><span class="alert-subject">{if subject.is_empty() { s(&a, "rule_name") } else { subject }}</span><span class="supporting secondary truncate">{s(&a, "rule_name")}</span></div></td>
                                                            <td class="row-break"></td>
                                                            <td>{(tri != "new").then(|| view! { <Badge label=triage_label(&tri) variant=triage_variant(&tri).to_string()/> })}</td>
                                                            <td>{a["match_body"]["llm"]["verdict"].as_str().map(|v| view! { <Badge label=verdict_label(v) variant=verdict_variant(v).to_string()/> })}</td>
                                                        </tr>
                                                    }
                                                }).collect_view()}
                                            </tbody>
                                        </table>
                                    </div>
                                </div>
                            }.into_any(),
                        }}
                    </div>
                    <div class="vstack gap-4">
                        <div class="card card-pad vstack gap-3">
                            <div class="hstack gap-2"><Icon name="target"/><span class="h4 fill">{move || t("case.threat")}</span></div>
                            <dl class="kv">
                                <dt>{move || t("case.first_seen")}</dt><dd>{move || when(&field("first_seen"))}</dd>
                                <dt>{move || t("case.last_seen")}</dt><dd>{move || when(&field("last_seen"))}</dd>
                                <dt>{move || t("case.duration")}</dt><dd>{move || span(&field("first_seen"), &field("last_seen"))}</dd>
                                <dt>{move || t("nav.alerts")}</dt><dd>{move || {
                                    let list = alerts();
                                    let tp = list.iter().filter(|a| a["match_body"]["llm"]["verdict"] == "true_positive").count();
                                    format!("{} · {} {}", list.len(), tp, t("case.tp_by_llm"))
                                }}</dd>
                            </dl>
                            <span class="label">{move || t("nav.rules")}</span>
                            <div class="vstack gap-1">
                                {move || case()["rules"].as_array().cloned().unwrap_or_default().into_iter().filter_map(|r| r.as_str().map(String::from)).map(|r| view! {
                                    <A href=format!("/alerts?from=now-30d&triage=all&rule={}", enc(&r)) attr:class="link supporting truncate">{r.clone()}</A>
                                }).collect_view()}
                            </div>
                            <span class="label">{move || t("alert.attack")}</span>
                            <div class="hstack gap-1 wrap">
                                {move || case()["mitre"]["tactics"].as_array().cloned().unwrap_or_default().into_iter().filter_map(|x| x.as_str().map(String::from)).map(|x| view! { <span class="badge neutral">{x}</span> }).collect_view()}
                            </div>
                            <div class="hstack gap-1 wrap">
                                {move || case()["mitre"]["techniques"].as_array().cloned().unwrap_or_default().into_iter().filter_map(|x| x.as_str().map(String::from)).map(|x| view! {
                                    <a class="token mono link" href=format!("https://attack.mitre.org/techniques/{}/", x.replace('.', "/")) target="_blank" rel="noopener">{x.clone()}</a>
                                }).collect_view()}
                            </div>
                            <span class="label">{move || t("case.top_observables")}</span>
                            <div class="vstack gap-1">
                                {move || arr(&case(), "observables").into_iter().take(8).map(|o| view! {
                                    <div class="hstack gap-2 supporting"><span class="badge neutral">{s(&o, "type")}</span><span class="mono fill truncate">{s(&o, "value")}</span><span class="secondary">{o["count"].as_u64().filter(|n| *n > 0).map(|n| format!("×{n}"))}</span></div>
                                }).collect_view()}
                            </div>
                        </div>
                        <div class="card card-pad vstack gap-2">
                            <div class="hstack gap-2">
                                <Icon name="file"/><span class="h4 fill">{move || t("case.description")}</span>
                                <Show when=move || desc_edit.get().is_none()>
                                    <button class="btn ghost icon sm admin-only" title=move || t("edit") on:click=move |_| desc_edit.set(Some(field("description")))><Icon name="edit" size=16/></button>
                                </Show>
                            </div>
                            <Show when=move || desc_edit.get().is_some() fallback=move || view! {
                                <p class="supporting" style="white-space: pre-wrap">{move || { let d = field("description"); if d.is_empty() { t("case.no_description").to_string() } else { d } }}</p>
                            }>
                                <textarea class="textarea" rows="8" prop:value=move || desc_edit.get().unwrap_or_default() on:input=move |e| desc_edit.set(Some(event_target_value(&e)))></textarea>
                                <div class="hstack gap-2 end">
                                    <button class="btn ghost sm" on:click=move |_| desc_edit.set(None)>{move || t("cancel")}</button>
                                    <button class="btn primary sm" on:click=move |_| { set("description", json!(desc_edit.get_untracked().unwrap_or_default())); desc_edit.set(None); }>{move || t("save")}</button>
                                </div>
                            </Show>
                        </div>
                        <button class="btn outline sm danger admin-only" style="align-self: flex-start" on:click=move |_| delete_open.set(true)><Icon name="trash" size=14/>{move || t("case.delete")}</button>
                    </div>
                </div>
            </Show>
        </div>
        <AlertDrawer selected=selected order=order changed=reload/>
        <Dialog title=Signal::derive(|| t("case.delete").to_string()) open=delete_open
            footer=move || view! {
                <button class="btn ghost" on:click=move |_| delete_open.set(false)>{t("cancel")}</button>
                <button class="btn danger" on:click=move |_| { delete_open.set(false); delete.with_value(|f| f()); }><Icon name="trash" size=16/>{t("delete")}</button>
            }>
            <p>{move || t("case.delete_text")}</p>
        </Dialog>
    }
}
