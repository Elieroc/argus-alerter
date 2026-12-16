//! Rules (Astryx `Filterable Table`): search and filters, sort, enable switch per rule, bulk actions, import.

use crate::api::{self, enc, load};
use crate::i18n::t;
use crate::ui::{Badge, Banner, Dialog, Dot, Empty, Icon, Switch, ago_ms, arr, dur, err_toast, f, num, ok_toast, s, state_variant, state_view};
use leptos::prelude::*;
use leptos::task::spawn_local;
use leptos_router::hooks::use_navigate;
use serde_json::{Value, json};
use std::collections::BTreeSet;
use wasm_bindgen::JsCast;

pub fn state_label(state: &str) -> String {
    t(match state {
        "running" => "state.running",
        "disabled" => "state.disabled",
        "invalid" => "state.invalid",
        "parked" => "state.parked",
        _ => "state.pending",
    })
    .to_string()
}

/// The pack of a rule: the folder of its file (`rules/omega/linux`).
pub fn pack_of(path: &str) -> String {
    path.rsplit_once('/').map(|(d, _)| d.to_string()).unwrap_or_else(|| ".".into())
}

/// A pack's name for display: its folder below the rules folder (`omega/linux`), or the rules folder itself.
fn pack_label(pack: &str, folders: &[String]) -> String {
    folders
        .iter()
        .filter_map(|f| pack.strip_prefix(f.trim_end_matches('/')).map(|rest| (f, rest)))
        .max_by_key(|(f, _)| f.len())
        .map(|(f, rest)| match rest.trim_start_matches('/') {
            "" => f.trim_end_matches('/').rsplit('/').next().unwrap_or(f).to_string(),
            r => r.to_string(),
        })
        .unwrap_or_else(|| pack.to_string())
}

async fn set_enabled(paths: Vec<String>, enabled: bool) -> Result<Value, String> {
    api::post("/rules/enable", &json!({"paths": paths, "enabled": enabled})).await
}

/// Reports a bulk answer: a toast for the failures, or one for the success.
fn report(v: &Value, done: &str) {
    let bad: Vec<String> = arr(v, "results").iter().filter(|r| r["ok"] != Value::Bool(true)).map(|r| format!("{}: {}", s(r, "path").chars().rev().take(40).collect::<String>().chars().rev().collect::<String>(), s(r, "error"))).collect();
    if bad.is_empty() { ok_toast(done.to_string()) } else { err_toast(bad.join("\n")) }
}

#[component]
pub fn Rules(#[prop(optional)] packs: bool) -> impl IntoView {
    let list = load(|| Some("/rules".into()));
    let query = leptos_router::hooks::use_query_map();
    // `?pack=` filters the list to one folder (set from the pack view).
    let pack = Memo::new(move |_| query.with(|m| m.get("pack").unwrap_or_default()));
    let q = RwSignal::new(String::new());
    let state = RwSignal::new(String::new());
    let kind = RwSignal::new(String::new());
    let sort = RwSignal::new(("name".to_string(), true));
    let selected: RwSignal<BTreeSet<String>> = RwSignal::new(BTreeSet::new());
    let import_open = RwSignal::new(false);
    let confirm_delete = RwSignal::new(false);
    let navigate = use_navigate();
    let h = set_interval_with_handle(move || list.refresh(), std::time::Duration::from_secs(20)).ok();
    on_cleanup(move || {
        if let Some(h) = h {
            h.clear()
        }
    });

    let all = move || list.ok().map(|v| arr(&v, "rules")).unwrap_or_default();
    let folders = move || list.ok().map(|v| arr(&v, "folders").iter().filter_map(|x| x.as_str().map(String::from)).collect::<Vec<_>>()).unwrap_or_default();
    let pinned = move || list.ok().is_some_and(|v| v["pinned"] == Value::Bool(true)) || api::read_only();
    let rows = Memo::new(move |_| {
        let ql = q.get().to_lowercase();
        let mut r: Vec<Value> = all()
            .into_iter()
            .filter(|r| ql.is_empty() || s(r, "name").to_lowercase().contains(&ql) || s(r, "path").to_lowercase().contains(&ql) || r["mitre"].to_string().to_lowercase().contains(&ql))
            .filter(|r| state.get().is_empty() || r["state"] == state.get().as_str())
            .filter(|r| kind.get().is_empty() || r["type"] == kind.get().as_str())
            .filter(|r| pack.get().is_empty() || pack_of(&s(r, "path")) == pack.get())
            .collect();
        let (key, asc) = sort.get();
        r.sort_by(|a, b| {
            let o = match key.as_str() {
                "alerts" => f(&a["counters"], "alerts_sent").total_cmp(&f(&b["counters"], "alerts_sent")),
                "hits" => f(&a["counters"], "hits").total_cmp(&f(&b["counters"], "hits")),
                "last" => f(&a["counters"], "last_success").total_cmp(&f(&b["counters"], "last_success")),
                "type" => s(a, "type").cmp(&s(b, "type")),
                "state" => s(a, "state").cmp(&s(b, "state")),
                _ => s(a, "name").to_lowercase().cmp(&s(b, "name").to_lowercase()),
            };
            if asc { o } else { o.reverse() }
        });
        r
    });
    // Paging: 20 rows by default; the table only renders the current page.
    let page = RwSignal::new(0usize);
    let size = RwSignal::new(20usize);
    Effect::new(move |_| {
        (q.get(), state.get(), kind.get(), pack.get(), sort.get(), size.get());
        page.set(0);
    });
    let shown = Memo::new(move |_| {
        let (p, n) = (page.get(), size.get());
        rows.with(|r| r.iter().skip(p * n).take(n).cloned().collect::<Vec<_>>())
    });
    let types = move || all().iter().map(|r| s(r, "type")).collect::<BTreeSet<_>>();
    let count = move |st: &str| all().iter().filter(|r| r["state"] == st).count();
    let th = move |key: &'static str, label: &'static str| {
        view! {
            <th class="th-sort" on:click=move |_| sort.update(|(k, a)| if k == key { *a = !*a } else { *k = key.into(); *a = true })>
                {move || t(label)}
                {move || (sort.get().0 == key).then(|| if sort.get().1 { " ↑" } else { " ↓" })}
            </th>
        }
    };
    let bulk = move |enabled: bool| {
        let paths: Vec<String> = selected.get_untracked().into_iter().collect();
        spawn_local(async move {
            match set_enabled(paths, enabled).await {
                Ok(v) => report(&v, t(if enabled { "rules.enabled_done" } else { "rules.disabled_done" })),
                Err(e) => err_toast(e),
            }
            selected.set(BTreeSet::new());
            list.refresh();
        });
    };
    let delete = move || {
        let paths: Vec<String> = selected.get_untracked().into_iter().collect();
        spawn_local(async move {
            match api::post("/rules/delete", &json!({"paths": paths})).await {
                Ok(v) => report(&v, t("rules.deleted_done")),
                Err(e) => err_toast(e),
            }
            selected.set(BTreeSet::new());
            confirm_delete.set(false);
            list.refresh();
        });
    };
    let reload = move |_| {
        spawn_local(async move {
            match api::post("/reload", &json!({})).await {
                Ok(_) => ok_toast(t("rules.reloaded")),
                Err(e) => err_toast(e),
            }
            set_timeout(move || list.refresh(), std::time::Duration::from_millis(800));
        })
    };
    let nav_pack = StoredValue::new_local(navigate);
    let packs_list = move || {
        let mut v: Vec<String> = all().iter().map(|r| pack_of(&s(r, "path"))).collect::<BTreeSet<_>>().into_iter().collect();
        v.sort();
        v
    };

    view! {
        <div class="page">
            <div class="tabs" role="tablist">
                <a role="tab" class="tab-link" href="/rules" aria-selected=(!packs).to_string()><Icon name="rules" size=16/>{move || t("rules.view_list")}</a>
                <a role="tab" class="tab-link" href="/rules/packs" aria-selected=packs.to_string()><Icon name="layers" size=16/>{move || t("rules.view_packs")}</a>
            </div>
            <div class="grid grid-4">
                {[("running", "state.running", "success"), ("disabled", "state.disabled", ""), ("invalid", "state.invalid", "error"), ("parked", "state.parked", "warning")].into_iter().map(|(st, label, v)| view! {
                    <button class="card tile is-interactive" style="text-align: start" class:is-selected=move || state.get() == st on:click=move |_| state.update(|x| *x = if x == st { String::new() } else { st.into() })>
                        <div class="tile-top"><Dot variant=v.to_string()/><span class="label">{move || t(label)}</span></div>
                        <div class="display">{move || count(st)}</div>
                    </button>
                }).collect_view()}
            </div>
            {move || (pinned() && !api::read_only()).then(|| view! { <Banner variant="warning" text=t("rules.pinned").to_string()/> })}
            {packs.then(|| view! { <Packs all=Signal::derive(all) folders=Signal::derive(folders) state=state pinned=Signal::derive(pinned) list=list/> })}
            <Show when=move || !packs>
            <div class="card">
                <div class="card-head wrap gap-2">
                    <div class="input-icon fill" style="min-width: calc(var(--spacing-12) * 5)">
                        <Icon name="search" size=16/>
                        <input class="input" type="search" placeholder=move || t("rules.search") prop:value=move || q.get() on:input=move |e| q.set(event_target_value(&e))/>
                    </div>
                    <select class="select" aria-label=move || t("rules.pack") on:change=move |e| {
                        let v = event_target_value(&e);
                        nav_pack.with_value(|nav| nav(&if v.is_empty() { "/rules".to_string() } else { format!("/rules?pack={}", enc(&v)) }, Default::default()));
                    }>
                        <option value="" selected=move || pack.get().is_empty()>{move || t("rules.all_packs")}</option>
                        {move || { let f = folders(); packs_list().into_iter().map(|p| { let l = pack_label(&p, &f); let p2 = p.clone(); view! { <option value=p.clone() selected=move || pack.get() == p2>{l}</option> } }).collect_view() }}
                    </select>
                    <select class="select" aria-label=move || t("rules.type") on:change=move |e| kind.set(event_target_value(&e))>
                        <option value="">{move || t("rules.all_types")}</option>
                        {move || types().into_iter().map(|k| view! { <option value=k.clone()>{k.clone()}</option> }).collect_view()}
                    </select>
                    <button class="btn ghost icon admin-only" title=move || t("rules.reload") on:click=reload><Icon name="refresh"/></button>
                    <button class="btn outline admin-only" on:click=move |_| import_open.set(true)><Icon name="upload" size=16/>{move || t("rules.import")}</button>
                    <a class="btn primary admin-only" href="/rules/new"><Icon name="plus" size=16/>{move || t("rules.new")}</a>
                </div>
                <Show when=move || !selected.get().is_empty()>
                    <div class="hstack gap-2 pad-4" style="background: var(--color-accent-muted)">
                        <span class="label fill">{move || format!("{} {}", selected.get().len(), t("rules.selected"))}</span>
                        <button class="btn sm admin-only" on:click=move |_| bulk(true)><Icon name="play" size=14/>{move || t("rules.enable")}</button>
                        <button class="btn sm admin-only" on:click=move |_| bulk(false)><Icon name="x" size=14/>{move || t("rules.disable")}</button>
                        <button class="btn sm danger admin-only" on:click=move |_| confirm_delete.set(true)><Icon name="trash" size=14/>{move || t("delete")}</button>
                        <button class="btn ghost sm" on:click=move |_| selected.set(BTreeSet::new())>{move || t("cancel")}</button>
                    </div>
                </Show>
                {move || state_view(&list)}
                {move || (list.ok().is_some() && rows.get().is_empty()).then(|| view! {
                    <Empty icon="rules" title=Signal::derive(|| t("rules.none").to_string()) text=Signal::derive(|| t("rules.none_text").to_string())/>
                })}
                <Show when=move || !rows.get().is_empty()>
                    <div class="table-wrap">
                        <table class="table">
                            <thead><tr>
                                <th class="col-check"><input type="checkbox" aria-label=move || t("rules.select_all")
                                    prop:checked=move || { let s = selected.get(); !shown.get().is_empty() && shown.get().iter().all(|r| s.contains(&crate::ui::s(r, "path"))) }
                                    on:change=move |e| if event_target_checked(&e) { selected.set(shown.get_untracked().iter().map(|r| s(r, "path")).collect()) } else { selected.set(BTreeSet::new()) }/></th>
                                <th>{move || t("rules.on")}</th>
                                {th("name", "rules.name")}
                                {th("type", "rules.type")}
                                {th("state", "rules.state")}
                                {th("alerts", "dash.alerts")}
                                {th("hits", "dash.hits")}
                                {th("last", "rules.last_run")}
                                <th>"ATT&CK"</th>
                                <th></th>
                            </tr></thead>
                            <tbody>
                                <For each=move || shown.get() key=|r| format!("{}{}{}{}", s(r, "path"), s(r, "state"), r["counters"]["last_success"], r["enabled"]) let:r>
                                    {
                                        let path = s(&r, "path");
                                        let (p1, p2, p3, p4) = (path.clone(), path.clone(), path.clone(), path.clone());
                                        let enabled = r["enabled"] != Value::Bool(false);
                                        let st = s(&r, "state");
                                        let c = r["counters"].clone();
                                        let last = c["last_success"].as_f64();
                                        let edit = format!("/rules/edit?path={}", enc(&path));
                                        let edit2 = edit.clone();
                                        let err = r["load_error"].as_str().or(r["error"].as_str()).map(String::from);
                                        view! {
                                            <tr class:is-selected=move || selected.get().contains(&p1)>
                                                <td class="col-check"><input type="checkbox" aria-label=s(&r, "name") prop:checked=move || selected.get().contains(&p2)
                                                    on:change=move |e| { let c = event_target_checked(&e); selected.update(|s| { if c { s.insert(p3.clone()); } else { s.remove(&p3); } }); }/></td>
                                                <td><Switch checked=enabled label=t("rules.on").to_string() disabled=Signal::derive(pinned) on_change=move |v| {
                                                    let p = p4.clone();
                                                    spawn_local(async move {
                                                        match set_enabled(vec![p], v).await {
                                                            Ok(r) => report(&r, t(if v { "rules.enabled_done" } else { "rules.disabled_done" })),
                                                            Err(e) => err_toast(e),
                                                        }
                                                        set_timeout(move || list.refresh(), std::time::Duration::from_millis(600));
                                                    });
                                                }/></td>
                                                <td style="max-width: calc(var(--spacing-12) * 8)">
                                                    <a class="vstack" href=edit>
                                                        <span class="label truncate">{s(&r, "name")}</span>
                                                        {(!s(&r, "alert_subject").is_empty()).then(|| { let st = crate::ui::subject_template(&r); let tip = st.clone(); view! { <span class="rule-subject truncate" title=tip><Icon name="mail" size=12/>{st}</span> } })}
                                                        <span class="supporting secondary truncate mono">{path.clone()}</span>
                                                    </a>
                                                </td>
                                                <td><span class="token mono">{s(&r, "type")}</span>{(r["sigma"] == Value::Bool(true)).then(|| view! { " " <Badge label="Sigma".to_string() variant="teal".to_string()/> })}</td>
                                                <td title=err.clone().unwrap_or_default()><span class="hstack gap-2"><Dot variant=state_variant(&st).to_string() pulsing=st == "parked"/>{state_label(&st)}</span></td>
                                                <td class="num">{num(f(&c, "alerts_sent"))}</td>
                                                <td class="num">{num(f(&c, "hits"))}</td>
                                                <td class="secondary" title=r["lag"].as_f64().map(|l| format!("lag {}", dur(l))).unwrap_or_default()>{last.map(|l| ago_ms(l * 1000.0)).unwrap_or_else(|| "—".into())}</td>
                                                <td><div class="hstack gap-1 wrap">{arr(&r, "mitre").iter().take(3).map(|m| view! { <span class="token mono" title=s(m, "name")>{s(m, "id")}</span> }).collect_view()}{(arr(&r, "mitre").len() > 3).then(|| view! { <span class="supporting secondary">{format!("+{}", arr(&r, "mitre").len() - 3)}</span> })}</div></td>
                                                <td style="text-align: end"><a class="btn ghost icon sm" title=t("edit") href=edit2><Icon name="edit" size=16/></a></td>
                                            </tr>
                                        }
                                    }
                                </For>
                            </tbody>
                        </table>
                    </div>
                    <div class="hstack between pad-4">
                        <span class="supporting secondary">{move || format!("{} – {} / {} ({} {})", page.get() * size.get() + 1, page.get() * size.get() + shown.get().len(), rows.get().len(), all().len(), t("rules.count"))}</span>
                        <div class="hstack gap-2">
                            <select class="select" aria-label=move || t("rules.per_page") on:change=move |e| size.set(event_target_value(&e).parse().unwrap_or(20)) prop:value=move || size.get().to_string()>
                                {[20, 50, 100].map(|n| view! { <option value=n.to_string()>{n.to_string()}</option> })}
                            </select>
                            <button class="btn outline sm" disabled=move || page.get() == 0 on:click=move |_| page.update(|p| *p -= 1)><Icon name="chevron-left" size=16/>{move || t("prev")}</button>
                            <button class="btn outline sm" disabled=move || (page.get() + 1) * size.get() >= rows.get().len() on:click=move |_| page.update(|p| *p += 1)>{move || t("next")}<Icon name="chevron-right" size=16/></button>
                        </div>
                    </div>
                </Show>
            </div>
            </Show>
        </div>
        <Dialog title=Signal::derive(|| t("rules.delete_title").to_string()) open=confirm_delete
            footer=move || view! {
                <button class="btn ghost" on:click=move |_| confirm_delete.set(false)>{t("cancel")}</button>
                <button class="btn danger" on:click=move |_| delete()><Icon name="trash" size=16/>{t("delete")}</button>
            }>
            <p>{move || format!("{} {}", selected.get().len(), t("rules.delete_text"))}</p>
            <ul class="vstack gap-1 supporting mono">{move || selected.get().into_iter().map(|p| view! { <li>{p}</li> }).collect_view()}</ul>
        </Dialog>
        <ImportDialog open=import_open folders=Signal::derive(move || list.ok().map(|v| arr(&v, "folders").iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_default()) on_done=move || list.refresh()/>
    }
}

#[derive(Clone, Default, PartialEq)]
struct PackStats {
    path: String,
    label: String,
    total: usize,
    running: usize,
    disabled: usize,
    failing: usize,
    alerts: f64,
    hits: f64,
    techniques: usize,
    tiers: Vec<(String, usize)>,
    types: Vec<(String, usize)>,
    paths: Vec<String>,
}

fn pack_stats(all: &[Value], folders: &[String], state: &str) -> Vec<PackStats> {
    let mut by: std::collections::BTreeMap<String, Vec<&Value>> = Default::default();
    for r in all.iter().filter(|r| state.is_empty() || r["state"] == state) {
        by.entry(pack_of(&s(r, "path"))).or_default().push(r);
    }
    by.into_iter()
        .map(|(path, rules)| {
            let count = |st: &str| rules.iter().filter(|r| r["state"] == st).count();
            let mut tiers: std::collections::BTreeMap<String, usize> = Default::default();
            let mut types: std::collections::BTreeMap<String, usize> = Default::default();
            let mut techniques = BTreeSet::new();
            for r in &rules {
                if let Some(t) = r["omega"]["tier"].as_str() {
                    *tiers.entry(t.to_string()).or_default() += 1;
                }
                *types.entry(s(r, "type")).or_default() += 1;
                techniques.extend(arr(r, "mitre").iter().map(|m| s(m, "id")));
            }
            let mut types: Vec<(String, usize)> = types.into_iter().collect();
            types.sort_by_key(|(_, n)| std::cmp::Reverse(*n));
            types.truncate(4);
            PackStats {
                label: pack_label(&path, folders),
                total: rules.len(),
                running: count("running"),
                disabled: count("disabled"),
                failing: count("invalid") + count("parked"),
                alerts: rules.iter().map(|r| f(&r["counters"], "alerts_sent")).sum(),
                hits: rules.iter().map(|r| f(&r["counters"], "hits")).sum(),
                techniques: techniques.len(),
                tiers: tiers.into_iter().collect(),
                types,
                paths: rules.iter().map(|r| s(r, "path")).collect(),
                path,
            }
        })
        .collect()
}

/// One card per folder of rules: state of its rules, volume, ATT&CK techniques, tiers, and enable / disable all.
#[component]
fn Packs(all: Signal<Vec<Value>>, folders: Signal<Vec<String>>, state: RwSignal<String>, pinned: Signal<bool>, list: api::Loader) -> impl IntoView {
    let stats = Memo::new(move |_| pack_stats(&all.get(), &folders.get(), &state.get()));
    let confirm: RwSignal<Option<(PackStats, bool)>> = RwSignal::new(None);
    // `confirm` holds what the dialog asks; `open` shows it (it keeps its last text while it closes).
    let open = RwSignal::new(false);
    let ask = move |p: PackStats, on: bool| {
        confirm.set(Some((p, on)));
        open.set(true);
    };
    let busy = RwSignal::new(false);
    let apply = move || {
        let Some((p, enabled)) = confirm.get_untracked() else { return };
        busy.set(true);
        spawn_local(async move {
            match set_enabled(p.paths.clone(), enabled).await {
                Ok(v) => report(&v, t(if enabled { "rules.enabled_done" } else { "rules.disabled_done" })),
                Err(e) => err_toast(e),
            }
            busy.set(false);
            open.set(false);
            set_timeout(move || list.refresh(), std::time::Duration::from_millis(800));
        });
    };
    view! {
        {move || (list.ok().is_some() && stats.get().is_empty()).then(|| view! {
            <div class="card"><Empty icon="layers" title=Signal::derive(|| t("rules.none").to_string()) text=Signal::derive(|| t("rules.none_text").to_string())/></div>
        })}
        // At most 3 columns, 2 for 4 packs (no card alone on its row).
        <div class="grid pack-grid" style=move || format!("--pack-cols: {}", match stats.with(|v| v.len()) { 0 | 1 => 1, 2 | 4 => 2, _ => 3 })>
            <For each=move || stats.get() key=|p| format!("{}|{}|{}|{}|{}", p.path, p.total, p.running, p.disabled, p.failing) let:p>
                {
                    let href = format!("/rules?pack={}", enc(&p.path));
                    let pct = |n: usize| if p.total == 0 { 0.0 } else { n as f64 * 100.0 / p.total as f64 };
                    let (run, dis, bad) = (pct(p.running), pct(p.disabled), pct(p.failing));
                    let (pe, pd) = (p.clone(), p.clone());
                    let all_on = p.disabled == 0;
                    let all_off = p.running == 0 && p.failing == 0;
                    view! {
                        <div class="card pack">
                            <div class="pack-head">
                                <span class="tile-icon"><Icon name="layers" size=18/></span>
                                <div class="vstack fill" style="min-width: 0">
                                    <a class="h4 link-plain pack-name" href=href.clone() title=p.path.clone()>{p.label.clone()}</a>
                                    <span class="supporting secondary">{format!("{} {}", p.total, t("rules.count"))}</span>
                                </div>
                            </div>
                            <div class="vstack gap-4 pack-body">
                                <div class="vstack gap-2">
                                    <div class="stack-bar" role="img" aria-label=format!("{} {} · {} {} · {} {}", p.running, t("state.running"), p.disabled, t("state.disabled"), p.failing, t("state.invalid"))>
                                        <span class="seg success" style=format!("width: {run}%")></span>
                                        <span class="seg muted" style=format!("width: {dis}%")></span>
                                        <span class="seg error" style=format!("width: {bad}%")></span>
                                    </div>
                                    <div class="hstack gap-3 wrap supporting">
                                        <span class="hstack gap-1 nowrap"><Dot variant="success".to_string()/>{format!("{} {}", p.running, t("state.running").to_lowercase())}</span>
                                        {(p.disabled > 0).then(|| view! { <span class="hstack gap-1 nowrap"><Dot variant="".to_string()/>{format!("{} {}", p.disabled, t("state.disabled_pl"))}</span> })}
                                        {(p.failing > 0).then(|| view! { <span class="hstack gap-1 nowrap"><Dot variant="error".to_string()/>{format!("{} {}", p.failing, t("state.invalid_pl"))}</span> })}
                                    </div>
                                </div>
                                <div class="pack-stats">
                                    <div><span class="pack-stat">{num(p.alerts)}</span><span class="supporting secondary">{move || t("dash.alerts")}</span></div>
                                    <div><span class="pack-stat">{num(p.hits)}</span><span class="supporting secondary">{move || t("dash.hits")}</span></div>
                                    <div><span class="pack-stat">{p.techniques}</span><span class="supporting secondary">"ATT&CK"</span></div>
                                </div>
                                {(!p.tiers.is_empty()).then(|| view! {
                                    <div class="hstack gap-1 wrap">{p.tiers.iter().map(|(tier, n)| view! { <span class="token mono" title=t(&format!("rules.tier_{}", tier.to_lowercase()))>{format!("{tier} · {n}")}</span> }).collect_view()}</div>
                                })}
                                <div class="hstack gap-1 wrap">{p.types.iter().map(|(ty, n)| view! { <span class="token mono pack-type" title=ty.clone()>{format!("{ty} · {n}")}</span> }).collect_view()}</div>
                            </div>
                            <div class="card-foot pack-foot">
                                <a class="btn outline sm" href=href><Icon name="rules" size=14/>{move || t("rules.view_rules")}</a>
                                <span class="fill"></span>
                                {(!all_on).then(|| view! { <button class="btn ghost sm admin-only" disabled=move || pinned.get() on:click=move |_| ask(pe.clone(), true)><Icon name="play" size=14/>{move || t("rules.enable_all")}</button> })}
                                {(!all_off).then(|| view! { <button class="btn ghost sm admin-only" disabled=move || pinned.get() on:click=move |_| ask(pd.clone(), false)><Icon name="x" size=14/>{move || t("rules.disable_all")}</button> })}
                            </div>
                        </div>
                    }
                }
            </For>
        </div>
        <Dialog title=Signal::derive(move || confirm.with(|c| c.as_ref().map(|(p, on)| format!("{} « {} » ?", t(if *on { "rules.enable_pack" } else { "rules.disable_pack" }), p.label)).unwrap_or_default())) open=open
            footer=move || view! {
                <button class="btn ghost" on:click=move |_| open.set(false)>{t("cancel")}</button>
                <button class="btn primary" disabled=move || busy.get() on:click=move |_| apply()>{move || if busy.get() { t("rules.applying") } else if confirm.with(|c| c.as_ref().is_some_and(|(_, on)| *on)) { t("rules.enable_all") } else { t("rules.disable_all") }}</button>
            }>
            <p>{move || confirm.with(|c| c.as_ref().map(|(p, _)| format!("{} {}", p.paths.len(), t("rules.pack_text"))).unwrap_or_default())}</p>
        </Dialog>
    }
}

async fn read_file(f: web_sys::File) -> Option<(String, String)> {
    let text = wasm_bindgen_futures::JsFuture::from(f.text()).await.ok()?.as_string()?;
    Some((f.name(), text))
}

#[component]
fn ImportDialog(open: RwSignal<bool>, #[prop(into)] folders: Signal<Vec<String>>, on_done: impl Fn() + Clone + Send + Sync + 'static) -> impl IntoView {
    let files: RwSignal<Vec<(String, String)>> = RwSignal::new(vec![]);
    let folder = RwSignal::new(String::new());
    let overwrite = RwSignal::new(false);
    let alert = RwSignal::new("debug".to_string());
    let index = RwSignal::new("logs-*".to_string());
    let results: RwSignal<Vec<Value>> = RwSignal::new(vec![]);
    let over = RwSignal::new(false);
    let busy = RwSignal::new(false);
    let on_done = StoredValue::new(on_done);
    Effect::new(move |_| {
        if open.get() {
            files.set(vec![]);
            results.set(vec![]);
        }
    });
    let add = move |list: Option<web_sys::FileList>| {
        let Some(list) = list else { return };
        let picked: Vec<web_sys::File> = (0..list.length()).filter_map(|i| list.get(i)).collect();
        spawn_local(async move {
            for f in picked {
                if let Some(x) = read_file(f).await {
                    files.update(|v| {
                        v.retain(|(n, _)| *n != x.0);
                        v.push(x);
                    });
                }
            }
        });
    };
    let submit = move || {
        busy.set(true);
        spawn_local(async move {
            let body = json!({
                "files": files.get_untracked().iter().map(|(n, c)| json!({"name": n, "content": c})).collect::<Vec<_>>(),
                "folder": (!folder.get_untracked().is_empty()).then(|| folder.get_untracked()),
                "overwrite": overwrite.get_untracked(),
                "alert": alert.get_untracked(),
                "index": index.get_untracked(),
            });
            match api::post("/rules/import", &body).await {
                Ok(v) => {
                    let r = arr(&v, "results");
                    let ok = r.iter().filter(|x| x["ok"] == Value::Bool(true)).count();
                    ok_toast(format!("{ok} / {} {}", r.len(), t("import.done")));
                    results.set(r);
                    on_done.with_value(|f| f());
                }
                Err(e) => err_toast(e),
            }
            busy.set(false);
        });
    };
    view! {
        <Dialog title=Signal::derive(|| t("rules.import").to_string()) open=open wide=true
            footer=move || view! {
                <button class="btn ghost" on:click=move |_| open.set(false)>{t("close")}</button>
                <button class="btn primary" disabled=move || busy.get() || files.get().is_empty() on:click=move |_| submit()><Icon name="upload" size=16/>{move || format!("{} ({})", t("import.submit"), files.get().len())}</button>
            }>
            <label class="dropzone" class:is-over=move || over.get()
                on:dragover=move |e| { e.prevent_default(); over.set(true); }
                on:dragleave=move |_| over.set(false)
                on:drop=move |e: web_sys::DragEvent| { e.prevent_default(); over.set(false); add(e.data_transfer().and_then(|d| d.files())); }>
                <Icon name="upload" size=28/>
                <span class="label">{move || t("import.drop")}</span>
                <span class="supporting">{move || t("import.drop_hint")}</span>
                <input type="file" multiple accept=".yaml,.yml" class="sr-only" on:change=move |e| {
                    let input = e.target().and_then(|t| t.dyn_into::<web_sys::HtmlInputElement>().ok());
                    add(input.and_then(|i| i.files()));
                }/>
            </label>
            {move || (!files.get().is_empty()).then(|| view! {
                <div class="hstack gap-2 wrap">{files.get().into_iter().map(|(n, _)| {
                    let n2 = n.clone();
                    view! { <span class="token">{n}<button class="btn ghost icon sm" aria-label="remove" on:click=move |e| { e.prevent_default(); files.update(|v| v.retain(|(x, _)| *x != n2)); }><Icon name="x" size=12/></button></span> }
                }).collect_view()}</div>
            })}
            <div class="grid grid-3">
                <label class="field">
                    <span class="label">{move || t("import.folder")}</span>
                    <select class="select" on:change=move |e| folder.set(event_target_value(&e))>
                        {move || folders.get().into_iter().map(|d| view! { <option value=d.clone()>{d.clone()}</option> }).collect_view()}
                    </select>
                </label>
                <label class="field">
                    <span class="label">{move || t("import.sigma_alert")}</span>
                    <input class="input" prop:value=move || alert.get() on:input=move |e| alert.set(event_target_value(&e))/>
                    <span class="hint">{move || t("import.sigma_hint")}</span>
                </label>
                <label class="field">
                    <span class="label">{move || t("import.sigma_index")}</span>
                    <input class="input" prop:value=move || index.get() on:input=move |e| index.set(event_target_value(&e))/>
                    <span class="hint">{move || t("import.sigma_hint")}</span>
                </label>
                <label class="checkbox" style="align-self: center"><input type="checkbox" prop:checked=move || overwrite.get() on:change=move |e| overwrite.set(event_target_checked(&e))/>{move || t("import.overwrite")}</label>
            </div>
            {move || (!results.get().is_empty()).then(|| view! {
                <div class="vstack gap-2">
                    {results.get().into_iter().map(|r| {
                        let ok = r["ok"] == Value::Bool(true);
                        view! {
                            <div class="hstack gap-2 top">
                                <span style="padding-top: var(--spacing-1)"><Dot variant=if ok { "success".to_string() } else { "error".to_string() }/></span>
                                <div class="vstack fill">
                                    <span class="label">{s(&r, "name")}</span>
                                    <span class=if ok { "supporting secondary mono" } else { "supporting t-error" } style="white-space: pre-wrap">{if ok { arr(&r, "paths").iter().filter_map(|p| p.as_str().map(String::from)).collect::<Vec<_>>().join(", ") } else { s(&r, "error") }}</span>
                                </div>
                            </div>
                        }
                    }).collect_view()}
                </div>
            })}
        </Dialog>
    }
}
