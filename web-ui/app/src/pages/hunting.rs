//! Threat hunting: the catalogue of hunts (search, pack and method filters, run one, launch a campaign on a selection)
//! and the journal of campaigns (progress, results by hunt). A hunt is edited with the rule editor (`/hunting/edit`).

use crate::api::{self, enc, load};
use crate::i18n::t;
use crate::pages::rule_edit::test_result;
use crate::ui::{Badge, Banner, Dialog, Dot, Empty, Icon, Spinner, ago, arr, dur, err_toast, f, num, ok_toast, s, state_view, when};
use leptos::prelude::*;
use leptos::task::spawn_local;
use leptos_router::hooks::{use_navigate, use_query_map};
use serde_json::{Value, json};
use std::collections::BTreeSet;

/// Seconds of `lookback` as a short text (`30 d`, `12 h`).
fn range_text(secs: f64) -> String {
    if secs >= 86_400.0 { format!("{} d", (secs / 86_400.0).round()) } else { format!("{} h", (secs / 3_600.0).round()) }
}

fn pack_label(pack: &str) -> String {
    match pack {
        "linux" => "Linux",
        "windows" => "Windows",
        "web" => "Web",
        "firewall" => "Firewall",
        p => p,
    }
    .to_string()
}

fn pack_icon(pack: &str) -> &'static str {
    match pack {
        "linux" => "code",
        "windows" => "shield",
        "web" => "globe",
        "firewall" => "layers",
        _ => "folder",
    }
}

fn method_label(m: &str) -> String {
    match m {
        "hypothesis" => t("hunt.method_hypothesis").to_string(),
        "cti" => t("hunt.method_cti").to_string(),
        "data" => t("hunt.method_data").to_string(),
        _ => "—".into(),
    }
}

fn state_text(state: &str) -> String {
    t(match state {
        "pending" => "camp.state_pending",
        "running" => "camp.state_running",
        "done" => "camp.state_done",
        "error" => "camp.state_error",
        "skipped" => "camp.state_skipped",
        "cancelled" => "camp.state_cancelled",
        "interrupted" => "camp.state_interrupted",
        _ => "camp.state_pending",
    })
    .to_string()
}

fn state_dot(state: &str) -> &'static str {
    match state {
        "done" => "success",
        "error" | "interrupted" => "error",
        "running" => "info",
        "cancelled" | "skipped" => "warning",
        _ => "",
    }
}

fn tabs(campaigns: bool) -> impl IntoView {
    view! {
        <div class="tabs" role="tablist">
            <a role="tab" class="tab-link" href="/hunting" aria-selected=(!campaigns).to_string()><Icon name="target" size=16/>{move || t("hunt.tab_hunts")}</a>
            <a role="tab" class="tab-link" href="/hunting/campaigns" aria-selected=campaigns.to_string()><Icon name="history" size=16/>{move || t("hunt.tab_campaigns")}</a>
        </div>
    }
}

// ---- catalogue ----

#[component]
pub fn Hunting() -> impl IntoView {
    let list = load(|| Some("/hunts".into()));
    let query = use_query_map();
    // `?pack=` from a link; the tiles and the select change it.
    let pack = RwSignal::new(query.get_untracked().get("pack").unwrap_or_default());
    let q = RwSignal::new(String::new());
    let method = RwSignal::new(String::new());
    let kind = RwSignal::new(String::new());
    let sort = RwSignal::new(("name".to_string(), true));
    let selected: RwSignal<BTreeSet<String>> = RwSignal::new(BTreeSet::new());
    let page = RwSignal::new(0usize);
    let size = RwSignal::new(20usize);
    let launch = RwSignal::new(false);
    // The hunt run from the table, in a dialog.
    let run_open = RwSignal::new(false);
    let run_hunt = RwSignal::new(Value::Null);

    let all = move || list.ok().map(|v| arr(&v, "hunts")).unwrap_or_default();
    let rows = Memo::new(move |_| {
        let ql = q.get().to_lowercase();
        let mut r: Vec<Value> = all()
            .into_iter()
            .filter(|r| {
                ql.is_empty()
                    || s(r, "name").to_lowercase().contains(&ql)
                    || s(&r["omega"], "hypothesis").to_lowercase().contains(&ql)
                    || s(&r["omega"], "description").to_lowercase().contains(&ql)
                    || r["mitre"].to_string().to_lowercase().contains(&ql)
            })
            .filter(|r| pack.get().is_empty() || r["pack"] == pack.get().as_str())
            .filter(|r| method.get().is_empty() || r["omega"]["method"] == method.get().as_str())
            .filter(|r| kind.get().is_empty() || r["type"] == kind.get().as_str())
            .collect();
        let (key, asc) = sort.get();
        r.sort_by(|a, b| {
            let o = match key.as_str() {
                "type" => s(a, "type").cmp(&s(b, "type")),
                "pack" => s(a, "pack").cmp(&s(b, "pack")),
                "method" => s(&a["omega"], "method").cmp(&s(&b["omega"], "method")),
                "lookback" => f(a, "lookback").total_cmp(&f(b, "lookback")),
                _ => s(a, "name").to_lowercase().cmp(&s(b, "name").to_lowercase()),
            };
            if asc { o } else { o.reverse() }
        });
        r
    });
    Effect::new(move |_| {
        (q.get(), pack.get(), method.get(), kind.get(), sort.get(), size.get());
        page.set(0);
    });
    let shown = Memo::new(move |_| {
        let (p, n) = (page.get(), size.get());
        rows.with(|r| r.iter().skip(p * n).take(n).cloned().collect::<Vec<_>>())
    });
    let packs = move || all().iter().map(|r| s(r, "pack")).collect::<BTreeSet<_>>();
    let types = move || all().iter().map(|r| s(r, "type")).collect::<BTreeSet<_>>();
    let methods = ["hypothesis", "cti", "data"];
    let th = move |key: &'static str, label: &'static str| {
        view! {
            <th class="th-sort" on:click=move |_| sort.update(|(k, a)| if k == key { *a = !*a } else { *k = key.into(); *a = true })>
                {move || t(label)}
                {move || (sort.get().0 == key).then(|| if sort.get().1 { " ↑" } else { " ↓" })}
            </th>
        }
    };
    // The paths a campaign launched from this page runs: the selection, else every hunt the filters leave.
    let campaign_paths = move || -> Vec<String> {
        let sel = selected.get_untracked();
        if sel.is_empty() { rows.get_untracked().iter().map(|r| s(r, "path")).collect() } else { sel.into_iter().collect() }
    };
    let campaign_count = move || {
        let n = selected.get().len();
        if n > 0 { n } else { rows.get().len() }
    };

    view! {
        <div class="page">
            {tabs(false)}
            <div class="grid grid-4">
                {["windows", "linux", "web", "firewall"].into_iter().map(|p| view! {
                    <button class="card tile is-interactive" style="text-align: start" class:is-selected=move || pack.get() == p
                        on:click=move |_| pack.update(|x| *x = if x == p { String::new() } else { p.into() })>
                        <div class="tile-top"><Icon name=pack_icon(p) size=16/><span class="label">{pack_label(p)}</span></div>
                        <div class="display">{move || all().iter().filter(|r| r["pack"] == p).count()}</div>
                    </button>
                }).collect_view()}
            </div>
            <div class="card">
                <div class="card-head wrap gap-2">
                    <div class="input-icon fill" style="min-width: calc(var(--spacing-12) * 5)">
                        <Icon name="search" size=16/>
                        <input class="input" type="search" placeholder=move || t("hunt.search") prop:value=move || q.get() on:input=move |e| q.set(event_target_value(&e))/>
                    </div>
                    <select class="select" aria-label=move || t("hunt.pack") prop:value=move || pack.get() on:change=move |e| pack.set(event_target_value(&e))>
                        <option value="">{move || t("hunt.all_packs")}</option>
                        {move || packs().into_iter().map(|p| view! { <option value=p.clone()>{pack_label(&p)}</option> }).collect_view()}
                    </select>
                    <select class="select" aria-label=move || t("hunt.method") on:change=move |e| method.set(event_target_value(&e))>
                        <option value="">{move || t("hunt.all_methods")}</option>
                        {methods.map(|m| view! { <option value=m>{move || method_label(m)}</option> })}
                    </select>
                    <select class="select" aria-label=move || t("rules.type") on:change=move |e| kind.set(event_target_value(&e))>
                        <option value="">{move || t("hunt.all_types")}</option>
                        {move || types().into_iter().map(|k| view! { <option value=k.clone()>{k.clone()}</option> }).collect_view()}
                    </select>
                    <button class="btn outline admin-only" disabled=move || rows.get().is_empty() on:click=move |_| launch.set(true)>
                        <Icon name="play" size=16/>{move || if selected.get().is_empty() { t("hunt.launch_filtered") } else { t("hunt.launch_selected") }}
                    </button>
                    <a class="btn primary admin-only" href="/hunting/new"><Icon name="plus" size=16/>{move || t("hunt.new")}</a>
                </div>
                <Show when=move || !selected.get().is_empty()>
                    <div class="hstack gap-2 pad-4" style="background: var(--color-accent-muted)">
                        <span class="label fill">{move || format!("{} {}", selected.get().len(), t("hunt.selected"))}</span>
                        <button class="btn ghost sm" on:click=move |_| selected.set(BTreeSet::new())>{move || t("cancel")}</button>
                    </div>
                </Show>
                {move || state_view(&list)}
                {move || (list.ok().is_some() && rows.get().is_empty()).then(|| view! {
                    <Empty icon="target" title=Signal::derive(|| t("hunt.none").to_string()) text=Signal::derive(|| t("hunt.none_text").to_string())/>
                })}
                <Show when=move || !rows.get().is_empty()>
                    <div class="table-wrap">
                        <table class="table">
                            <thead><tr>
                                <th class="col-check"><input type="checkbox" aria-label=move || t("rules.select_all")
                                    prop:checked=move || { let sel = selected.get(); !shown.get().is_empty() && shown.get().iter().all(|r| sel.contains(&s(r, "path"))) }
                                    on:change=move |e| if event_target_checked(&e) { selected.set(shown.get_untracked().iter().map(|r| s(r, "path")).collect()) } else { selected.set(BTreeSet::new()) }/></th>
                                {th("name", "hunt.name")}
                                {th("pack", "hunt.pack")}
                                {th("type", "rules.type")}
                                {th("method", "hunt.method")}
                                {th("lookback", "hunt.lookback")}
                                <th>"ATT&CK"</th>
                                <th></th>
                            </tr></thead>
                            <tbody>
                                <For each=move || shown.get() key=|r| s(r, "path") let:r>
                                    {
                                        let path = s(&r, "path");
                                        let (p1, p2, p3) = (path.clone(), path.clone(), path.clone());
                                        let edit = format!("/hunting/edit?path={}", enc(&path));
                                        let edit2 = edit.clone();
                                        let hypothesis = s(&r["omega"], "hypothesis");
                                        let tip = hypothesis.clone();
                                        let hunt = r.clone();
                                        let method = s(&r["omega"], "method");
                                        let err = r["load_error"].as_str().map(String::from);
                                        view! {
                                            <tr class:is-selected=move || selected.get().contains(&p1)>
                                                <td class="col-check"><input type="checkbox" aria-label=s(&r, "name") prop:checked=move || selected.get().contains(&p2)
                                                    on:change=move |e| { let c = event_target_checked(&e); selected.update(|s| { if c { s.insert(p3.clone()); } else { s.remove(&p3); } }); }/></td>
                                                <td style="max-width: calc(var(--spacing-12) * 9)">
                                                    <a class="vstack" href=edit>
                                                        <span class="label truncate">{s(&r, "name")}{err.map(|e| view! { " " <Badge label=t("state.invalid").to_string() variant="error".to_string()/><span class="hidden">{e}</span> })}</span>
                                                        <span class="supporting secondary truncate" title=tip>{hypothesis}</span>
                                                    </a>
                                                </td>
                                                <td><span class="hstack gap-1"><Icon name=pack_icon(&s(&r, "pack")) size=14/>{pack_label(&s(&r, "pack"))}</span></td>
                                                <td><span class="token mono">{s(&r, "type")}</span></td>
                                                <td>{method_label(&method)}</td>
                                                <td class="num">{range_text(f(&r, "lookback"))}</td>
                                                <td><div class="hstack gap-1 wrap">{arr(&r, "mitre").iter().take(3).map(|m| view! { <span class="token mono" title=s(m, "name")>{s(m, "id")}</span> }).collect_view()}{(arr(&r, "mitre").len() > 3).then(|| view! { <span class="supporting secondary">{format!("+{}", arr(&r, "mitre").len() - 3)}</span> })}</div></td>
                                                <td style="text-align: end; white-space: nowrap">
                                                    <button class="btn ghost icon sm" title=t("hunt.run") on:click=move |_| { run_hunt.set(hunt.clone()); run_open.set(true); }><Icon name="play" size=16/></button>
                                                    <a class="btn ghost icon sm" title=t("edit") href=edit2><Icon name="edit" size=16/></a>
                                                </td>
                                            </tr>
                                        }
                                    }
                                </For>
                            </tbody>
                        </table>
                    </div>
                    <div class="hstack between pad-4">
                        <span class="supporting secondary">{move || format!("{} – {} / {} ({} {})", page.get() * size.get() + 1, page.get() * size.get() + shown.get().len(), rows.get().len(), all().len(), t("hunt.count"))}</span>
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
        </div>
        <RunDialog open=run_open hunt=run_hunt/>
        <LaunchDialog open=launch count=Signal::derive(campaign_count) paths=Callback::new(move |_| campaign_paths())/>
    }
}

/// One hunt over its own range, result in a dialog.
#[component]
fn RunDialog(open: RwSignal<bool>, hunt: RwSignal<Value>) -> impl IntoView {
    let result: RwSignal<Option<Result<Value, String>>> = RwSignal::new(None);
    let busy = RwSignal::new(false);
    Effect::new(move |_| {
        if !open.get() {
            return;
        }
        let h = hunt.get_untracked();
        let path = s(&h, "path");
        if path.is_empty() {
            return;
        }
        result.set(None);
        busy.set(true);
        let hours = (f(&h, "lookback") / 3600.0).max(1.0);
        spawn_local(async move {
            let r = api::post("/rule/test", &json!({"path": path, "hours": hours})).await;
            result.try_set(Some(r));
            busy.try_set(false);
        });
    });
    view! {
        <Dialog title=Signal::derive(move || format!("{} · {}", t("hunt.run_title"), s(&hunt.get(), "name"))) open=open wide=true
            footer=move || view! {
                <a class="btn ghost" href=format!("/hunting/edit?path={}", enc(&s(&hunt.get_untracked(), "path")))><Icon name="edit" size=16/>{t("hunt.edit")}</a>
                <button class="btn primary" on:click=move |_| open.set(false)>{t("close")}</button>
            }>
            <p class="supporting secondary">{move || { let h = hunt.get(); format!("{} · {}", s(&h["omega"], "hypothesis"), range_text(f(&h, "lookback"))) }}</p>
            {move || busy.get().then(|| view! { <div class="empty"><Spinner/><span class="supporting">{t("hunt.running")}</span></div> })}
            {move || result.get().map(|r| match r {
                Err(e) => view! { <Banner variant="error" text=e/> }.into_any(),
                Ok(v) => test_result(&v).into_any(),
            })}
        </Dialog>
    }
}

/// Name and range of a campaign, then `POST /campaigns`.
#[component]
fn LaunchDialog(open: RwSignal<bool>, count: Signal<usize>, paths: Callback<(), Vec<String>>) -> impl IntoView {
    let name = RwSignal::new(String::new());
    let own = RwSignal::new(true);
    let days = RwSignal::new("30".to_string());
    let busy = RwSignal::new(false);
    let navigate = use_navigate();
    let go = move || {
        let navigate = navigate.clone();
        let mut body = json!({"paths": paths.run(()), "name": name.get_untracked()});
        if !own.get_untracked() {
            body["days"] = json!(days.get_untracked().parse::<f64>().unwrap_or(30.0));
        }
        busy.set(true);
        spawn_local(async move {
            match api::post("/campaigns", &body).await {
                Ok(v) => {
                    ok_toast(t("hunt.launched"));
                    open.set(false);
                    navigate(&format!("/hunting/campaign?id={}", enc(&s(&v, "id"))), Default::default());
                }
                Err(e) => err_toast(e),
            }
            busy.try_set(false);
        });
    };
    view! {
        <Dialog title=Signal::derive(|| t("hunt.launch").to_string()) open=open
            footer=move || {
                let go = go.clone();
                view! {
                    <button class="btn ghost" on:click=move |_| open.set(false)>{t("cancel")}</button>
                    <button class="btn primary" disabled=move || busy.get() on:click=move |_| go()><Icon name="play" size=16/>{t("hunt.launch")}</button>
                }
            }>
            <p class="supporting secondary">{move || format!("{} {} — {}", count.get(), t("hunt.count"), t("hunt.campaign_text"))}</p>
            <label class="field">
                <span class="label">{t("hunt.campaign_name")}</span>
                <input class="input" prop:value=move || name.get() on:input=move |e| name.set(event_target_value(&e))/>
            </label>
            <label class="hstack gap-2"><input type="radio" name="camp-range" prop:checked=move || own.get() on:change=move |_| own.set(true)/>{t("hunt.range_own")}</label>
            <label class="hstack gap-2"><input type="radio" name="camp-range" prop:checked=move || !own.get() on:change=move |_| own.set(false)/>{t("hunt.range_days")}
                <input class="input" style="width: calc(var(--spacing-12) * 2)" type="number" min="1" aria-label=t("hunt.days") disabled=move || own.get() prop:value=move || days.get() on:input=move |e| days.set(event_target_value(&e))/>
            </label>
        </Dialog>
    }
}

// ---- campaigns ----

#[component]
pub fn Campaigns() -> impl IntoView {
    let list = load(|| Some("/campaigns".into()));
    // Refreshed while one runs, and now and then otherwise.
    let h = set_interval_with_handle(move || list.refresh(), std::time::Duration::from_secs(3)).ok();
    on_cleanup(move || {
        if let Some(h) = h {
            h.clear()
        }
    });
    let rows = move || list.ok().map(|v| arr(&v, "campaigns")).unwrap_or_default();
    view! {
        <div class="page">
            {tabs(true)}
            <div class="card">
                {move || state_view(&list)}
                {move || (list.ok().is_some() && rows().is_empty()).then(|| view! {
                    <Empty icon="history" title=Signal::derive(|| t("camp.none").to_string()) text=Signal::derive(|| t("camp.none_text").to_string())/>
                })}
                <Show when=move || !rows().is_empty()>
                    <div class="table-wrap">
                        <table class="table">
                            <thead><tr>
                                <th>{move || t("camp.name")}</th><th>{move || t("camp.status")}</th><th>{move || t("camp.progress")}</th>
                                <th class="num">{move || t("camp.matches")}</th><th class="num">{move || t("camp.with_matches")}</th><th class="num">{move || t("camp.errors")}</th>
                                <th>{move || t("camp.created")}</th><th>{move || t("camp.by")}</th>
                            </tr></thead>
                            <tbody>
                                <For each=rows key=|c| format!("{}{}{}", s(c, "id"), s(c, "status"), c["totals"]["finished"]) let:c>
                                    {
                                        let st = s(&c, "status");
                                        let tot = c["totals"].clone();
                                        let href = format!("/hunting/campaign?id={}", enc(&s(&c, "id")));
                                        view! {
                                            <tr>
                                                <td><a class="label" href=href>{s(&c, "name")}</a></td>
                                                <td><span class="hstack gap-2"><Dot variant=state_dot(&st).to_string() pulsing=st == "running"/>{state_text(&st)}</span></td>
                                                <td class="num">{format!("{} / {}", num(f(&tot, "finished")), num(f(&tot, "total")))}</td>
                                                <td class="num">{num(f(&tot, "matches"))}</td>
                                                <td class="num">{num(f(&tot, "hunts_with_matches"))}</td>
                                                <td class="num">{num(f(&tot, "errors"))}</td>
                                                <td class="secondary" title=when(&s(&c, "created"))>{ago(&s(&c, "created"))}</td>
                                                <td class="secondary">{s(&c, "by")}</td>
                                            </tr>
                                        }
                                    }
                                </For>
                            </tbody>
                        </table>
                    </div>
                </Show>
            </div>
        </div>
    }
}

#[component]
pub fn CampaignView() -> impl IntoView {
    let query = use_query_map();
    let id = Memo::new(move |_| query.get().get("id").unwrap_or_default());
    let data = load(move || Some(format!("/campaign?id={}", enc(&id.get()))));
    let h = set_interval_with_handle(move || data.refresh(), std::time::Duration::from_secs(2)).ok();
    on_cleanup(move || {
        if let Some(h) = h {
            h.clear()
        }
    });
    let only = RwSignal::new(false);
    let nav = StoredValue::new_local(use_navigate());
    let doc = move || data.ok().unwrap_or(Value::Null);
    let running = move || doc()["status"] == "running";
    let cancel = move |_| {
        spawn_local(async move {
            match api::post("/campaign/cancel", &json!({"id": id.get_untracked()})).await {
                Ok(_) => ok_toast(t("camp.cancelled_done")),
                Err(e) => err_toast(e),
            }
            data.refresh();
        })
    };
    let delete = move |_| {
        let navigate = nav.get_value();
        spawn_local(async move {
            match api::send("DELETE", &format!("/campaign?id={}", enc(&id.get_untracked())), &json!({})).await {
                Ok(_) => {
                    ok_toast(t("camp.deleted_done"));
                    navigate("/hunting/campaigns", Default::default());
                }
                Err(e) => err_toast(e),
            }
        })
    };
    let runs = move || {
        let mut r = arr(&doc(), "runs");
        if only.get() {
            r.retain(|x| x["matches"].as_i64().unwrap_or(0) > 0);
        }
        // Hunts with results first, then the errors, in the order they ran.
        r.sort_by_key(|x| (std::cmp::Reverse(x["matches"].as_i64().unwrap_or(0)), x["state"] != "error"));
        r
    };
    view! {
        <div class="page">
            {tabs(true)}
            {move || state_view(&data)}
            {move || data.ok().map(|d| {
                let st = s(&d, "status");
                let tot = d["totals"].clone();
                let pct = if f(&tot, "total") > 0.0 { f(&tot, "finished") * 100.0 / f(&tot, "total") } else { 0.0 };
                view! {
                    <div class="hstack gap-3 wrap">
                        <div class="vstack fill">
                            <div class="hstack gap-2"><span class="h3 truncate">{s(&d, "name")}</span><Badge label=state_text(&st) variant=state_dot(&st).to_string()/></div>
                            <span class="supporting secondary">{format!("{} · {}", when(&s(&d, "created")), s(&d, "by"))}</span>
                        </div>
                        <a class="btn ghost" href="/hunting/campaigns"><Icon name="chevron-left" size=16/>{t("camp.back")}</a>
                        <button class="btn outline admin-only" disabled=move || !running() on:click=cancel><Icon name="x" size=16/>{t("camp.cancel")}</button>
                        <button class="btn outline admin-only" disabled=move || running() on:click=delete><Icon name="trash" size=16/>{t("camp.delete")}</button>
                    </div>
                    <div class="grid grid-4">
                        <div class="card tile"><span class="label">{t("camp.progress")}</span><div class="display">{format!("{} / {}", num(f(&tot, "finished")), num(f(&tot, "total")))}</div><div class="progress"><span style=format!("width: {pct}%")></span></div></div>
                        <div class="card tile"><span class="label">{t("camp.matches")}</span><div class="display">{num(f(&tot, "matches"))}</div></div>
                        <div class="card tile"><span class="label">{t("camp.with_matches")}</span><div class="display">{num(f(&tot, "hunts_with_matches"))}</div></div>
                        <div class="card tile"><span class="label">{t("camp.errors")}</span><div class="display">{num(f(&tot, "errors"))}</div></div>
                    </div>
                }
            })}
            <div class="card">
                <div class="card-head">
                    <label class="hstack gap-2"><input type="checkbox" prop:checked=move || only.get() on:change=move |e| only.set(event_target_checked(&e))/>{t("camp.only_matches")}</label>
                </div>
                <div class="table-wrap">
                    <table class="table">
                        <thead><tr>
                            <th>{move || t("hunt.name")}</th><th>{move || t("hunt.pack")}</th><th>{move || t("camp.status")}</th>
                            <th class="num">{move || t("camp.matches")}</th><th class="num">{move || t("camp.hits")}</th><th class="num">{move || t("camp.seconds")}</th>
                        </tr></thead>
                        <tbody>
                            <For each=runs key=|r| format!("{}{}{}", s(r, "path"), s(r, "state"), r["matches"]) let:r>
                                {
                                    let st = s(&r, "state");
                                    let edit = format!("/hunting/edit?path={}", enc(&s(&r, "path")));
                                    let err = r["error"].as_str().map(String::from);
                                    let alerts = arr(&r, "alerts");
                                    let sample = r["sample"].clone();
                                    let has_detail = err.is_some() || !alerts.is_empty() || sample.as_array().is_some_and(|a| !a.is_empty());
                                    view! {
                                        <tr>
                                            <td style="max-width: calc(var(--spacing-12) * 9)">
                                                <a class="label truncate" href=edit>{s(&r, "name")}</a>
                                                {has_detail.then(|| view! {
                                                    <details>
                                                        <summary class="supporting secondary" style="cursor: pointer">{t("camp.detail")}</summary>
                                                        {err.map(|e| view! { <Banner variant="error" text=e/> })}
                                                        {alerts.into_iter().map(|a| view! { <pre class="code-block mt-2">{format!("{}\n{}", s(&a, "title"), s(&a, "body"))}</pre> }).collect_view()}
                                                        {sample.as_array().filter(|a| !a.is_empty()).map(|_| view! { <span class="label">{t("camp.sample")}</span><pre class="code-block mt-2">{serde_json::to_string_pretty(&sample).unwrap_or_default()}</pre> })}
                                                    </details>
                                                })}
                                            </td>
                                            <td>{pack_label(&s(&r, "pack"))}</td>
                                            <td><span class="hstack gap-2"><Dot variant=state_dot(&st).to_string() pulsing=st == "running"/>{state_text(&st)}</span></td>
                                            <td class="num">{r["matches"].as_f64().map(num).unwrap_or_else(|| "—".into())}</td>
                                            <td class="num">{r["hits"].as_f64().map(num).unwrap_or_else(|| "—".into())}</td>
                                            <td class="num">{r["seconds"].as_f64().map(dur).unwrap_or_else(|| "—".into())}</td>
                                        </tr>
                                    }
                                }
                            </For>
                        </tbody>
                    </table>
                </div>
            </div>
        </div>
    }
}
