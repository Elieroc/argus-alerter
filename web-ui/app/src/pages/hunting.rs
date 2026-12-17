//! Threat hunting: the catalogue of hunts (search, pack and method filters, run one, launch a campaign on a selection)
//! and the journal of campaigns (progress, results by hunt). A hunt is edited with the rule editor (`/hunting/edit`).

use crate::api::{self, enc, load};
use crate::i18n::t;
use crate::pages::llm::{Analysis, verdict_label, verdict_variant};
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

fn tabs(active: &'static str) -> impl IntoView {
    let tab = |href: &'static str, key: &'static str, icon: &'static str, label: &'static str| {
        view! { <a role="tab" class="tab-link" href=href aria-selected=(active == key).to_string()><Icon name=icon size=16/>{move || t(label)}</a> }
    };
    view! {
        <div class="tabs" role="tablist">
            {tab("/hunting", "hunts", "target", "hunt.tab_hunts")}
            {tab("/hunting/campaigns", "campaigns", "history", "hunt.tab_campaigns")}
            {tab("/hunting/planning", "planning", "calendar", "hunt.tab_planning")}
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
    let schedule = RwSignal::new(false);
    let preset: RwSignal<Vec<String>> = RwSignal::new(Vec::new());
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
    let nav = use_navigate();
    let navigate_planning = move || nav("/hunting/planning", Default::default());
    let campaign_count = move || {
        let n = selected.get().len();
        if n > 0 { n } else { rows.get().len() }
    };

    view! {
        <div class="page">
            {tabs("hunts")}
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
                    <button class="btn outline admin-only" disabled=move || rows.get().is_empty() on:click=move |_| { preset.set(campaign_paths()); schedule.set(true); }>
                        <Icon name="calendar" size=16/>{move || t("plan.schedule")}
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
        <ScheduleDialog open=schedule preset=preset done=Callback::new(move |_| navigate_planning())/>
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
    let ai = RwSignal::new(false);
    let busy = RwSignal::new(false);
    let navigate = use_navigate();
    let go = move || {
        let navigate = navigate.clone();
        let lang = if crate::i18n::lang().get_untracked() == crate::i18n::Lang::Fr { "fr" } else { "en" };
        let mut body = json!({"paths": paths.run(()), "name": name.get_untracked(), "ai": ai.get_untracked(), "lang": lang});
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
                    <button class="btn primary" disabled=move || busy.get() on:click=move |_| go()>
                        <Icon name=if ai.get() { "sparkles" } else { "play" } size=16/>{move || if ai.get() { t("camp.launch_ai") } else { t("hunt.launch") }}
                    </button>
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
            <AiToggle ai=ai/>
        </Dialog>
    }
}

// ---- AI pilot ----

/// The "pilot the campaign by AI" card of the launch and schedule windows.
#[component]
fn AiToggle(ai: RwSignal<bool>) -> impl IntoView {
    view! {
        <button type="button" class="ai-pilot admin-only" class:is-on=move || ai.get() aria-pressed=move || ai.get().to_string() on:click=move |_| ai.update(|a| *a = !*a)>
            <span class="ai-pilot-icon"><Icon name="sparkles" size=20/></span>
            <span class="vstack gap-1">
                <span class="label">{move || t("camp.ai_pilot")}</span>
                <span class="supporting secondary">{move || t("camp.ai_pilot_text")}</span>
            </span>
            <span class="ai-pilot-check"><Icon name="check" size=14/></span>
        </button>
        <Show when=move || ai.get()>
            <div class="ai-note"><Icon name="info" size=14/><span>{move || t("camp.ai_pilot_note")}</span></div>
        </Show>
    }
}

fn risk_variant(r: &str) -> &'static str {
    match r {
        "critical" => "error",
        "high" => "orange",
        "medium" => "warning",
        "low" => "info",
        "none" => "success",
        _ => "neutral",
    }
}

fn prio_variant(p: &str) -> &'static str {
    match p {
        "high" => "error",
        "medium" => "warning",
        _ => "info",
    }
}

/// Threats first, then what needs a look, the benign ones last; hunts the AI has not reached yet in between.
fn verdict_rank(r: &Value) -> u8 {
    match r["ai"]["verdict"].as_str() {
        Some("true_positive") => 0,
        Some("needs_review") => 1,
        Some("benign_true_positive") => 3,
        Some("false_positive") => 4,
        _ => 2,
    }
}

fn is_ai(d: &Value) -> bool {
    d["ai"]["enabled"] == Value::Bool(true)
}

fn ai_badge() -> impl IntoView {
    view! { <span class="badge purple ai-badge"><Icon name="sparkles" size=12/>{move || t("camp.ai_badge")}</span> }
}

/// The queries the AI ran for one hunt: tool, what it asked, how many documents answered.
#[component]
fn Steps(steps: Vec<Value>, #[prop(optional)] live: bool) -> impl IntoView {
    view! {
        <ol class="steps">
            {steps.into_iter().map(|st| {
                let err = st["ok"] == Value::Bool(false);
                let tool = s(&st, "tool");
                let total = st["total"].as_f64();
                let note = s(&st, "error");
                view! {
                    <li class="step" class:is-error=err>
                        <div class="step-head"><span class=format!("token mono tool-{tool}")>{tool.clone()}</span></div>
                        <div class="step-meta">
                            {total.map(|n| view! { <span class="step-total">{format!("{} {}", num(n), t("camp.ai_docs"))}</span> })}
                            <span>{dur(f(&st, "ms") / 1000.0)}</span>
                        </div>
                        <div class="step-input">{s(&st, "input")}</div>
                        {err.then(|| view! { <div class="step-input" style="color: var(--color-error)">{note}</div> })}
                    </li>
                }
            }).collect_view()}
            {live.then(|| view! { <li class="step is-live"><div class="step-head"><Spinner/><span class="supporting secondary">{move || t("camp.ai_steps_live")}</span></div></li> })}
        </ol>
    }
}

/// The verdict of the AI on one hunt, in the table.
fn verdict_cell(r: &Value) -> AnyView {
    let st = s(r, "ai_state");
    match st.as_str() {
        "done" => {
            let v = s(&r["ai"], "verdict");
            view! { <span class="hstack gap-2"><Badge label=verdict_label(&v) variant=verdict_variant(&v).to_string()/><span class="supporting secondary num">{format!("{:.0} %", f(&r["ai"], "confidence") * 100.0)}</span></span> }.into_any()
        }
        "running" => view! { <span class="hstack gap-2 supporting"><Spinner/>{format!("{} · {}", t("camp.ai_investigating"), arr(r, "ai_live").len())}</span> }.into_any(),
        "pending" => view! { <span class="supporting secondary">{t("camp.ai_queued")}</span> }.into_any(),
        "error" => view! { <Badge label=t("camp.ai_failed").to_string() variant="error".to_string()/> }.into_any(),
        "skipped" => view! { <span class="supporting secondary">{if r["ai_reason"] == "cancelled" { t("camp.ai_cancelled") } else { t("camp.ai_limit") }}</span> }.into_any(),
        _ => view! { <span class="supporting secondary">"—"</span> }.into_any(),
    }
}

/// Everything about one hunt run, under its row: the verdict and the investigation of the AI, then the raw results.
fn run_panel(r: &Value) -> AnyView {
    let st = s(r, "ai_state");
    let err = r["error"].as_str().map(String::from);
    let ai_err = r["ai_error"].as_str().map(String::from);
    let alerts = arr(r, "alerts");
    let sample = r["sample"].clone();
    let steps = if st == "running" { arr(r, "ai_live") } else { arr(&r["ai"], "steps") };
    let running = st == "running";
    let ai = r["ai"].is_object().then(|| r["ai"].clone());
    let show_ai = running || ai.is_some() || ai_err.is_some();
    view! {
        <div class="run-panel">
            {show_ai.then(|| view! {
                <section>
                    <span class="label hstack gap-2"><Icon name="sparkles" size=14/>{t("camp.ai_verdict")}</span>
                    {ai.map(|a| view! { <Analysis llm=a/> })}
                    {running.then(|| view! { <span class="supporting secondary">{t("camp.ai_steps_live")}</span> })}
                    {ai_err.map(|e| view! { <Banner variant="error" text=e/> })}
                </section>
                <section>
                    <span class="label hstack gap-2"><Icon name="search" size=14/>{format!("{} ({})", t("camp.ai_steps"), steps.len())}</span>
                    {if steps.is_empty() && !running { view! { <span class="supporting secondary">{t("camp.ai_no_steps")}</span> }.into_any() } else { view! { <Steps steps=steps.clone() live=running/> }.into_any() }}
                </section>
            })}
            {err.map(|e| view! { <section class="span-2"><Banner variant="error" text=e/></section> })}
            {(!alerts.is_empty()).then(|| view! {
                <section class="span-2">
                    <span class="label">{format!("Matches ({})", alerts.len())}</span>
                    {alerts.iter().map(|a| view! { <pre class="code-block">{format!("{}\n{}", s(a, "title"), s(a, "body"))}</pre> }).collect_view()}
                </section>
            })}
            {sample.as_array().filter(|a| !a.is_empty()).map(|_| view! {
                <section class="span-2">
                    <details>
                        <summary class="label" style="cursor: pointer">{t("camp.sample")}</summary>
                        <pre class="code-block mt-2">{serde_json::to_string_pretty(&sample).unwrap_or_default()}</pre>
                    </details>
                </section>
            })}
        </div>
    }
    .into_any()
}

/// The report of the AI at the top of a campaign: where it stands, then what it concluded and what to do first.
#[component]
fn AiReport(doc: Value, open: RwSignal<BTreeSet<String>>, verdict: RwSignal<String>) -> impl IntoView {
    let ai = doc["ai"].clone();
    let state = s(&ai, "state");
    let tot = doc["totals"]["ai"].clone();
    let planned = f(&tot, "planned");
    let finished = f(&tot, "finished");
    let report = ai["report"].clone();
    let risk = s(&report, "risk");
    let working = matches!(state.as_str(), "running" | "reporting") || (state == "pending" && doc["status"] == "running");
    let runs = arr(&doc, "runs");
    let live: Vec<(String, String)> = runs
        .iter()
        .filter(|r| r["ai_state"] == "running")
        .take(3)
        .map(|r| (s(r, "name"), arr(r, "ai_live").last().map(|l| format!("{}  {}", s(l, "tool"), s(l, "input"))).unwrap_or_else(|| t("camp.ai_steps_live").to_string())))
        .collect();
    // A finding opens the row of its hunt and scrolls to it.
    let names: Vec<(String, String)> = runs.iter().map(|r| (s(r, "name"), s(r, "path"))).collect();
    let jump = move |hunt: String| {
        if let Some((_, path)) = names.iter().find(|(n, _)| *n == hunt) {
            verdict.set(String::new());
            open.update(|o| {
                o.insert(path.clone());
            });
            set_timeout(
                move || {
                    if let Some(el) = document().get_element_by_id(&format!("run-{hunt}")) {
                        el.scroll_into_view();
                    }
                },
                std::time::Duration::from_millis(80),
            );
        }
    };
    let chips = [("true_positive", "error"), ("needs_review", "warning"), ("benign_true_positive", "teal"), ("false_positive", "success")];
    let model = s(&report, "model");
    let findings = arr(&report, "findings");
    let next = arr(&report, "next_steps");
    let headline = s(&report, "headline");
    let error = ai["error"].as_str().map(String::from);
    view! {
        <div class="card ai-report" class:is-working=working>
            <div class="card-head wrap gap-3">
                <span class="tile-icon is-purple"><Icon name="sparkles" size=16/></span>
                <span class="h3 fill">{move || t("camp.ai_report")}</span>
                {(!risk.is_empty()).then(|| view! { <Badge label=format!("{} · {}", t("camp.risk"), t(&format!("camp.risk_{risk}"))) variant=risk_variant(&risk).to_string()/> })}
                {(!model.is_empty()).then(|| view! { <span class="supporting secondary">{format!("{model} · {} → {} tokens", num(f(&report, "tokens_in")), num(f(&report, "tokens_out")))}</span> })}
            </div>
            <div class="vstack gap-4 pad-4">
                {(state == "pending" && working).then(|| view! { <span class="supporting secondary hstack gap-2"><Spinner/>{t("camp.ai_waiting")}</span> })}
                {(state == "running").then(|| view! {
                    <div class="vstack gap-2">
                        <div class="hstack between"><span class="label hstack gap-2"><Spinner/>{t("camp.ai_running")}</span><span class="supporting secondary num">{format!("{} / {} {}", num(finished), num(planned), t("camp.ai_running_text"))}</span></div>
                        <div class="progress"><span style=format!("width: {}%", if planned > 0.0 { finished * 100.0 / planned } else { 0.0 })></span></div>
                    </div>
                })}
                {(state == "nothing").then(|| view! { <span class="supporting secondary hstack gap-2"><Icon name="check" size=16/>{t("camp.ai_nothing")}</span> })}
                {(state == "reporting").then(|| view! { <span class="label hstack gap-2"><Spinner/>{t("camp.ai_reporting")}</span> })}
                {(!live.is_empty() && state == "running").then(|| view! {
                    <div class="ai-live" aria-label=t("camp.ai_live")>
                        {live.into_iter().map(|(n, step)| view! {
                            <div class="ai-live-row"><Dot variant="info".to_string() pulsing=true/><div class="vstack" style="min-width: 0"><span class="label truncate">{n}</span><span class="supporting secondary mono truncate">{step}</span></div></div>
                        }).collect_view()}
                    </div>
                })}
                {error.map(|e| view! { <Banner variant=if report.is_object() { "warning" } else { "error" } text=e/> })}
                {(!headline.is_empty()).then(|| view! { <p class="ai-headline">{headline}</p> })}
                {(planned > 0.0).then(|| view! {
                    <div class="ai-counts">
                        {chips.into_iter().map(|(v, tone)| {
                            let n = f(&tot, v);
                            view! {
                                <button type="button" class=format!("ai-count is-{tone}") class:is-zero=n == 0.0 style="cursor: pointer" title=verdict_label(v)
                                    on:click=move |_| verdict.update(|x| *x = if x == v { String::new() } else { v.into() })>
                                    <b>{num(n)}</b>{verdict_label(v)}
                                </button>
                            }
                        }).collect_view()}
                    </div>
                })}
                {(!findings.is_empty() || !next.is_empty()).then(|| view! {
                    <div class="ai-cols">
                        <div class="vstack gap-2">
                            <span class="label">{t("camp.ai_findings")}</span>
                            {findings.into_iter().map(|x| {
                                let hunt = s(&x, "hunt");
                                let jump = jump.clone();
                                let prio = s(&x, "priority");
                                view! {
                                    <button type="button" class="ai-finding" title=t("camp.expand") on:click=move |_| jump(hunt.clone())>
                                        <Badge label=t(&format!("camp.prio_{prio}")).to_string() variant=prio_variant(&prio).to_string()/>
                                        <span class="vstack gap-1" style="min-width: 0"><span class="label mono truncate">{s(&x, "hunt")}</span><span class="supporting">{s(&x, "why")}</span></span>
                                    </button>
                                }
                            }).collect_view()}
                        </div>
                        <div class="vstack gap-2">
                            <span class="label">{t("camp.ai_next")}</span>
                            <ol class="ai-next">{next.into_iter().map(|n| view! { <li class="supporting">{n.as_str().unwrap_or_default().to_string()}</li> }).collect_view()}</ol>
                        </div>
                    </div>
                })}
            </div>
        </div>
    }
}

// ---- campaigns ----

#[component]
pub fn Campaigns() -> impl IntoView {
    let list = load(|| Some("/campaigns".into()));
    let plans = load(|| Some("/schedules".into()));
    // Refreshed while one runs, and now and then otherwise.
    let h = set_interval_with_handle(move || { list.refresh(); plans.refresh(); }, std::time::Duration::from_secs(3)).ok();
    on_cleanup(move || {
        if let Some(h) = h {
            h.clear()
        }
    });
    let rows = move || list.ok().map(|v| arr(&v, "campaigns")).unwrap_or_default();
    // The schedules that will start something: one row each, with the date of the next run.
    let planned = move || plans.ok().map(|v| arr(&v, "schedules")).unwrap_or_default().into_iter().filter(|p| p["enabled"] == Value::Bool(true) && p["next_run"].is_string()).collect::<Vec<_>>();
    view! {
        <div class="page">
            {tabs("campaigns")}
            <div class="card">
                {move || state_view(&list)}
                {move || (list.ok().is_some() && rows().is_empty() && planned().is_empty()).then(|| view! {
                    <Empty icon="history" title=Signal::derive(|| t("camp.none").to_string()) text=Signal::derive(|| t("camp.none_text").to_string())/>
                })}
                <Show when=move || !rows().is_empty() || !planned().is_empty()>
                    <div class="table-wrap">
                        <table class="table">
                            <thead><tr>
                                <th>{move || t("camp.name")}</th><th>{move || t("camp.status")}</th><th>{move || t("camp.progress")}</th>
                                <th class="num">{move || t("camp.matches")}</th><th class="num">{move || t("camp.with_matches")}</th><th class="num">{move || t("camp.errors")}</th>
                                <th>{move || t("camp.ai_verdict")}</th>
                                <th>{move || t("camp.created")}</th><th>{move || t("camp.by")}</th>
                            </tr></thead>
                            <tbody>
                                <Show when=move || !planned().is_empty()>
                                    <tr class="group-row"><td colspan="9"><span class="hstack gap-2"><Icon name="calendar" size=14/>{move || t("plan.planned_group")}<span class="supporting secondary">{move || planned().len()}</span></span></td></tr>
                                </Show>
                                <For each=planned key=|p| format!("{}{}", s(p, "id"), s(p, "next_run")) let:p>
                                    {
                                        let every = p["every"].clone();
                                        let repeat = every.is_object();
                                        let ai = p["ai"] == Value::Bool(true);
                                        let next = s(&p, "next_run");
                                        view! {
                                            <tr class="is-planned">
                                                <td>
                                                    <span class="hstack gap-2"><a class="label" href="/hunting/planning">{s(&p, "name")}</a>{ai.then(ai_badge)}</span>
                                                    <span class="supporting secondary hstack gap-1"><Icon name=if repeat { "repeat" } else { "clock" } size=12/>{recurrence(&p)}</span>
                                                </td>
                                                <td><span class="badge planned"><Icon name="clock" size=12/>{move || t("plan.planned")}</span></td>
                                                <td class="num">{format!("{} hunt{}", arr(&p, "paths").len(), if arr(&p, "paths").len() > 1 { "s" } else { "" })}</td>
                                                <td class="num secondary">"—"</td><td class="num secondary">"—"</td><td class="num secondary">"—"</td>
                                                <td class="secondary">"—"</td>
                                                <td title=when(&next)><span class="label">{ago(&next)}</span><br/><span class="supporting secondary">{when(&next)}</span></td>
                                                <td class="secondary">{s(&p, "by")}</td>
                                            </tr>
                                        }
                                    }
                                </For>
                                <Show when=move || !planned().is_empty() && !rows().is_empty()>
                                    <tr class="group-row"><td colspan="9"><span class="hstack gap-2"><Icon name="history" size=14/>{move || t("plan.history_group")}</span></td></tr>
                                </Show>
                                <For each=rows key=|c| format!("{}{}{}{}{}", s(c, "id"), s(c, "status"), c["totals"]["finished"], s(&c["ai"], "state"), c["totals"]["ai"]["finished"]) let:c>
                                    {
                                        let st = s(&c, "status");
                                        let tot = c["totals"].clone();
                                        let href = format!("/hunting/campaign?id={}", enc(&s(&c, "id")));
                                        let ai = is_ai(&c);
                                        let sched = c["schedule"].is_object();
                                        let risk = s(&c["ai"]["report"], "risk");
                                        let ai_state = s(&c["ai"], "state");
                                        let threats = f(&tot["ai"], "true_positive");
                                        view! {
                                            <tr>
                                                <td><span class="hstack gap-2"><a class="label" href=href>{s(&c, "name")}</a>{ai.then(ai_badge)}{sched.then(|| view! { <span title=t("plan.from")><Icon name="calendar" size=14/></span> })}</span></td>
                                                <td><span class="hstack gap-2"><Dot variant=state_dot(&st).to_string() pulsing=st == "running"/>{state_text(&st)}</span></td>
                                                <td class="num">{format!("{} / {}", num(f(&tot, "finished")), num(f(&tot, "total")))}</td>
                                                <td class="num">{num(f(&tot, "matches"))}</td>
                                                <td class="num">{num(f(&tot, "hunts_with_matches"))}</td>
                                                <td class="num">{num(f(&tot, "errors"))}</td>
                                                <td>{if !ai { view! { <span class="supporting secondary">"—"</span> }.into_any() }
                                                    else if !risk.is_empty() { view! { <span class="hstack gap-2"><Badge label=t(&format!("camp.risk_{risk}")).to_string() variant=risk_variant(&risk).to_string()/>{(threats > 0.0).then(|| view! { <span class="supporting secondary">{format!("{} {}", num(threats), verdict_label("true_positive").to_lowercase())}</span> })}</span> }.into_any() }
                                                    else if matches!(ai_state.as_str(), "running" | "reporting" | "pending") && st == "running" { view! { <span class="hstack gap-2 supporting"><Spinner/>{t("camp.ai_investigating")}</span> }.into_any() }
                                                    else { view! { <span class="supporting secondary">"—"</span> }.into_any() }}</td>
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
    let verdict = RwSignal::new(String::new());
    let open: RwSignal<BTreeSet<String>> = RwSignal::new(BTreeSet::new());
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
        let d = doc();
        let mut r = arr(&d, "runs");
        if only.get() {
            r.retain(|x| x["matches"].as_i64().unwrap_or(0) > 0);
        }
        let v = verdict.get();
        if !v.is_empty() {
            r.retain(|x| x["ai"]["verdict"] == v.as_str());
        }
        // Hunts with results first, then the errors, in the order they ran; with the AI, by its verdict.
        if is_ai(&d) {
            r.sort_by_key(|x| (verdict_rank(x), std::cmp::Reverse(x["matches"].as_i64().unwrap_or(0))));
        } else {
            r.sort_by_key(|x| (std::cmp::Reverse(x["matches"].as_i64().unwrap_or(0)), x["state"] != "error"));
        }
        r
    };
    let toggle = move |path: String| {
        open.update(|o| {
            if !o.remove(&path) {
                o.insert(path);
            }
        })
    };
    view! {
        <div class="page">
            {tabs("campaigns")}
            {move || state_view(&data)}
            {move || data.ok().map(|d| {
                let st = s(&d, "status");
                let tot = d["totals"].clone();
                let pct = if f(&tot, "total") > 0.0 { f(&tot, "finished") * 100.0 / f(&tot, "total") } else { 0.0 };
                let ai = is_ai(&d);
                view! {
                    <div class="hstack gap-3 wrap">
                        <div class="vstack fill">
                            <div class="hstack gap-2 wrap"><span class="h3 truncate">{s(&d, "name")}</span><Badge label=state_text(&st) variant=state_dot(&st).to_string()/>{ai.then(ai_badge)}{d["schedule"].is_object().then(|| view! { <a class="badge info ai-badge" href="/hunting/planning"><Icon name="calendar" size=12/>{format!("{} · {}", t("plan.from"), s(&d["schedule"], "name"))}</a> })}</div>
                            <span class="supporting secondary">{format!("{} · {}", when(&s(&d, "created")), s(&d, "by"))}</span>
                        </div>
                        <a class="btn ghost" href="/hunting/campaigns"><Icon name="chevron-left" size=16/>{t("camp.back")}</a>
                        <button class="btn outline admin-only" disabled=move || !running() on:click=cancel><Icon name="x" size=16/>{t("camp.cancel")}</button>
                        <button class="btn outline admin-only" disabled=move || running() on:click=delete><Icon name="trash" size=16/>{t("camp.delete")}</button>
                    </div>
                    {ai.then(|| view! { <AiReport doc=d.clone() open=open verdict=verdict/> })}
                    <div class="grid grid-4">
                        <div class="card tile"><span class="label">{t("camp.progress")}</span><div class="display">{format!("{} / {}", num(f(&tot, "finished")), num(f(&tot, "total")))}</div><div class="progress"><span style=format!("width: {pct}%")></span></div></div>
                        <div class="card tile"><span class="label">{t("camp.matches")}</span><div class="display">{num(f(&tot, "matches"))}</div></div>
                        <div class="card tile"><span class="label">{t("camp.with_matches")}</span><div class="display">{num(f(&tot, "hunts_with_matches"))}</div></div>
                        <div class="card tile"><span class="label">{t("camp.errors")}</span><div class="display">{num(f(&tot, "errors"))}</div></div>
                    </div>
                }
            })}
            <div class="card">
                <div class="card-head wrap gap-3">
                    <label class="hstack gap-2"><input type="checkbox" prop:checked=move || only.get() on:change=move |e| only.set(event_target_checked(&e))/>{t("camp.only_matches")}</label>
                    <Show when=move || is_ai(&doc())>
                        <select class="select" aria-label=move || t("camp.ai_verdict") prop:value=move || verdict.get() on:change=move |e| verdict.set(event_target_value(&e))>
                            <option value="">{move || t("camp.ai_all_verdicts")}</option>
                            {["true_positive", "needs_review", "benign_true_positive", "false_positive"].map(|v| view! { <option value=v>{move || verdict_label(v)}</option> })}
                        </select>
                    </Show>
                </div>
                <div class="table-wrap">
                    <table class="table">
                        <thead><tr>
                            <th>{move || t("hunt.name")}</th><th>{move || t("hunt.pack")}</th><th>{move || t("camp.status")}</th>
                            <Show when=move || is_ai(&doc())><th>{move || t("camp.ai_verdict")}</th></Show>
                            <th class="num">{move || t("camp.matches")}</th><th class="num">{move || t("camp.hits")}</th><th class="num">{move || t("camp.seconds")}</th>
                        </tr></thead>
                        <tbody>
                            <For each=runs key=|r| format!("{}{}{}{}{}{}", s(r, "path"), s(r, "state"), r["matches"], s(r, "ai_state"), arr(r, "ai_live").len(), r["ai"]["verdict"]) let:r>
                                {
                                    let st = s(&r, "state");
                                    let path = s(&r, "path");
                                    let name = s(&r, "name");
                                    let row_id = format!("run-{name}");
                                    let edit = format!("/hunting/edit?path={}", enc(&path));
                                    let has_detail = r["error"].is_string() || r["ai_state"].is_string() && r["ai_state"] != "skipped" || r["alerts"].as_array().is_some_and(|a| !a.is_empty()) || r["sample"].as_array().is_some_and(|a| !a.is_empty());
                                    let ai_col = is_ai(&doc());
                                    let class = match r["ai"]["verdict"].as_str() { Some("true_positive") => "is-threat", Some("needs_review") => "is-review", _ => "" };
                                    let (p1, p2, p3) = (path.clone(), path.clone(), path.clone());
                                    let panel = r.clone();
                                    view! {
                                        <tr id=row_id class=class>
                                            <td style="max-width: calc(var(--spacing-12) * 9)">
                                                <span class="hstack gap-1">
                                                    {has_detail.then(|| view! {
                                                        <button class="btn ghost icon sm" aria-expanded=move || open.get().contains(&p1).to_string() aria-label=t("camp.expand") title=t("camp.expand") on:click=move |_| toggle(p2.clone())>
                                                            <span class="expander" class:is-open=move || open.get().contains(&p3)><Icon name="chevron-right" size=16/></span>
                                                        </button>
                                                    })}
                                                    <a class="label truncate" href=edit>{name}</a>
                                                </span>
                                            </td>
                                            <td>{pack_label(&s(&r, "pack"))}</td>
                                            <td><span class="hstack gap-2"><Dot variant=state_dot(&st).to_string() pulsing=st == "running"/>{state_text(&st)}</span></td>
                                            {ai_col.then(|| view! { <td>{verdict_cell(&r)}</td> })}
                                            <td class="num">{r["matches"].as_f64().map(num).unwrap_or_else(|| "—".into())}</td>
                                            <td class="num">{r["hits"].as_f64().map(num).unwrap_or_else(|| "—".into())}</td>
                                            <td class="num">{r["seconds"].as_f64().map(dur).unwrap_or_else(|| "—".into())}</td>
                                        </tr>
                                        {
                                            let key = path.clone();
                                            move || open.get().contains(&key).then(|| { let body = run_panel(&panel); view! { <tr class="run-detail"><td colspan="7">{body}</td></tr> } })
                                        }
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

// ---- planning ----

/// "Once" or "Every 1 week", from a schedule.
fn recurrence(p: &Value) -> String {
    let e = &p["every"];
    if !e.is_object() {
        return t("plan.once").to_string();
    }
    if f(e, "n") == 1.0 {
        return t(&format!("plan.each_{}", s(e, "unit"))).to_string();
    }
    format!("{} {} {}", t("plan.every"), num(f(e, "n")), t(&format!("plan.{}", s(e, "unit"))))
}

/// A `datetime-local` value (the browser's time zone) as an ISO 8601 UTC timestamp.
fn local_to_iso(v: &str) -> Option<String> {
    let d = js_sys::Date::new(&wasm_bindgen::JsValue::from_str(v));
    if d.get_time().is_nan() { None } else { d.to_iso_string().as_string() }
}

/// Tomorrow 09:00 local time, as a `datetime-local` value.
fn default_when() -> String {
    let d = js_sys::Date::new_0();
    d.set_date(d.get_date() + 1);
    format!("{:04}-{:02}-{:02}T09:00", d.get_full_year(), d.get_month() + 1, d.get_date())
}

fn plan_state(p: &Value) -> &'static str {
    if p["enabled"] == Value::Bool(true) && p["next_run"].is_string() {
        "planned"
    } else if s(p, "last_error").starts_with("missed") {
        "missed"
    } else if !p["every"].is_object() && p["last_run"].is_string() {
        "done"
    } else {
        "paused"
    }
}

/// Which hunts, when and how often, with or without the AI, then `POST /schedules`.
#[component]
fn ScheduleDialog(open: RwSignal<bool>, preset: RwSignal<Vec<String>>, done: Callback<()>) -> impl IntoView {
    let hunts = load(|| Some("/hunts".into()));
    let name = RwSignal::new(String::new());
    let picked: RwSignal<BTreeSet<String>> = RwSignal::new(BTreeSet::new());
    let q = RwSignal::new(String::new());
    let repeat = RwSignal::new(false);
    let at = RwSignal::new(default_when());
    let n = RwSignal::new("1".to_string());
    let unit = RwSignal::new("weeks".to_string());
    let own = RwSignal::new(true);
    let days = RwSignal::new("30".to_string());
    let ai = RwSignal::new(false);
    let busy = RwSignal::new(false);
    // Opened again: the hunts of the caller, a fresh date.
    Effect::new(move |_| {
        if open.get() {
            picked.set(preset.get_untracked().into_iter().collect());
            at.set(default_when());
            q.set(String::new());
            name.set(String::new());
            repeat.set(false);
            n.set("1".into());
            unit.set("weeks".into());
            own.set(true);
            days.set("30".into());
            ai.set(false);
        }
    });
    let all = move || hunts.ok().map(|v| arr(&v, "hunts")).unwrap_or_default();
    let shown = move || {
        let ql = q.get().to_lowercase();
        all().into_iter().filter(|h| ql.is_empty() || s(h, "name").to_lowercase().contains(&ql)).collect::<Vec<_>>()
    };
    let save = move || {
        if picked.get_untracked().is_empty() {
            return err_toast(t("plan.pick_one"));
        }
        let Some(iso) = local_to_iso(&at.get_untracked()) else { return err_toast(t("plan.bad_date")) };
        let lang = if crate::i18n::lang().get_untracked() == crate::i18n::Lang::Fr { "fr" } else { "en" };
        let mut body = json!({"paths": picked.get_untracked().into_iter().collect::<Vec<_>>(), "name": name.get_untracked(), "ai": ai.get_untracked(), "lang": lang,
            "kind": if repeat.get_untracked() { "repeat" } else { "once" }, "at": iso});
        if repeat.get_untracked() {
            body["every"] = json!({"n": n.get_untracked().parse::<u32>().unwrap_or(1), "unit": unit.get_untracked()});
        }
        if !own.get_untracked() {
            body["days"] = json!(days.get_untracked().parse::<f64>().unwrap_or(30.0));
        }
        busy.set(true);
        spawn_local(async move {
            match api::post("/schedules", &body).await {
                Ok(_) => {
                    ok_toast(t("plan.created"));
                    open.set(false);
                    done.run(());
                }
                Err(e) => err_toast(e),
            }
            busy.try_set(false);
        });
    };
    view! {
        <Dialog title=Signal::derive(|| t("plan.new").to_string()) open=open wide=true
            footer=move || {
                let save = save.clone();
                view! {
                    <button class="btn ghost" on:click=move |_| open.set(false)>{t("cancel")}</button>
                    <button class="btn primary" disabled=move || busy.get() on:click=move |_| save()><Icon name="calendar" size=16/>{t("plan.save")}</button>
                }
            }>
            <label class="field">
                <span class="label">{t("plan.name")}</span>
                <input class="input" prop:value=move || name.get() on:input=move |e| name.set(event_target_value(&e))/>
            </label>
            <div class="vstack gap-2">
                <div class="hstack gap-2 wrap">
                    <span class="label fill">{move || format!("{} · {} {}", t("plan.pick"), picked.get().len(), t("plan.picked"))}</span>
                    {["windows", "linux", "web", "firewall"].into_iter().map(|p| view! {
                        <button type="button" class="btn outline sm" title=pack_label(p)
                            on:click=move |_| {
                                let paths: Vec<String> = all().iter().filter(|h| h["pack"] == p).map(|h| s(h, "path")).collect();
                                picked.update(|set| { if paths.iter().all(|x| set.contains(x)) { for x in &paths { set.remove(x); } } else { set.extend(paths); } });
                            }>
                            <Icon name=pack_icon(p) size=14/>{pack_label(p)}
                        </button>
                    }).collect_view()}
                </div>
                <div class="input-icon"><Icon name="search" size=16/><input class="input" type="search" placeholder=move || t("plan.search") prop:value=move || q.get() on:input=move |e| q.set(event_target_value(&e))/></div>
                <div class="hunt-picker">
                    <For each=shown key=|h| s(h, "path") let:h>
                        {
                            let path = s(&h, "path");
                            let (p1, p2) = (path.clone(), path.clone());
                            view! {
                                <label class="hunt-pick">
                                    <input type="checkbox" prop:checked=move || picked.get().contains(&p1)
                                        on:change=move |e| { let c = event_target_checked(&e); picked.update(|set| { if c { set.insert(p2.clone()); } else { set.remove(&p2); } }); }/>
                                    <span class="truncate mono">{s(&h, "name")}</span>
                                    <span class="supporting secondary">{pack_label(&s(&h, "pack"))}</span>
                                </label>
                            }
                        }
                    </For>
                </div>
            </div>
            <div class="plan-kind" role="radiogroup">
                <button type="button" role="radio" aria-checked=move || (!repeat.get()).to_string() class:is-on=move || !repeat.get() on:click=move |_| repeat.set(false)><Icon name="clock" size=16/>{move || t("plan.once")}</button>
                <button type="button" role="radio" aria-checked=move || repeat.get().to_string() class:is-on=move || repeat.get() on:click=move |_| repeat.set(true)><Icon name="repeat" size=16/>{move || t("plan.repeat")}</button>
            </div>
            <div class="hstack gap-3 wrap">
                <label class="field">
                    <span class="label">{move || if repeat.get() { t("plan.date_repeat") } else { t("plan.date_once") }}</span>
                    <input class="input" type="datetime-local" prop:value=move || at.get() on:input=move |e| at.set(event_target_value(&e))/>
                </label>
                <Show when=move || repeat.get()>
                    <label class="field">
                        <span class="label">{move || t("plan.every")}</span>
                        <span class="hstack gap-2">
                            <input class="input" style="width: calc(var(--spacing-12) * 1.5)" type="number" min="1" prop:value=move || n.get() on:input=move |e| n.set(event_target_value(&e))/>
                            <select class="select" prop:value=move || unit.get() on:change=move |e| unit.set(event_target_value(&e))>
                                {["hours", "days", "weeks"].map(|u| view! { <option value=u>{move || t(&format!("plan.{u}"))}</option> })}
                            </select>
                        </span>
                    </label>
                </Show>
            </div>
            <span class="supporting secondary">{move || t("plan.date_hint")}</span>
            <label class="hstack gap-2"><input type="radio" name="plan-range" prop:checked=move || own.get() on:change=move |_| own.set(true)/>{t("hunt.range_own")}</label>
            <label class="hstack gap-2"><input type="radio" name="plan-range" prop:checked=move || !own.get() on:change=move |_| own.set(false)/>{t("hunt.range_days")}
                <input class="input" style="width: calc(var(--spacing-12) * 2)" type="number" min="1" aria-label=t("hunt.days") disabled=move || own.get() prop:value=move || days.get() on:input=move |e| days.set(event_target_value(&e))/>
            </label>
            <AiToggle ai=ai/>
        </Dialog>
    }
}

#[component]
pub fn Planning() -> impl IntoView {
    let list = load(|| Some("/schedules".into()));
    let h = set_interval_with_handle(move || list.refresh(), std::time::Duration::from_secs(5)).ok();
    on_cleanup(move || {
        if let Some(h) = h {
            h.clear()
        }
    });
    let open = RwSignal::new(false);
    let preset: RwSignal<Vec<String>> = RwSignal::new(Vec::new());
    let rows = move || list.ok().map(|v| arr(&v, "schedules")).unwrap_or_default();
    let act = move |req: &'static str, path: &'static str, body: Value, ok: &'static str| {
        spawn_local(async move {
            let r = if req == "DELETE" { api::send("DELETE", &format!("{path}?id={}", enc(&s(&body, "id"))), &json!({})).await } else { api::post(path, &body).await };
            match r {
                Ok(_) => ok_toast(t(ok)),
                Err(e) => err_toast(e),
            }
            list.refresh();
        })
    };
    view! {
        <div class="page">
            {tabs("planning")}
            <div class="card">
                <div class="card-head wrap gap-2">
                    <div class="vstack fill"><span class="h3">{move || t("plan.title")}</span></div>
                    <button class="btn primary admin-only" on:click=move |_| { preset.set(Vec::new()); open.set(true); }><Icon name="plus" size=16/>{move || t("plan.new")}</button>
                </div>
                {move || state_view(&list)}
                {move || (list.ok().is_some() && rows().is_empty()).then(|| view! {
                    <Empty icon="calendar" title=Signal::derive(|| t("plan.none").to_string()) text=Signal::derive(|| t("plan.none_text").to_string())/>
                })}
                <Show when=move || !rows().is_empty()>
                    <div class="table-wrap">
                        <table class="table">
                            <thead><tr>
                                <th>{move || t("plan.name")}</th><th>{move || t("camp.status")}</th><th>{move || t("plan.when")}</th><th class="num">{move || t("plan.hunts")}</th>
                                <th>{move || t("plan.next")}</th><th>{move || t("plan.last")}</th><th></th>
                            </tr></thead>
                            <tbody>
                                <For each=rows key=|p| format!("{}{}{}{}{}", s(p, "id"), s(p, "next_run"), s(p, "last_run"), p["enabled"], s(p, "last_error")) let:p>
                                    {
                                        let id = s(&p, "id");
                                        let (i1, i2, i3) = (id.clone(), id.clone(), id.clone());
                                        let st = plan_state(&p);
                                        let repeat = p["every"].is_object();
                                        let next = s(&p, "next_run");
                                        let last = s(&p, "last_run");
                                        let last_campaign = s(&p, "last_campaign");
                                        let err = p["last_error"].as_str().map(String::from);
                                        let enabled = p["enabled"] == Value::Bool(true);
                                        let can_toggle = repeat || st == "planned";
                                        view! {
                                            <tr class:is-planned=st == "planned">
                                                <td>
                                                    <span class="hstack gap-2"><span class="label">{s(&p, "name")}</span>{(p["ai"] == Value::Bool(true)).then(ai_badge)}</span>
                                                    {err.map(|e| view! { <span class="supporting" style="color: var(--color-error)">{e}</span> })}
                                                </td>
                                                <td>{match st {
                                                    "planned" => view! { <span class="badge planned"><Icon name="clock" size=12/>{t("plan.state_planned")}</span> }.into_any(),
                                                    "done" => view! { <Badge label=t("plan.state_done").to_string() variant="success".to_string()/> }.into_any(),
                                                    "missed" => view! { <Badge label=t("plan.state_missed").to_string() variant="error".to_string()/> }.into_any(),
                                                    _ => view! { <Badge label=t("plan.state_paused").to_string() variant="warning".to_string()/> }.into_any(),
                                                }}</td>
                                                <td><span class="hstack gap-1"><Icon name=if repeat { "repeat" } else { "clock" } size=14/>{recurrence(&p)}</span></td>
                                                <td class="num">{arr(&p, "paths").len()}</td>
                                                <td>{if next.is_empty() { view! { <span class="secondary">"—"</span> }.into_any() } else { view! { <span class="label">{ago(&next)}</span><br/><span class="supporting secondary">{when(&next)}</span> }.into_any() }}</td>
                                                <td>{if last.is_empty() { view! { <span class="secondary">{t("plan.never")}</span> }.into_any() } else if last_campaign.is_empty() { view! { <span class="secondary">{ago(&last)}</span> }.into_any() } else { view! { <a href=format!("/hunting/campaign?id={}", enc(&last_campaign))>{ago(&last)}</a> }.into_any() }}</td>
                                                <td style="text-align: end; white-space: nowrap">
                                                    <button class="btn ghost icon sm admin-only" title=t("plan.run_now") on:click=move |_| act("POST", "/schedule/run", json!({"id": i1.clone()}), "plan.started")><Icon name="play" size=16/></button>
                                                    {can_toggle.then(|| view! {
                                                        <button class="btn ghost icon sm admin-only" title=if enabled { t("plan.pause") } else { t("plan.resume") } on:click=move |_| act("POST", "/schedule/enable", json!({"id": i2.clone(), "enabled": !enabled}), "ok")>
                                                            <Icon name=if enabled { "pause" } else { "refresh" } size=16/>
                                                        </button>
                                                    })}
                                                    <button class="btn ghost icon sm admin-only" title=t("delete") on:click=move |_| act("DELETE", "/schedule", json!({"id": i3.clone()}), "plan.deleted")><Icon name="trash" size=16/></button>
                                                </td>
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
        <ScheduleDialog open=open preset=preset done=Callback::new(move |_| list.refresh())/>
    }
}
