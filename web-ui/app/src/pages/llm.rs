//! LLM triage (`rust.llm_triage`): verdicts, calls and tokens spent at the provider, and every triage with its
//! analysis.

use crate::api::{enc, load};
use crate::charts::{BarList, Columns, Donut, Lines, Series};
use crate::i18n::t;
use crate::pages::dashboard::{Card, browser_tz};
use crate::ui::{Badge, Empty, Icon, Segmented, ago, arr, axis_label, color, dur, f, num, s, state_view, when};
use leptos::prelude::*;
use serde_json::Value;

const VERDICTS: [&str; 4] = ["true_positive", "false_positive", "benign_true_positive", "needs_review"];

pub fn verdict_label(v: &str) -> String {
    match t(&format!("verdict.{v}")) {
        "" => t("verdict.none").to_string(),
        l => l.to_string(),
    }
}

pub fn verdict_variant(v: &str) -> &'static str {
    match v {
        "true_positive" => "error",
        "false_positive" => "success",
        "benign_true_positive" => "teal",
        "needs_review" => "warning",
        _ => "info",
    }
}

fn verdict_color(v: &str) -> String {
    match v {
        "true_positive" => "var(--color-error)".into(),
        "false_positive" => "var(--color-success)".into(),
        "benign_true_positive" => color(2),
        "needs_review" => "var(--color-warning)".into(),
        _ => color(7),
    }
}

fn count_of(list: &Value, key: &str) -> f64 {
    list.as_array().into_iter().flatten().find(|b| b["key"].as_str() == Some(key)).map(|b| f(b, "count")).unwrap_or(0.0)
}

fn bars(v: &Value, key: &str) -> Vec<(String, f64, Option<String>)> {
    arr(v, key).iter().map(|b| (s(b, "key"), f(b, "count"), None)).collect()
}

/// The verdict of a triage with its reasons: used by this page and by the alert drawer.
#[component]
pub fn Analysis(llm: Value) -> impl IntoView {
    let text = |k: &str| llm[k].as_str().unwrap_or_default().to_string();
    let ok = llm["status"] == "ok";
    let verdict = text("verdict");
    let strings = |k: &str| llm[k].as_array().map(|a| a.iter().filter_map(|v| v.as_str().map(String::from)).collect::<Vec<_>>()).unwrap_or_default();
    let evidence = arr(&llm, "evidence");
    let indicators = arr(&llm, "indicators");
    let iocs: Vec<String> = arr(&llm, "iocs").iter().map(|i| format!("{}: {}", s(i, "type"), s(i, "value"))).collect();
    let tokens: Vec<String> = strings("mitre").into_iter().chain(iocs).collect();
    let actions = strings("recommended_actions");
    let tools = strings("tools_used");
    let cost = format!(
        "{} · {} {} · {} → {} tokens · {}{}",
        text("model"),
        num(f(&llm, "requests")),
        t("llm.requests_short"),
        num(f(&llm, "tokens_in")),
        num(f(&llm, "tokens_out")),
        dur(f(&llm, "duration_ms") / 1000.0),
        if llm["cached"] == Value::Bool(true) { format!(" · {}", t("llm.cached")) } else { String::new() },
    );
    view! {
        <div class="vstack gap-3">
            <div class="hstack gap-2 wrap">
                {ok.then(|| view! {
                    <Badge label=verdict_label(&verdict) variant=verdict_variant(&verdict).to_string()/>
                    <span class="supporting secondary">{format!("{} {:.0} % · {} {}", t("llm.confidence"), f(&llm, "confidence") * 100.0, t("llm.severity"), text("severity"))}</span>
                })}
                {(!ok).then(|| view! { <Badge label=format!("{} · {}", t("llm.failed"), text("status")) variant="error".to_string()/> })}
                <Badge label=t(&format!("action.{}", text("action"))).to_string() variant="info".to_string()/>
            </div>
            {(!text("error").is_empty()).then(|| view! { <crate::ui::Banner variant="warning" text=text("error")/> })}
            {ok.then(|| view! { <p>{text("summary")}</p> })}
            {(!indicators.is_empty()).then(|| view! {
                <div class="table-wrap">
                    <table class="table">
                        <thead><tr><th>{t("llm.indicator")}</th><th>{t("llm.value")}</th></tr></thead>
                        <tbody>
                            {indicators.iter().map(|i| view! { <tr><td>{s(i, "label")}</td><td class="mono">{s(i, "value")}</td></tr> }).collect_view()}
                        </tbody>
                    </table>
                </div>
            })}
            // Triages recorded before the indicator table described the match in five text fields.
            {(ok && indicators.is_empty() && !text("who").is_empty()).then(|| view! {
                <dl class="kv">
                    {["who", "what", "when", "where", "how"].into_iter().map(|k| view! { <dt>{t(&format!("llm.{k}"))}</dt><dd>{text(k)}</dd> }).collect_view()}
                </dl>
            })}
            {(!actions.is_empty()).then(|| view! {
                <span class="label">{t("llm.actions")}</span>
                <ul class="vstack gap-1">{actions.into_iter().map(|a| view! { <li class="supporting">"• " {a}</li> }).collect_view()}</ul>
            })}
            <details>
                <summary class="supporting secondary">{t("llm.details")}</summary>
                <div class="vstack gap-2">
                    {(!evidence.is_empty()).then(|| view! {
                        <span class="label">{t("llm.evidence")}</span>
                        <ul class="vstack gap-2">
                            {evidence.iter().map(|e| view! {
                                <li class="supporting">
                                    {(!s(e, "tool").is_empty()).then(|| view! { <span class="token mono" title=s(e, "query")>{s(e, "tool")}</span>" " })}
                                    {s(e, "finding")}
                                </li>
                            }).collect_view()}
                        </ul>
                    })}
                    {(!tokens.is_empty()).then(|| view! { <div class="hstack gap-1 wrap">{tokens.into_iter().map(|x| view! { <span class="token mono">{x}</span> }).collect_view()}</div> })}
                    {(!tools.is_empty()).then(|| view! { <span class="supporting secondary">{format!("{} : {}", t("llm.tools"), tools.join(", "))}</span> })}
                </div>
            </details>
            <span class="supporting secondary">{cost}</span>
        </div>
    }
}

#[component]
fn Stat(#[prop(into)] label: Signal<String>, icon: &'static str, tone: &'static str, #[prop(into)] value: Signal<String>, #[prop(into)] note: Signal<String>) -> impl IntoView {
    view! {
        <div class="card tile">
            <div class="tile-top">
                <span class=format!("tile-icon is-{tone}")><Icon name=icon size=16/></span>
                <span class="label">{move || label.get()}</span>
            </div>
            <div class="display">{move || value.get()}</div>
            <div class="supporting secondary">{move || note.get()}</div>
        </div>
    }
}

#[component]
pub fn LlmPage() -> impl IntoView {
    let range = RwSignal::new(crate::storage_get("ea3-range").unwrap_or_else(|| "24h".into()));
    Effect::new(move |_| crate::storage_set("ea3-range", &range.get()));
    let tz = browser_tz();
    let info = load(|| Some("/llm".into()));
    let stats = load(move || Some(format!("/llm/stats?range={}&tz={}", range.get(), enc(&tz))));
    let verdict = RwSignal::new(String::new());
    let status = RwSignal::new(String::new());
    let rule = RwSignal::new(String::new());
    let page = RwSignal::new(0u64);
    let size = 25u64;
    Effect::new(move |_| {
        range.track();
        page.set(0);
    });
    let list = load(move || {
        Some(format!("/llm/triages?from=now-{}&size={size}&offset={}&verdict={}&status={}&rule={}", range.get(), page.get() * size, enc(&verdict.get()), enc(&status.get()), enc(&rule.get())))
    });
    let h = set_interval_with_handle(move || { stats.refresh(); list.refresh(); }, std::time::Duration::from_secs(30)).ok();
    on_cleanup(move || {
        if let Some(h) = h {
            h.clear()
        }
    });
    let selected = RwSignal::new(None::<Value>);

    let st = move || stats.ok().unwrap_or(Value::Null);
    let cfg = move || info.ok().unwrap_or(Value::Null);
    let long = move || range.get() == "7d" || range.get() == "30d";
    let total = move || f(&st(), "total");
    let v_count = move |k: &str| count_of(&st()["verdict"], k);
    let share = move |n: f64| if total() > 0.0 { format!("{:.0} %", n * 100.0 / total()) } else { "—".into() };
    let labels = Signal::derive(move || arr(&st(), "over_time").iter().map(|b| axis_label(f(b, "t"), long())).collect::<Vec<_>>());
    let by_verdict = Signal::derive(move || {
        let buckets = arr(&st(), "over_time");
        VERDICTS
            .iter()
            .chain(["none"].iter())
            .map(|v| Series { name: verdict_label(v), values: buckets.iter().map(|b| count_of(&b["verdicts"], v)).collect() })
            .collect::<Vec<_>>()
    });
    let verdict_colors: Vec<String> = VERDICTS.iter().chain(["none"].iter()).map(|v| verdict_color(v)).collect();
    let donut_colors = verdict_colors.clone();

    view! {
        <div class="page">
            <div class="hstack between wrap gap-3">
                <span class="supporting secondary">
                    {move || info.ok().filter(|i| i["configured"] == Value::Bool(true)).map(|i| format!("{} · {}", s(&i, "provider"), s(&i, "model"))).unwrap_or_default()}
                </span>
                <div class="hstack gap-2">
                    {move || stats.loading.get().then(|| view! { <crate::ui::Spinner/> })}
                    <Segmented options=vec![("1h", "range.1h"), ("24h", "range.24h"), ("7d", "range.7d"), ("30d", "range.30d")] value=range/>
                </div>
            </div>
            {move || state_view(&stats)}
            {move || info.ok().filter(|i| i["configured"] != Value::Bool(true)).map(|_| view! {
                <crate::ui::Banner variant="info" text=t("llm.not_configured").to_string()/>
            })}
            <div class="grid grid-3">
                <Stat label=Signal::derive(|| t("llm.triages").to_string()) icon="bell" tone="blue" value=Signal::derive(move || num(total()))
                    note=Signal::derive(move || format!("{} {} · {} {}", num(count_of(&st()["cached"], "true")), t("llm.from_cache"), num(total() - count_of(&st()["status"], "ok")), t("llm.failures")))/>
                <Stat label=Signal::derive(|| verdict_label("true_positive")) icon="alert" tone="red" value=Signal::derive(move || num(v_count("true_positive")))
                    note=Signal::derive(move || format!("{} · {} {}", share(v_count("true_positive")), num(v_count("needs_review")), t("llm.to_review")))/>
                <Stat label=Signal::derive(|| verdict_label("false_positive")) icon="check" tone="green" value=Signal::derive(move || num(v_count("false_positive")))
                    note=Signal::derive(move || format!("{} · {} {} · {} {}", share(v_count("false_positive")), num(count_of(&st()["action"], "dropped")), t("llm.dropped"), num(count_of(&st()["action"], "would_drop")), t("llm.would_drop")))/>
                <Stat label=Signal::derive(|| t("llm.requests").to_string()) icon="activity" tone="orange" value=Signal::derive(move || num(f(&st(), "requests")))
                    note=Signal::derive(move || format!("{} {}", num(f(&st(), "tool_calls")), t("llm.tool_calls")))/>
                <Stat label=Signal::derive(|| t("llm.tokens").to_string()) icon="database" tone="blue" value=Signal::derive(move || num(f(&st(), "tokens_in") + f(&st(), "tokens_out")))
                    note=Signal::derive(move || format!("{} {} · {} {}", num(f(&st(), "tokens_in")), t("llm.in"), num(f(&st(), "tokens_out")), t("llm.out")))/>
                <Stat label=Signal::derive(move || if st()["cost"].is_number() { t("llm.cost").to_string() } else { t("llm.duration").to_string() }) icon="history" tone="green"
                    value=Signal::derive(move || match st()["cost"].as_f64() { Some(c) => format!("{c:.4}"), None => dur(f(&st(), "duration_p50") / 1000.0) })
                    note=Signal::derive(move || if st()["cost"].is_number() {
                        format!("{} {} · p95 {}", t("llm.duration"), dur(f(&st(), "duration_p50") / 1000.0), dur(f(&st(), "duration_p95") / 1000.0))
                    } else {
                        format!("p95 {} · {}", dur(f(&st(), "duration_p95") / 1000.0), t("llm.no_price"))
                    })/>
            </div>
            <div class="grid grid-2">
                <Card class="span-2" title=Signal::derive(|| t("llm.over_time").to_string())>
                    <Columns labels=labels series=by_verdict colors=verdict_colors/>
                </Card>
                <Card title=Signal::derive(|| t("llm.verdicts").to_string())>
                    <Donut
                        items=Signal::derive(move || VERDICTS.iter().map(|v| (verdict_label(v), v_count(v))).collect::<Vec<_>>())
                        colors=donut_colors
                        center=Signal::derive(move || num(VERDICTS.iter().map(|v| v_count(v)).sum()))/>
                </Card>
                <Card title=Signal::derive(|| t("llm.usage").to_string()) sub=Signal::derive(|| t("llm.usage_sub").to_string())>
                    <Lines labels=labels series=Signal::derive(move || {
                        let b = arr(&st(), "over_time");
                        vec![
                            Series { name: t("llm.in").into(), values: b.iter().map(|x| f(x, "tokens_in")).collect() },
                            Series { name: t("llm.out").into(), values: b.iter().map(|x| f(x, "tokens_out")).collect() },
                        ]
                    }) height=200.0/>
                    <span class="label">{move || t("llm.requests")}</span>
                    <Columns labels=labels series=Signal::derive(move || vec![Series { name: t("llm.requests").into(), values: arr(&st(), "over_time").iter().map(|x| f(x, "requests")).collect() }]) height=140.0/>
                </Card>
                <Card class="span-2" title=Signal::derive(|| t("llm.by_rule").to_string())>
                    <div class="table-wrap">
                        <table class="table">
                            <thead><tr>
                                <th>{move || t("alerts.rule")}</th>
                                <th>{move || t("llm.triages")}</th>
                                {VERDICTS.iter().map(|v| view! { <th>{move || verdict_label(v)}</th> }).collect_view()}
                                <th>{move || t("llm.requests")}</th>
                                <th>{move || t("llm.tokens")}</th>
                            </tr></thead>
                            <tbody>
                                {move || arr(&st(), "by_rule").into_iter().map(|r| {
                                    let name = s(&r, "rule");
                                    let n2 = name.clone();
                                    view! {
                                        <tr class="is-clickable" on:click=move |_| { rule.set(n2.clone()); page.set(0); }>
                                            <td class="label">{name}</td>
                                            <td class="num">{num(f(&r, "count"))}</td>
                                            {VERDICTS.iter().map(|v| view! { <td class="num">{num(count_of(&r["verdicts"], v))}</td> }).collect_view()}
                                            <td class="num">{num(f(&r, "requests"))}</td>
                                            <td class="num">{num(f(&r, "tokens_in") + f(&r, "tokens_out"))}</td>
                                        </tr>
                                    }
                                }).collect_view()}
                            </tbody>
                        </table>
                    </div>
                </Card>
                <Card title=Signal::derive(|| t("llm.tools").to_string()) sub=Signal::derive(|| t("llm.tools_sub").to_string())>
                    <div class="vstack gap-3"><BarList items=Signal::derive(move || bars(&st(), "tools")) color_index=2/></div>
                </Card>
                <Card title=Signal::derive(|| t("llm.health").to_string()) sub=Signal::derive(|| t("llm.health_sub").to_string())>
                    <div class="vstack gap-3"><BarList items=Signal::derive(move || bars(&st(), "status")) color_index=1/></div>
                    <span class="label">{move || t("llm.models")}</span>
                    <div class="vstack gap-3"><BarList items=Signal::derive(move || bars(&st(), "model")) color_index=3/></div>
                </Card>
                <Card title=Signal::derive(|| "MITRE ATT&CK".to_string()) sub=Signal::derive(|| t("llm.mitre_sub").to_string())>
                    <div class="vstack gap-3"><BarList items=Signal::derive(move || bars(&st(), "mitre")) color_index=6/></div>
                </Card>
                <Card title=Signal::derive(|| "IOCs".to_string()) sub=Signal::derive(|| t("llm.iocs_sub").to_string())>
                    <div class="vstack gap-3"><BarList items=Signal::derive(move || bars(&st(), "iocs")) color_index=4/></div>
                </Card>
                <Card class="span-2" title=Signal::derive(|| t("llm.rules").to_string()) sub=Signal::derive(|| t("llm.rules_sub").to_string())>
                    {move || arr(&cfg(), "rules").is_empty().then(|| view! { <span class="supporting secondary">{t("llm.no_rules")}</span> })}
                    <div class="vstack gap-2">
                        {move || arr(&cfg(), "rules").into_iter().map(|r| {
                            let enforce = r["mode"] == "enforce";
                            view! {
                                <div class="hstack gap-2 wrap">
                                    <a class="link fill truncate" href=format!("/rules/edit?path={}", enc(&s(&r, "path")))>{s(&r, "name")}</a>
                                    {(r["enabled"] == Value::Bool(false)).then(|| view! { <Badge label=t("state.disabled").to_string()/> })}
                                    <Badge label=s(&r, "mode") variant=if enforce { "warning".to_string() } else { "info".to_string() }/>
                                    <span class="supporting secondary">{format!("{} ≥ {:.0} %", t("llm.drop_at"), f(&r, "drop_confidence") * 100.0)}</span>
                                </div>
                            }
                        }).collect_view()}
                    </div>
                </Card>
            </div>
            <div class="card">
                <div class="card-head wrap gap-2">
                    <h2 class="h4 fill">{move || t("llm.list")}</h2>
                    <select class="select" aria-label=move || t("alerts.rule") prop:value=move || rule.get() on:change=move |e| { rule.set(event_target_value(&e)); page.set(0); }>
                        <option value="">{move || t("alerts.all_rules")}</option>
                        {move || arr(&st(), "by_rule").into_iter().map(|r| { let n = s(&r, "rule"); view! { <option value=n.clone() selected=rule.get_untracked() == n>{n.clone()}</option> } }).collect_view()}
                    </select>
                    <select class="select" aria-label="verdict" on:change=move |e| { verdict.set(event_target_value(&e)); page.set(0); }>
                        <option value="">{move || t("llm.all_verdicts")}</option>
                        {VERDICTS.iter().map(|v| view! { <option value=*v>{move || verdict_label(v)}</option> }).collect_view()}
                    </select>
                    <select class="select" aria-label=move || t("alerts.status") on:change=move |e| { status.set(event_target_value(&e)); page.set(0); }>
                        <option value="">{move || t("alerts.all_status")}</option>
                        {["ok", "error", "timeout", "invalid", "skipped"].into_iter().map(|v| view! { <option value=v>{v}</option> }).collect_view()}
                    </select>
                </div>
                {move || state_view(&list)}
                {move || list.ok().filter(|l| arr(l, "triages").is_empty()).map(|_| view! {
                    <Empty icon="sparkles" title=Signal::derive(|| t("llm.none").to_string()) text=Signal::derive(|| t("llm.none_text").to_string())/>
                })}
                <div class="table-wrap">
                    <table class="table">
                        <tbody>
                            {move || list.ok().map(|l| arr(&l, "triages")).unwrap_or_default().into_iter().map(|d| {
                                let at = s(&d, "@timestamp");
                                let v = s(&d, "verdict");
                                let label = if d["status"] == "ok" { verdict_label(&v) } else { s(&d, "status") };
                                let variant = if d["status"] == "ok" { verdict_variant(&v) } else { "error" };
                                let doc = d.clone();
                                view! {
                                    <tr class="is-clickable" on:click=move |_| selected.set(Some(doc.clone()))>
                                        <td class="num" title=when(&at)>{ago(&at)}</td>
                                        <td class="label">{s(&d, "rule_name")}</td>
                                        <td class="mono">{s(&d, "entity")}</td>
                                        <td><Badge label=label variant=variant.to_string()/></td>
                                        <td><span class="token">{t(&format!("action.{}", s(&d, "action")))}</span></td>
                                        <td class="supporting secondary truncate" style="max-width: calc(var(--spacing-12) * 9)">{s(&d, "summary")}</td>
                                    </tr>
                                }
                            }).collect_view()}
                        </tbody>
                    </table>
                </div>
                <div class="hstack between pad-4">
                    <span class="supporting secondary">{move || num(list.ok().map(|l| f(&l, "total")).unwrap_or(0.0))}</span>
                    <div class="hstack gap-2">
                        <button class="btn outline sm" disabled=move || page.get() == 0 on:click=move |_| page.update(|p| *p -= 1)><Icon name="chevron-left" size=16/>{move || t("prev")}</button>
                        <button class="btn outline sm" disabled=move || { ((page.get() + 1) * size) as f64 >= list.ok().map(|l| f(&l, "total")).unwrap_or(0.0) } on:click=move |_| page.update(|p| *p += 1)>{move || t("next")}<Icon name="chevron-right" size=16/></button>
                    </div>
                </div>
            </div>
        </div>
        <Show when=move || selected.get().is_some()>
            <div class="scrim drawer-scrim" on:click=move |_| selected.set(None)>
                <aside class="drawer" role="dialog" aria-modal="true" on:click=|e| e.stop_propagation()>
                    <div class="dialog-head" style="border-block-end: var(--border-width) solid var(--color-border)">
                        <Icon name="sparkles"/>
                        <div class="h3 fill truncate">{move || selected.get().map(|d| s(&d, "rule_name")).unwrap_or_default()}</div>
                        <button class="btn ghost icon sm" aria-label=move || t("close") on:click=move |_| selected.set(None)><Icon name="x"/></button>
                    </div>
                    <div class="drawer-body">
                        {move || selected.get().map(|d| view! {
                            <dl class="kv">
                                <dt>{t("alerts.time")}</dt><dd>{when(&s(&d, "@timestamp"))}</dd>
                                <dt>{t("alerts.match_time")}</dt><dd>{when(&s(&d, "match_time"))}</dd>
                                <dt>{t("llm.entity")}</dt><dd class="mono">{s(&d, "entity")}</dd>
                            </dl>
                            <Analysis llm=d/>
                        })}
                    </div>
                </aside>
            </div>
        </Show>
    }
}
