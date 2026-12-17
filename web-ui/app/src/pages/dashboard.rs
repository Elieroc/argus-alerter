//! Dashboard: headline tiles with sparklines and charts over a switchable window, on the full width.

use crate::api::{enc, load};
use crate::charts::{BarList, Columns, Donut, Heatmap, Lines, Series, Sparkline};
use crate::i18n::{days, t};
use crate::ui::{Empty, Icon, Segmented, arr, axis_label, color, dur, f, num, s, state_view};
use leptos::prelude::*;
use serde_json::Value;

pub fn browser_tz() -> String {
    let o = js_sys::Intl::DateTimeFormat::new(&js_sys::Array::new(), &js_sys::Object::new()).resolved_options();
    js_sys::Reflect::get(&o, &"timeZone".into()).ok().and_then(|v| v.as_string()).unwrap_or_else(|| "UTC".into())
}

#[component]
fn Tile(#[prop(into)] label: Signal<String>, icon: &'static str, tone: &'static str, #[prop(into)] value: Signal<String>, #[prop(into)] note: Signal<String>, #[prop(into)] spark: Signal<Vec<f64>>, spark_color: String) -> impl IntoView {
    view! {
        <div class="card tile">
            <div class="tile-top">
                <span class=format!("tile-icon is-{tone}")><Icon name=icon size=16/></span>
                <span class="label">{move || label.get()}</span>
            </div>
            <div class="display">{move || value.get()}</div>
            <div class="supporting secondary">{move || note.get()}</div>
            <Sparkline values=spark color=spark_color/>
        </div>
    }
}

#[component]
pub fn Card(#[prop(into)] title: Signal<String>, #[prop(optional, into)] sub: Signal<String>, #[prop(optional)] class: &'static str, children: Children) -> impl IntoView {
    view! {
        <section class=format!("card {class}")>
            <div class="card-head">
                <div class="vstack fill">
                    <h2 class="h4">{move || title.get()}</h2>
                    <span class="supporting secondary">{move || sub.get()}</span>
                </div>
            </div>
            <div class="card-body vstack gap-3">{children()}</div>
        </section>
    }
}

#[component]
pub fn Dashboard() -> impl IntoView {
    let range = RwSignal::new(crate::storage_get("argus-range").unwrap_or_else(|| "24h".into()));
    Effect::new(move |_| crate::storage_set("argus-range", &range.get()));
    let tz = browser_tz();
    let stats = load(move || Some(format!("/stats?range={}&tz={}", range.get(), enc(&tz))));
    let rules = load(|| Some("/rules".into()));
    let health = load(|| Some("/health".into()));
    let metrics = load(|| Some("/metrics".into()));
    // Refresh every 30 s.
    let h = set_interval_with_handle(
        move || {
            stats.refresh();
            rules.refresh();
            health.refresh();
            metrics.refresh();
        },
        std::time::Duration::from_secs(30),
    )
    .ok();
    on_cleanup(move || {
        if let Some(h) = h {
            h.clear()
        }
    });
    let st = move || stats.ok().unwrap_or(Value::Null);
    let long = move || range.get() == "7d" || range.get() == "30d";
    let labels = Signal::derive(move || arr(&st()["alerts"], "over_time").iter().map(|b| axis_label(b["t"].as_f64().unwrap_or(0.0), long())).collect::<Vec<_>>());
    // One series per rule among the top rules of the window, the rest summed as "other".
    let by_rule_series = Signal::derive(move || {
        let buckets = arr(&st()["alerts"], "over_time");
        let mut names: Vec<String> = arr(&st()["alerts"], "by_rule").iter().take(5).map(|b| s(b, "key")).collect();
        let other = t("dash.other").to_string();
        let mut series: Vec<Series> = names.iter().map(|n| Series { name: n.clone(), values: vec![] }).collect();
        let mut rest = Series { name: other, values: vec![] };
        for b in &buckets {
            let total = f(b, "count");
            let mut used = 0.0;
            for (k, n) in names.iter().enumerate() {
                let v = arr(b, "rules").iter().find(|r| r[0].as_str() == Some(n)).and_then(|r| r[1].as_f64()).unwrap_or(0.0);
                used += v;
                series[k].values.push(v);
            }
            rest.values.push((total - used).max(0.0));
        }
        if rest.values.iter().any(|v| *v > 0.0) || names.is_empty() {
            if names.is_empty() {
                rest.name = t("nav.alerts").to_string();
            }
            series.push(rest);
        }
        names.clear();
        series
    });
    let spark = |path: &'static str, key: &'static str| Signal::derive(move || arr(&st()[path], "over_time").iter().map(|b| f(b, key)).collect::<Vec<f64>>());
    let total = move || f(&st()["alerts"], "total");
    let prev = move || f(&st()["alerts"], "previous");
    let trend = move || {
        let (c, p) = (total(), prev());
        if p == 0.0 {
            if c == 0.0 { t("dash.stable").to_string() } else { t("dash.new").to_string() }
        } else {
            let pct = (c - p) * 100.0 / p;
            format!("{}{:.0} % {}", if pct >= 0.0 { "+" } else { "" }, pct, t("dash.vs_prev"))
        }
    };
    let rule_list = move || rules.ok().map(|v| arr(&v, "rules")).unwrap_or_default();
    let count_state = move |state: &str| rule_list().iter().filter(|r| r["state"] == state).count();
    let path_of = move |name: &str| rule_list().iter().find(|r| r["name"] == name).map(|r| format!("/rules/edit?path={}", enc(&s(r, "path"))));

    view! {
        <div class="page">
            <div class="hstack between wrap gap-3">
                <div class="vstack">
                    <h2 class="h3">{move || t("dash.overview")}</h2>
                    <span class="supporting secondary">{move || health.ok().map(|h| format!("Argus Alerter {} · ES {} · {}", s(&h, "version"), s(&h["es"], "version"), s(&h, "writeback_index"))).unwrap_or_default()}</span>
                </div>
                <div class="hstack gap-2">
                    {move || stats.loading.get().then(|| view! { <crate::ui::Spinner/> })}
                    <Segmented options=vec![("1h", "range.1h"), ("24h", "range.24h"), ("7d", "range.7d"), ("30d", "range.30d")] value=range/>
                </div>
            </div>
            {move || state_view(&stats)}
            <div class="grid grid-4">
                <Tile label=Signal::derive(|| t("dash.alerts").to_string()) icon="bell" tone="red" value=Signal::derive(move || num(total())) note=Signal::derive(trend) spark=spark("alerts", "count") spark_color=color(6)/>
                <Tile label=Signal::derive(|| t("dash.rules").to_string()) icon="rules" tone="green"
                    value=Signal::derive(move || format!("{} / {}", count_state("running"), rule_list().len()))
                    note=Signal::derive(move || format!("{} {} · {} {}", count_state("disabled"), t("state.disabled_pl"), count_state("invalid") + count_state("parked"), t("state.invalid_pl")))
                    spark=Signal::derive(Vec::new) spark_color=color(3)/>
                <Tile label=Signal::derive(|| t("dash.hits").to_string()) icon="database" tone="blue" value=Signal::derive(move || num(f(&st()["runs"], "hits")))
                    note=Signal::derive(move || format!("{} {}", num(f(&st()["runs"], "matches")), t("dash.matches"))) spark=spark("runs", "hits") spark_color=color(0)/>
                <Tile label=Signal::derive(|| t("dash.errors").to_string()) icon="alert" tone="orange" value=Signal::derive(move || num(f(&st()["errors"], "total")))
                    note=Signal::derive(move || t("dash.errors_note").to_string()) spark=spark("errors", "count") spark_color=color(1)/>
            </div>
            <div class="grid grid-2">
                <Card class="span-2" title=Signal::derive(|| t("dash.alerts_time").to_string()) sub=Signal::derive(|| t("dash.alerts_time_sub").to_string())>
                    <Columns labels=labels series=by_rule_series/>
                </Card>
                <Card title=Signal::derive(|| t("dash.top_rules").to_string()) sub=Signal::derive(|| t("dash.top_rules_sub").to_string())>
                    {move || {
                        let items: Vec<(String, f64, Option<String>)> = arr(&st()["alerts"], "by_rule").iter().map(|b| (s(b, "key"), f(b, "count"), path_of(&s(b, "key")))).collect();
                        if items.is_empty() {
                            view! { <Empty icon="bell" title=Signal::derive(|| t("dash.no_alerts").to_string()) text=Signal::derive(|| t("dash.no_alerts_text").to_string())/> }.into_any()
                        } else {
                            view! { <div class="vstack gap-3"><BarList items=items color_index=6/></div> }.into_any()
                        }
                    }}
                </Card>
                <Card title=Signal::derive(|| t("dash.delivery").to_string()) sub=Signal::derive(|| t("dash.delivery_sub").to_string())>
                    {move || {
                        let sent = arr(&st()["alerts"], "sent");
                        let get = |k: bool| sent.iter().find(|b| b["key"] == Value::Bool(k) || b["key"].as_i64() == Some(if k { 1 } else { 0 }) || b["key"].as_str() == Some(if k { "true" } else { "false" })).map(|b| f(b, "count")).unwrap_or(0.0);
                        let items = vec![(t("alert.sent").to_string(), get(true)), (t("alert.failed").to_string(), get(false))];
                        let alerters: Vec<(String, f64, Option<String>)> = arr(&st()["alerts"], "alerters").iter().map(|b| (s(b, "key"), f(b, "count"), None)).collect();
                        view! {
                            <Donut items=items colors=vec!["var(--color-success)".into(), "var(--color-error)".into()] center=Signal::derive(move || num(total()))/>
                            <hr class="divider"/>
                            <span class="label">{t("dash.by_alerter")}</span>
                            <div class="vstack gap-3"><BarList items=alerters color_index=2/></div>
                        }
                    }}
                </Card>
                <Card title=Signal::derive(|| t("dash.volume").to_string()) sub=Signal::derive(|| t("dash.volume_sub").to_string())>
                    <Lines labels=Signal::derive(move || arr(&st()["runs"], "over_time").iter().map(|b| axis_label(b["t"].as_f64().unwrap_or(0.0), long())).collect::<Vec<_>>())
                        series=Signal::derive(move || {
                            let b = arr(&st()["runs"], "over_time");
                            vec![
                                Series { name: t("dash.hits").into(), values: b.iter().map(|x| f(x, "hits")).collect() },
                                Series { name: t("dash.matches").into(), values: b.iter().map(|x| f(x, "matches")).collect() },
                            ]
                        })
                        height=200.0/>
                </Card>
                <Card title=Signal::derive(|| t("dash.heatmap").to_string()) sub=Signal::derive(|| t("dash.heatmap_sub").to_string())>
                    <Heatmap cells=Signal::derive(move || st()["alerts"]["heatmap"].as_array().map(|r| r.iter().map(|row| row.as_array().map(|c| c.iter().map(|x| x.as_f64().unwrap_or(0.0)).collect()).unwrap_or_default()).collect()).unwrap_or_default()) days=days()/>
                </Card>
                <Card title=Signal::derive(|| t("dash.slowest").to_string()) sub=Signal::derive(|| t("dash.slowest_sub").to_string())>
                    <div class="vstack gap-3">
                        <BarList items=Signal::derive(move || arr(&st()["runs"], "slowest").iter().map(|b| (s(b, "rule"), f(b, "avg"), path_of(&s(b, "rule")))).collect::<Vec<_>>()) unit="s" color_index=1/>
                    </div>
                </Card>
                <Card title=Signal::derive(|| t("dash.latency").to_string()) sub=Signal::derive(|| t("dash.latency_sub").to_string())>
                    {move || {
                        let m = metrics.ok().unwrap_or(Value::Null);
                        let le: Vec<f64> = m["le"].as_array().map(|a| a.iter().filter_map(Value::as_f64).collect()).unwrap_or_default();
                        let kinds: Vec<(String, Value)> = m["es"].as_object().map(|o| o.iter().map(|(k, v)| (k.clone(), v.clone())).collect()).unwrap_or_default();
                        let labels: Vec<String> = le.iter().map(|l| if *l < 1.0 { format!("{}ms", (l * 1000.0).round()) } else { format!("{l}s") }).collect();
                        let series: Vec<Series> = kinds.iter().filter(|(_, v)| f(v, "count") > 0.0).map(|(k, v)| Series { name: k.clone(), values: v["buckets"].as_array().map(|b| b.iter().filter_map(Value::as_f64).collect()).unwrap_or_default() }).collect();
                        let summary = kinds.iter().filter(|(_, v)| f(v, "count") > 0.0).map(|(k, v)| format!("{k}: {} req · {} avg", num(f(v, "count")), dur(f(v, "sum") / f(v, "count").max(1.0)))).collect::<Vec<_>>().join("  ·  ");
                        view! { <Columns labels=labels series=series height=180.0/><span class="supporting secondary">{summary}</span> }
                    }}
                </Card>
            </div>
        </div>
    }
}
