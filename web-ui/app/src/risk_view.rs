//! The entities a `risk` rule is watching, from the daemon's state after its last run (`GET /rule/state`): a scatter of
//! score against distinct contributing rules, with the alert zone (`risk_threshold` x `min_distinct_rules`) drawn in,
//! the ranking beside it and a few figures above. Entries an alert has spent are gone, as in the rule.

use crate::api::{self, enc};
use crate::charts::nice_max;
use crate::i18n::t;
use crate::ui::{Empty, Icon, ago, arr, dur, f, num, s};
use leptos::prelude::*;
use leptos::task::spawn_local;
use leptos_router::hooks::use_navigate;
use serde_json::Value;

const H: f64 = 400.0;
const PAD_L: f64 = 52.0;
const PAD_R: f64 = 28.0;
const PAD_T: f64 = 16.0;
const PAD_B: f64 = 46.0;
const LABELS: usize = 5;
const RANKED: usize = 8;

#[derive(Clone, PartialEq)]
struct Ent {
    ty: String,
    value: String,
    score: f64,
    alerts: usize,
    rules: Vec<(String, f64, usize)>,
    first: String,
    last: String,
    /// The score this entity must reach: `risk_threshold`, raised by `risk_ratio` x its usual risk.
    bar: f64,
    usual: Option<f64>,
    tactics: Vec<String>,
}

impl Ent {
    fn progress(&self) -> f64 {
        if self.bar > 0.0 && self.bar.is_finite() { self.score / self.bar } else { 0.0 }
    }
    fn level(&self) -> &'static str {
        match self.progress() {
            p if p >= 1.0 => "crit",
            p if p >= 0.8 => "high",
            p if p >= 0.5 => "med",
            _ => "low",
        }
    }
}

#[derive(Clone, PartialEq)]
struct View {
    time: String,
    threshold: Option<f64>,
    min_rules: usize,
    ratio: Option<f64>,
    timeframe: f64,
    total: usize,
    ents: Vec<Ent>,
}

fn parse(v: &Value) -> Option<View> {
    let st = &v["state"];
    if st["kind"].as_str() != Some("risk") {
        return None;
    }
    let threshold = st["threshold"].as_f64();
    let ratio = st["ratio"].as_f64();
    let ents = arr(st, "entities")
        .iter()
        .map(|e| {
            let usual = e["usual"].as_f64();
            let base = threshold.unwrap_or(f64::INFINITY);
            Ent {
                ty: s(e, "type"),
                value: s(e, "value"),
                score: f(e, "score"),
                alerts: e["alerts"].as_u64().unwrap_or(0) as usize,
                rules: arr(e, "rules").iter().map(|r| (s(r, "rule_name"), f(r, "risk_score"), r["alerts"].as_u64().unwrap_or(0) as usize)).collect(),
                first: s(e, "first"),
                last: s(e, "last"),
                bar: ratio.zip(usual).map_or(base, |(r, u)| base.max(r * u)),
                usual,
                tactics: arr(e, "tactics").iter().filter_map(|x| x.as_str().map(String::from)).collect(),
            }
        })
        .collect();
    Some(View {
        time: s(st, "time"),
        threshold,
        min_rules: st["min_distinct_rules"].as_u64().unwrap_or(1) as usize,
        ratio,
        timeframe: f(st, "timeframe_seconds"),
        total: st["entities_total"].as_u64().unwrap_or(0) as usize,
        ents,
    })
}

/// A stable spread in [-1, 1] from the entity's name, so points of the same column do not sit on each other.
fn jitter(s: &str) -> f64 {
    let h = s.bytes().fold(2166136261u32, |h, b| (h ^ b as u32).wrapping_mul(16777619));
    (h % 1000) as f64 / 500.0 - 1.0
}

fn short(s: &str, n: usize) -> String {
    if s.chars().count() <= n { s.to_string() } else { format!("{}…", s.chars().take(n - 1).collect::<String>()) }
}

fn pct(p: f64) -> String {
    if p >= 10.0 { format!("×{}", num(p)) } else { format!("{} %", (p * 100.0).round()) }
}

#[derive(Clone, Copy, Default, PartialEq)]
struct Hover {
    i: Option<usize>,
    x: f64,
    y: f64,
}

#[component]
pub fn RiskView(path: RwSignal<String>) -> impl IntoView {
    let data: RwSignal<Option<Result<Option<View>, String>>> = RwSignal::new(None);
    let load = move || {
        let p = path.get_untracked();
        if p.is_empty() {
            return;
        }
        spawn_local(async move {
            let r = api::get(&format!("/rule/state?path={}", enc(&p))).await.map(|v| parse(&v));
            data.try_set(Some(r));
        });
    };
    Effect::new(move |_| {
        path.track();
        load();
    });
    // The daemon refreshes the state at each run; once a minute is close enough.
    let timer = set_interval_with_handle(load, std::time::Duration::from_secs(60)).ok();
    on_cleanup(move || if let Some(t) = timer { t.clear() });
    let hover = RwSignal::new(Hover::default());

    move || match data.get() {
        None => view! { <div class="risk-skeleton skeleton"></div> }.into_any(),
        Some(Err(e)) => view! { <crate::ui::Banner variant="error" text=e/> }.into_any(),
        Some(Ok(None)) => view! { <Empty icon="clock" title=Signal::derive(|| t("risk.not_run").to_string()) text=Signal::derive(|| t("risk.not_run_text").to_string())/> }.into_any(),
        Some(Ok(Some(v))) => {
            let v = StoredValue::new(v);
            view! {
                <Figures v=v/>
                {move || if v.with_value(|v| v.ents.is_empty()) {
                    view! { <Empty icon="shield" title=Signal::derive(|| t("risk.none").to_string()) text=Signal::derive(|| t("risk.none_text").to_string())/> }.into_any()
                } else {
                    view! {
                        <div class="risk-layout">
                            <div class="risk-plot">
                                <Scatter v=v hover=hover/>
                                <Legend/>
                            </div>
                            <Ranking v=v hover=hover/>
                        </div>
                        <Tip v=v hover=hover/>
                    }.into_any()
                }}
            }
            .into_any()
        }
    }
}

#[component]
fn Figures(v: StoredValue<View>) -> impl IntoView {
    let (total, near, top, bar, window, time, min_rules, ratio) = v.with_value(|v| {
        let near = v.ents.iter().filter(|e| e.progress() >= 0.8).count();
        let top = v.ents.first().cloned();
        (v.total, near, top.as_ref().map(|e| e.score), top.map(|e| e.progress()), v.timeframe, v.time.clone(), v.min_rules, v.ratio)
    });
    let threshold = v.with_value(|v| v.threshold);
    view! {
        <div class="risk-figures">
            <div class="risk-figure">
                <span class="risk-figure-label"><Icon name="users" size=14/>{move || t("risk.tracked")}</span>
                <span class="risk-figure-value">{num(total as f64)}</span>
                <span class="hint">{move || format!("{} {}", t("risk.window"), dur(window))}</span>
            </div>
            <div class="risk-figure" class:is-hot={near > 0}>
                <span class="risk-figure-label"><Icon name="alert" size=14/>{move || t("risk.near")}</span>
                <span class="risk-figure-value">{num(near as f64)}</span>
                <span class="hint">{move || t("risk.near_hint")}</span>
            </div>
            <div class="risk-figure">
                <span class="risk-figure-label"><Icon name="zap" size=14/>{move || t("risk.max")}</span>
                <span class="risk-figure-value">{top.map(num).unwrap_or_else(|| "—".into())}</span>
                <span class="hint">{bar.map(|p| format!("{} {}", pct(p), t("risk.of_bar"))).unwrap_or_default()}</span>
            </div>
            <div class="risk-figure">
                <span class="risk-figure-label"><Icon name="target" size=14/>{move || t("risk.rule_bar")}</span>
                <span class="risk-figure-value">{threshold.map(num).unwrap_or_else(|| "∞".into())}</span>
                <span class="hint">
                    {move || format!("{} {min_rules} {}", t("risk.and"), t("risk.rules_min"))}
                    {ratio.map(|r| format!(" · ratio ×{r}"))}
                </span>
            </div>
        </div>
        <span class="hint risk-updated"><Icon name="refresh" size=12/>{move || format!("{} {}", t("risk.updated"), ago(&time))}</span>
    }
}

#[component]
fn Scatter(v: StoredValue<View>, hover: RwSignal<Hover>) -> impl IntoView {
    // Drawn at the pixel width of its box, so text keeps its size whatever the screen.
    let wrap = NodeRef::<leptos::html::Div>::new();
    let width = RwSignal::new(0.0f64);
    let measure = move || {
        if let Some(el) = wrap.get_untracked() {
            width.set(el.client_width() as f64);
        }
    };
    Effect::new(move |_| {
        wrap.track();
        measure();
    });
    let handle = window_event_listener(leptos::ev::resize, move |_| measure());
    on_cleanup(move || handle.remove());
    let navigate = use_navigate();
    view! {
        <div class="risk-svg-wrap" node_ref=wrap>
            {move || {
                let w = width.get();
                (w > 0.0).then(|| plot(v, hover, w, navigate.clone()))
            }}
        </div>
    }
}

fn plot(v: StoredValue<View>, hover: RwSignal<Hover>, w: f64, navigate: impl Fn(&str, leptos_router::NavigateOptions) + Clone + 'static) -> impl IntoView {
    let h = if w < 560.0 { 320.0 } else { H };
    let (ents, threshold, min_rules) = v.with_value(|v| (v.ents.clone(), v.threshold, v.min_rules));
    let xmax = ents.iter().map(|e| e.rules.len()).max().unwrap_or(1).max(min_rules + 1).max(3);
    let smax = ents.iter().map(|e| e.score).fold(0.0, f64::max);
    // One entity far above the others would flatten the rest and the threshold: then the scale is logarithmic.
    let log = smax > threshold.unwrap_or(smax) * 5.0 && smax > 50.0;
    let ymax = if log { 10f64.powf((smax * 1.2).log10().ceil()) } else { nice_max((smax * 1.12).max(threshold.unwrap_or(0.0) * 1.25)) };
    let scale = move |y: f64| if log { (1.0 + y.max(0.0)).log10() } else { y };
    let col = (w - PAD_L - PAD_R) / xmax as f64;
    let px = move |n: f64| PAD_L + (n - 0.5) * col;
    let py = move |y: f64| PAD_T + (h - PAD_T - PAD_B) * (1.0 - (scale(y) / scale(ymax)).min(1.0));
    let zone_x = px(min_rules as f64 - 0.5);
    let zone_y = threshold.map(py);
    let pos: Vec<(f64, f64, f64)> = ents
        .iter()
        .map(|e| (px(e.rules.len() as f64) + jitter(&e.value) * col * 0.28, py(e.score), (4.5 + 2.6 * (e.alerts as f64).sqrt()).clamp(6.0, 17.0)))
        .collect();
    // Names of the highest entities, each on the side where it overlaps no other name.
    let mut placed: Vec<(f64, f64, f64, f64)> = vec![];
    let mut labels: Vec<Option<(f64, f64, bool)>> = vec![None; ents.len()];
    for (i, e) in ents.iter().enumerate().take(LABELS) {
        let (cx, cy, r) = pos[i];
        let tw = short(&e.value, 22).chars().count() as f64 * 7.0 + 4.0;
        for right in [true, false] {
            let x0 = if right { cx + r + 6.0 } else { cx - r - 6.0 - tw };
            let b = (x0, cy - 8.0, x0 + tw, cy + 8.0);
            let inside = b.0 >= PAD_L && b.2 <= w - PAD_R;
            if inside && !placed.iter().any(|p| b.0 < p.2 && p.0 < b.2 && b.1 < p.3 && p.1 < b.3) {
                placed.push(b);
                labels[i] = Some((if right { cx + r + 6.0 } else { cx - r - 6.0 }, cy, right));
                break;
            }
        }
    }
    // Draw the small points last so they stay reachable over the big ones.
    let mut order: Vec<usize> = (0..ents.len()).collect();
    order.sort_by_key(|&i| std::cmp::Reverse(ents[i].alerts));
    let points = order
        .into_iter()
        .map(|i| {
            let e = ents[i].clone();
            let (cx, cy, r) = pos[i];
            let level = e.level();
            let hot = matches!(level, "high" | "crit");
            let value = e.value.clone();
            let navigate = navigate.clone();
            let label = labels[i].map(|(x, y, right)| view! { <text class="risk-label" x=x y=y text-anchor=if right { "start" } else { "end" }>{short(&e.value, 22)}</text> });
            view! {
                <g class=format!("risk-pt {level}") class:is-active=move || hover.get().i == Some(i) class:is-dim=move || hover.get().i.is_some_and(|h| h != i)
                    style=format!("--d: {}ms", (i.min(40) * 18))
                    role="link" tabindex="0" aria-label=format!("{} {} : {}", e.ty, e.value, num(e.score))
                    on:mousemove=move |ev| hover.set(Hover { i: Some(i), x: ev.client_x() as f64, y: ev.client_y() as f64 })
                    on:mouseleave=move |_| hover.set(Hover::default())
                    on:click=move |_| navigate(&format!("/alerts?entity={}&triage=all", enc(&value)), Default::default())>
                    {hot.then(|| view! { <circle class="risk-halo" cx=cx cy=cy r={r + 5.0}></circle> })}
                    <circle class="risk-dot" cx=cx cy=cy r=r></circle>
                    {label}
                </g>
            }
        })
        .collect_view();
    let steps: Vec<f64> = if log {
        std::iter::once(0.0).chain((1..).map(|k| 10f64.powi(k)).take_while(|y| *y <= ymax)).collect()
    } else {
        (0..=4).map(|k| ymax * k as f64 / 4.0).collect()
    };
    let ticks = steps
        .into_iter()
        .map(|y| {
            view! {
                <line class="grid-line" x1=PAD_L x2=w - PAD_R y1=py(y) y2=py(y)/>
                <text class="risk-tick" x=PAD_L - 10.0 y=py(y) text-anchor="end">{num(y)}</text>
            }
        })
        .collect_view();
    let cols = (1..=xmax)
        .map(|n| {
            view! {
                {(n > 1).then(|| view! { <line class="risk-col" x1=px(n as f64 - 0.5) x2=px(n as f64 - 0.5) y1=PAD_T y2=h - PAD_B/> })}
                <text class="risk-tick" x=px(n as f64) y=h - PAD_B + 16.0 text-anchor="middle">{n}</text>
            }
        })
        .collect_view();
    let zw = (w - PAD_R - zone_x).max(0.0);
    view! {
        <svg class="risk-svg" width=w height=h viewBox=format!("0 0 {w} {h}") role="img" aria-label=move || t("risk.title")>
            <defs>
                <linearGradient id="risk-heat" x1="0" y1="1" x2="0" y2="0">
                    <stop offset="0%" class="risk-heat-0"/>
                    <stop offset="100%" class="risk-heat-1"/>
                </linearGradient>
                <pattern id="risk-hatch" width="9" height="9" patternUnits="userSpaceOnUse" patternTransform="rotate(45)">
                    <line x1="0" y1="0" x2="0" y2="9" class="risk-hatch-line"/>
                </pattern>
            </defs>
            <rect class="risk-bg" x=PAD_L y=PAD_T width=w - PAD_L - PAD_R height=h - PAD_T - PAD_B rx="10" fill="url(#risk-heat)"/>
            {zone_y.map(|zy| view! {
                <rect class="risk-zone" x=zone_x y=PAD_T width=zw height=(zy - PAD_T).max(0.0) fill="url(#risk-hatch)"/>
                <rect class="risk-zone-edge" x=zone_x y=PAD_T width=zw height=(zy - PAD_T).max(0.0) rx="6"/>
                <text class="risk-zone-label" x=w - PAD_R - 12.0 y=PAD_T + 18.0 text-anchor="end">{move || t("risk.zone")}</text>
            })}
            {ticks}
            {cols}
            {zone_y.map(|zy| view! {
                <line class="risk-threshold" x1=PAD_L x2=w - PAD_R y1=zy y2=zy/>
                <g class="risk-pill" transform=format!("translate({}, {})", PAD_L + 10.0, zy - 10.0)>
                    <rect width="84" height="20" rx="10"/>
                    <text x="42" y="10" text-anchor="middle">{move || format!("{} {}", t("risk.threshold"), num(threshold.unwrap_or(0.0)))}</text>
                </g>
            })}
            {(min_rules > 1).then(|| view! { <line class="risk-minline" x1=zone_x x2=zone_x y1=PAD_T y2=h - PAD_B/> })}
            <text class="risk-axis" x=(PAD_L + w - PAD_R) / 2.0 y=h - 8.0 text-anchor="middle">{move || t("risk.x_axis")}</text>
            <text class="risk-axis" transform=format!("translate(15, {}) rotate(-90)", (PAD_T + h - PAD_B) / 2.0) text-anchor="middle">{move || if log { t("risk.y_axis_log") } else { t("risk.y_axis") }}</text>
            {points}
        </svg>
    }
}

#[component]
fn Legend() -> impl IntoView {
    view! {
        <div class="legend risk-legend">
            {[("low", "risk.low"), ("med", "risk.med"), ("high", "risk.high"), ("crit", "risk.crit")].map(|(c, k)| view! {
                <span class="hstack gap-1"><span class=format!("risk-swatch {c}")></span>{move || t(k)}</span>
            }).collect_view()}
            <span class="fill"></span>
            <span class="hstack gap-1"><span class="risk-size"><i></i><i></i><i></i></span>{move || t("risk.size")}</span>
        </div>
    }
}

#[component]
fn Ranking(v: StoredValue<View>, hover: RwSignal<Hover>) -> impl IntoView {
    let navigate = use_navigate();
    let (ents, min_rules) = v.with_value(|v| (v.ents.iter().take(RANKED).cloned().collect::<Vec<_>>(), v.min_rules));
    view! {
        <div class="risk-rank">
            <span class="risk-rank-title">{move || t("risk.top")}</span>
            <ol>
                {ents.into_iter().enumerate().map(|(i, e)| {
                    let navigate = navigate.clone();
                    let value = e.value.clone();
                    let p = e.progress();
                    let dots = e.rules.len().max(min_rules);
                    view! {
                        <li class=format!("risk-row {}", e.level()) class:is-active=move || hover.get().i == Some(i)
                            on:mouseenter=move |_| hover.set(Hover { i: Some(i), x: -1.0, y: -1.0 })
                            on:mouseleave=move |_| hover.set(Hover::default())
                            on:click=move |_| navigate(&format!("/alerts?entity={}&triage=all", enc(&value)), Default::default())>
                            <span class="risk-rank-n">{i + 1}</span>
                            <div class="vstack fill gap-1">
                                <div class="hstack gap-2">
                                    <span class="mono truncate fill" title=e.value.clone()>{e.value.clone()}</span>
                                    <span class="num risk-rank-score">{num(e.score)}<span class="secondary">{format!(" / {}", if e.bar.is_finite() { num(e.bar) } else { "∞".into() })}</span></span>
                                </div>
                                <div class="risk-meter"><span style=format!("width: {:.1}%", (p * 100.0).min(100.0))></span></div>
                                <div class="hstack gap-2 hint">
                                    <span class="risk-dots" title=move || t("risk.rules_dots")>
                                        {(0..dots).map(|k| view! { <i class:on=k < e.rules.len() class:need=k < min_rules></i> }).collect_view()}
                                    </span>
                                    <span>{format!("{} {}", e.alerts, t("risk.alerts"))}</span>
                                    <span class="fill"></span>
                                    <span>{ago(&e.last)}</span>
                                </div>
                            </div>
                        </li>
                    }
                }).collect_view()}
            </ol>
            {v.with_value(|v| (v.total > RANKED).then(|| format!("+ {} {}", v.total - RANKED, t("risk.more")))).map(|m| view! { <span class="hint">{m}</span> })}
        </div>
    }
}

/// The card of the entity under the pointer (a point of the scatter or a row of the ranking).
#[component]
fn Tip(v: StoredValue<View>, hover: RwSignal<Hover>) -> impl IntoView {
    move || {
        let h = hover.get();
        let i = h.i?;
        // From the ranking: the row is the card, nothing floats.
        if h.x < 0.0 {
            return None;
        }
        let (e, min_rules, ratio) = v.with_value(|v| (v.ents.get(i).cloned(), v.min_rules, v.ratio));
        let e = e?;
        let p = e.progress();
        let top = e.rules.first().map(|r| r.1).unwrap_or(1.0).max(1e-9);
        let left = (h.x + 16.0).min(web_sys::window().and_then(|w| w.inner_width().ok()).and_then(|w| w.as_f64()).unwrap_or(1e4) - 340.0);
        Some(view! {
            <div class=format!("tooltip risk-tip {}", e.level()) style=format!("left: {left}px; top: {}px", h.y + 16.0)>
                <div class="hstack gap-2">
                    <span class="badge">{e.ty.clone()}</span>
                    <span class="mono risk-tip-name">{e.value.clone()}</span>
                </div>
                <div class="hstack gap-2">
                    <span class="risk-tip-score num">{num(e.score)}</span>
                    <span class="secondary">{format!("/ {} · {}", if e.bar.is_finite() { num(e.bar) } else { "∞".into() }, pct(p))}</span>
                </div>
                <div class="risk-meter"><span style=format!("width: {:.1}%", (p * 100.0).min(100.0))></span></div>
                <span class="hint">{format!("{} {} · {} / {} {}", e.alerts, t("risk.alerts"), e.rules.len(), min_rules, t("risk.rules_min"))}</span>
                {ratio.zip(e.usual).map(|(r, u)| view! { <span class="hint">{format!("{} {} · ×{r} → {}", t("risk.usual"), num(u), num(r * u))}</span> })}
                <div class="risk-tip-rules">
                    {e.rules.iter().take(5).map(|(name, sc, n)| view! {
                        <div class="risk-tip-rule">
                            <span class="truncate">{name.clone()}</span>
                            <span class="num secondary">{format!("{} ({n})", num(*sc))}</span>
                            <div class="risk-tip-bar"><span style=format!("width: {:.1}%", sc / top * 100.0)></span></div>
                        </div>
                    }).collect_view()}
                </div>
                {(!e.tactics.is_empty()).then(|| view! { <div class="hstack gap-1 wrap">{e.tactics.iter().map(|x| view! { <span class="token">{x.clone()}</span> }).collect_view()}</div> })}
                <span class="hint">{format!("{} {} · {} {}", t("risk.first"), ago(&e.first), t("risk.last"), ago(&e.last))}</span>
            </div>
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn bar_is_raised_by_the_ratio() {
        let v = json!({"state": {"kind": "risk", "threshold": 100.0, "ratio": 3.0, "min_distinct_rules": 2, "entities_total": 2,
            "entities": [{"type": "ip", "value": "a", "score": 90.0, "usual": 50.0, "rules": [], "alerts": 3}, {"type": "ip", "value": "b", "score": 60.0, "usual": null, "rules": [], "alerts": 1}]}});
        let v = parse(&v).unwrap();
        assert_eq!((v.ents[0].bar, v.ents[1].bar), (150.0, 100.0));
        assert_eq!((v.ents[0].level(), v.ents[1].level()), ("med", "med"));
        assert!(parse(&json!({"state": null})).is_none());
        assert!(jitter("x").abs() <= 1.0);
    }
}
