//! SVG charts on the Astryx data visualization tokens: stacked columns, lines with area, sparkline, donut,
//! horizontal bar list and day x hour heatmap. Each chart has a tooltip on hover and an accessible summary.

use crate::ui::{color, num};
use leptos::prelude::*;

#[derive(Clone, PartialEq)]
pub struct Series {
    pub name: String,
    pub values: Vec<f64>,
}

const W: f64 = 720.0;
const PAD_L: f64 = 44.0;
const PAD_R: f64 = 8.0;
const PAD_T: f64 = 10.0;
const PAD_B: f64 = 26.0;

/// A round upper bound for the axis.
pub fn nice_max(v: f64) -> f64 {
    if v <= 0.0 {
        return 4.0;
    }
    let p = 10f64.powf(v.log10().floor());
    let m = v / p;
    let step = if m <= 1.0 {
        1.0
    } else if m <= 2.0 {
        2.0
    } else if m <= 5.0 {
        5.0
    } else {
        10.0
    };
    (step * p).max(4.0)
}

#[derive(Clone, Copy, Default)]
struct Hover {
    i: Option<usize>,
    x: f64,
    y: f64,
}

fn tooltip(hover: RwSignal<Hover>, labels: StoredValue<Vec<String>>, series: StoredValue<Vec<Series>>, colors: StoredValue<Vec<String>>) -> impl IntoView {
    move || {
        let h = hover.get();
        let i = h.i?;
        let label = labels.with_value(|l| l.get(i).cloned().unwrap_or_default());
        let rows: Vec<(String, f64, String)> = series.with_value(|ss| ss.iter().enumerate().map(|(k, s)| (s.name.clone(), s.values.get(i).copied().unwrap_or(0.0), colors.with_value(|c| c[k % c.len()].clone()))).collect());
        let total: f64 = rows.iter().map(|r| r.1).sum();
        Some(view! {
            <div class="tooltip" style=format!("left: {}px; top: {}px", h.x + 14.0, h.y + 14.0)>
                <div class="h4">{label}</div>
                {rows.into_iter().filter(|r| r.1 != 0.0 || total == 0.0).map(|(n, v, c)| view! {
                    <div class="hstack gap-2"><span class="legend-swatch" style=format!("background: {c}")></span><span class="fill truncate">{n}</span><span class="num">{num(v)}</span></div>
                }).collect_view()}
            </div>
        })
    }
}

fn axis(max: f64, h: f64) -> impl IntoView {
    (0..=4)
        .map(|k| {
            let v = max * k as f64 / 4.0;
            let y = PAD_T + (h - PAD_T - PAD_B) * (1.0 - k as f64 / 4.0);
            view! {
                <line class="grid-line" x1=PAD_L x2=W - PAD_R y1=y y2=y/>
                <text x=PAD_L - 6.0 y=y + 3.0 text-anchor="end">{num(v)}</text>
            }
        })
        .collect_view()
}

fn x_labels(labels: Vec<String>, h: f64) -> impl IntoView {
    let n = labels.len().max(1);
    let every = n.div_ceil(8).max(1);
    let bw = (W - PAD_L - PAD_R) / n as f64;
    labels
        .into_iter()
        .enumerate()
        .filter(|(i, _)| i % every == 0)
        .map(|(i, l)| view! { <text x=PAD_L + bw * (i as f64 + 0.5) y=h - 8.0 text-anchor="middle">{l}</text> })
        .collect_view()
}

fn hover_cols(n: usize, h: f64, hover: RwSignal<Hover>) -> impl IntoView {
    let bw = (W - PAD_L - PAD_R) / n.max(1) as f64;
    (0..n)
        .map(|i| {
            view! {
                <rect x=PAD_L + bw * i as f64 y=PAD_T width=bw height=h - PAD_T - PAD_B
                    class=move || if hover.get().i == Some(i) { "hover-col" } else { "" }
                    style=move || if hover.get().i == Some(i) { "" } else { "fill: transparent" }
                    on:mousemove=move |e| hover.set(Hover { i: Some(i), x: e.client_x() as f64, y: e.client_y() as f64 })
                    on:mouseleave=move |_| hover.set(Hover::default())/>
            }
        })
        .collect_view()
}

fn legend(series: Vec<Series>, colors: Vec<String>) -> impl IntoView {
    (series.len() > 1).then(|| {
        let items = series.into_iter().enumerate().map(|(i, s)| view! { <span class="hstack gap-1"><span class="legend-swatch" style=format!("background: {}", colors[i % colors.len()])></span>{s.name}</span> }).collect_view();
        view! { <div class="legend">{items}</div> }
    })
}

/// Stacked columns, one per label.
#[component]
pub fn Columns(#[prop(into)] labels: Signal<Vec<String>>, #[prop(into)] series: Signal<Vec<Series>>, #[prop(default = 220.0)] height: f64, #[prop(optional)] colors: Option<Vec<String>>) -> impl IntoView {
    let hover = RwSignal::new(Hover::default());
    move || {
        let (labels, series) = (labels.get(), series.get());
        let colors: Vec<String> = colors.clone().unwrap_or_else(|| (0..series.len().max(1)).map(color).collect());
        let n = labels.len();
        let totals: Vec<f64> = (0..n).map(|i| series.iter().map(|s| s.values.get(i).copied().unwrap_or(0.0)).sum()).collect();
        let max = nice_max(totals.iter().copied().fold(0.0, f64::max));
        let plot_h = height - PAD_T - PAD_B;
        let bw = (W - PAD_L - PAD_R) / n.max(1) as f64;
        let gap = (bw * 0.22).min(6.0);
        let mut bars = Vec::new();
        for i in 0..n {
            let mut y = PAD_T + plot_h;
            for (k, s) in series.iter().enumerate() {
                let v = s.values.get(i).copied().unwrap_or(0.0);
                if v <= 0.0 {
                    continue;
                }
                let bh = plot_h * v / max;
                y -= bh;
                bars.push(view! { <rect x=PAD_L + bw * i as f64 + gap / 2.0 y=y width=(bw - gap).max(1.0) height=bh rx=2 style=format!("fill: {}", colors[k % colors.len()]) pointer-events="none"/> });
            }
        }
        let summary = format!("{} points, max {}", n, num(totals.iter().copied().fold(0.0, f64::max)));
        let (l, s, c) = (StoredValue::new(labels.clone()), StoredValue::new(series.clone()), StoredValue::new(colors.clone()));
        view! {
            <div class="vstack gap-2">
                <svg class="chart" viewBox=format!("0 0 {W} {height}") role="img" aria-label=summary>
                    {axis(max, height)}
                    {hover_cols(n, height, hover)}
                    {bars}
                    {x_labels(labels.clone(), height)}
                </svg>
                {legend(series.clone(), colors.clone())}
                {tooltip(hover, l, s, c)}
            </div>
        }
    }
}

/// Lines with a light area under each.
#[component]
pub fn Lines(#[prop(into)] labels: Signal<Vec<String>>, #[prop(into)] series: Signal<Vec<Series>>, #[prop(default = 220.0)] height: f64) -> impl IntoView {
    let hover = RwSignal::new(Hover::default());
    move || {
        let (labels, series) = (labels.get(), series.get());
        let colors: Vec<String> = (0..series.len().max(1)).map(color).collect();
        let n = labels.len();
        let max = nice_max(series.iter().flat_map(|s| s.values.iter().copied()).fold(0.0, f64::max));
        let plot_h = height - PAD_T - PAD_B;
        let bw = (W - PAD_L - PAD_R) / n.max(1) as f64;
        let px = move |i: usize| PAD_L + bw * (i as f64 + 0.5);
        let py = move |v: f64| PAD_T + plot_h * (1.0 - v / max);
        let paths = series
            .iter()
            .enumerate()
            .map(|(k, s)| {
                let pts: Vec<String> = s.values.iter().enumerate().map(|(i, v)| format!("{:.1},{:.1}", px(i), py(*v))).collect();
                let line = format!("M{}", pts.join(" L"));
                let area = if n > 0 { format!("{line} L{:.1},{:.1} L{:.1},{:.1} Z", px(n - 1), PAD_T + plot_h, px(0), PAD_T + plot_h) } else { String::new() };
                let c = colors[k].clone();
                view! {
                    <path d=area style=format!("fill: {c}; opacity: 0.12") pointer-events="none"/>
                    <path d=line style=format!("fill: none; stroke: {c}; stroke-width: 2") stroke-linejoin="round" pointer-events="none"/>
                }
            })
            .collect_view();
        let dot_series = series.clone();
        let dots = move || {
            let i = hover.get().i?;
            Some(dot_series.iter().enumerate().map(|(k, s)| view! { <circle cx=px(i) cy=py(s.values.get(i).copied().unwrap_or(0.0)) r=4 style=format!("fill: {}; stroke: var(--color-background-card); stroke-width: 2", color(k)) pointer-events="none"/> }).collect_view())
        };
        let (l, s, c) = (StoredValue::new(labels.clone()), StoredValue::new(series.clone()), StoredValue::new(colors.clone()));
        view! {
            <div class="vstack gap-2">
                <svg class="chart" viewBox=format!("0 0 {W} {height}") role="img" aria-label=format!("{n} points")>
                    {axis(max, height)}
                    {hover_cols(n, height, hover)}
                    {paths}
                    {dots}
                    {x_labels(labels.clone(), height)}
                </svg>
                {legend(s.get_value(), colors.clone())}
                {tooltip(hover, l, s, c)}
            </div>
        }
    }
}

#[component]
pub fn Sparkline(#[prop(into)] values: Signal<Vec<f64>>, #[prop(into)] color: String) -> impl IntoView {
    move || {
        let v = values.get();
        let n = v.len();
        if n < 2 {
            return view! { <svg class="tile-spark" viewBox="0 0 100 30"></svg> }.into_any();
        }
        let max = v.iter().copied().fold(0.0, f64::max).max(1.0);
        let pts: Vec<String> = v.iter().enumerate().map(|(i, x)| format!("{:.2},{:.2}", 100.0 * i as f64 / (n - 1) as f64, 28.0 - 26.0 * x / max)).collect();
        let line = format!("M{}", pts.join(" L"));
        let area = format!("{line} L100,30 L0,30 Z");
        view! {
            <svg class="tile-spark" viewBox="0 0 100 30" preserveAspectRatio="none" aria-hidden="true">
                <path d=area style=format!("fill: {}; opacity: 0.15", color)/>
                <path d=line style=format!("fill: none; stroke: {}; stroke-width: 1.6", color) vector-effect="non-scaling-stroke"/>
            </svg>
        }
        .into_any()
    }
}

/// `(label, value)` slices with the total in the middle.
#[component]
pub fn Donut(#[prop(into)] items: Signal<Vec<(String, f64)>>, #[prop(optional)] colors: Option<Vec<String>>, #[prop(into)] center: Signal<String>) -> impl IntoView {
    move || {
        let items = items.get();
        let colors: Vec<String> = colors.clone().unwrap_or_else(|| (0..items.len().max(1)).map(color).collect());
        let total: f64 = items.iter().map(|i| i.1).sum();
        let r = 40.0;
        let circ = std::f64::consts::TAU * r;
        let mut offset = 0.0;
        let arcs = items
            .iter()
            .enumerate()
            .filter(|(_, (_, v))| *v > 0.0)
            .map(|(i, (label, v))| {
                let len = circ * v / total;
                let a = view! {
                    <circle cx=50 cy=50 r=r style=format!("fill: none; stroke: {}; stroke-width: 14", colors[i % colors.len()])
                        stroke-dasharray=format!("{:.2} {:.2}", (len - 1.5).max(0.5), circ) stroke-dashoffset=-offset transform="rotate(-90 50 50)">
                        <title>{format!("{label}: {}", num(*v))}</title>
                    </circle>
                };
                offset += len;
                a
            })
            .collect_view();
        let legend = items
            .iter()
            .enumerate()
            .map(|(i, (l, v))| {
                let pct = if total > 0.0 { v * 100.0 / total } else { 0.0 };
                view! { <div class="hstack gap-2"><span class="legend-swatch" style=format!("background: {}", colors[i % colors.len()])></span><span class="fill truncate">{l.clone()}</span><span class="num secondary">{format!("{pct:.0} %")}</span></div> }
            })
            .collect_view();
        view! {
            <div class="hstack gap-6 wrap">
                <svg viewBox="0 0 100 100" style="width: calc(var(--spacing-12) * 3); flex: none" role="img" aria-label=format!("total {}", num(total))>
                    <circle cx=50 cy=50 r=r style="fill: none; stroke: var(--color-background-muted); stroke-width: 14"/>
                    {arcs}
                    <text x=50 y=50 text-anchor="middle" style="fill: var(--color-text-primary); font-size: 14px; font-weight: 600">{move || center.get()}</text>
                    <text x=50 y=63 text-anchor="middle" style="fill: var(--color-text-secondary); font-size: 7px">"total"</text>
                </svg>
                <div class="vstack gap-2 fill supporting">{legend}</div>
            </div>
        }
    }
}

/// Horizontal bars, `(label, value, link)`.
#[component]
pub fn BarList(#[prop(into)] items: Signal<Vec<(String, f64, Option<String>)>>, #[prop(optional)] unit: &'static str, #[prop(optional)] color_index: usize) -> impl IntoView {
    move || {
        let items = items.get();
        let max = items.iter().map(|i| i.1).fold(0.0, f64::max).max(1e-9);
        items
            .into_iter()
            .map(|(label, v, href)| {
                let shown = if unit.is_empty() { num(v) } else { format!("{} {unit}", if v < 10.0 { format!("{v:.2}") } else { num(v) }) };
                let name = match href {
                    Some(h) => view! { <a class="truncate link" href=h title=label.clone()>{label.clone()}</a> }.into_any(),
                    None => view! { <span class="truncate" title=label.clone()>{label.clone()}</span> }.into_any(),
                };
                view! {
                    <div class="bar-row">
                        {name}
                        <span class="num secondary supporting">{shown}</span>
                        <div class="bar-track"><div class="bar-fill" style=format!("width: {:.1}%; background: {}", 100.0 * v / max, color(color_index))></div></div>
                    </div>
                }
            })
            .collect_view()
    }
}

/// 7 x 24 counts, day 0 = Monday.
#[component]
pub fn Heatmap(#[prop(into)] cells: Signal<Vec<Vec<f64>>>, days: [&'static str; 7]) -> impl IntoView {
    move || {
        let c = cells.get();
        let max = c.iter().flatten().copied().fold(0.0, f64::max);
        let hours = (0..24).map(|h| view! { <span style="text-align: center">{if h % 6 == 0 { format!("{h}h") } else { String::new() }}</span> }).collect_view();
        let rows = (0..7)
            .map(|d| {
                let cells = (0..24)
                    .map(|h| {
                        let v = c.get(d).and_then(|r| r.get(h)).copied().unwrap_or(0.0);
                        let level = if v <= 0.0 || max <= 0.0 { 0 } else { 1 + ((v / max) * 4.0).ceil().min(4.0) as usize };
                        let bg = if level == 0 { "var(--color-background-muted)".to_string() } else { format!("var(--color-data-blue-{level})") };
                        view! { <span class="heat-cell" style=format!("background: {bg}") title=format!("{} {h}:00 — {}", days[d], num(v))></span> }
                    })
                    .collect_view();
                view! { <span style="padding-inline-end: var(--spacing-2)">{days[d]}</span>{cells} }
            })
            .collect_view();
        view! { <div class="heat" role="img" aria-label="alerts by day and hour"><span></span>{hours}{rows}</div> }
    }
}

#[cfg(test)]
mod tests {
    use super::nice_max;

    #[test]
    fn axis_bounds_are_round() {
        assert_eq!(nice_max(0.0), 4.0);
        assert_eq!(nice_max(7.0), 10.0);
        assert_eq!(nice_max(13.0), 20.0);
        assert_eq!(nice_max(420.0), 500.0);
    }
}
