//! Health (Astryx `Service Monitoring Dashboard`): daemon and cluster status, Elasticsearch request timings,
//! the error log and the trash of deleted rules.

use crate::api::{self, enc, load};
use crate::i18n::t;
use crate::pages::dashboard::Card;
use crate::ui::{Badge, Dot, Empty, Icon, ago, arr, dur, err_toast, f, num, ok_toast, s, state_view, when};
use leptos::prelude::*;
use leptos::task::spawn_local;
use serde_json::{Value, json};

#[component]
pub fn Health() -> impl IntoView {
    let health = load(|| Some("/health".into()));
    let metrics = load(|| Some("/metrics".into()));
    let rules = load(|| Some("/rules".into()));
    let q = RwSignal::new(String::new());
    let page = RwSignal::new(0u64);
    let errors = load(move || Some(format!("/errors?size=25&offset={}&q={}", page.get() * 25, enc(&q.get()))));
    let trash = load(|| Some("/trash".into()));
    let h = set_interval_with_handle(move || { health.refresh(); metrics.refresh(); }, std::time::Duration::from_secs(15)).ok();
    on_cleanup(move || if let Some(h) = h { h.clear() });
    let restore = move |path: String, id: String| {
        spawn_local(async move {
            match api::post("/rule/restore", &json!({"path": path, "id": id})).await {
                Ok(_) => { ok_toast(t("edit.restored")); trash.refresh(); }
                Err(e) => err_toast(e),
            }
        })
    };
    view! {
        <div class="page">
            {move || state_view(&health)}
            {move || health.ok().map(|h| {
                let es_ok = h["es"]["ok"] == Value::Bool(true);
                let (h2, h3) = (h.clone(), h.clone());
                view! {
                    <div class="grid grid-3">
                        <Card title=Signal::derive(|| t("health.daemon").to_string()) sub=Signal::derive(|| t("health.daemon_sub").to_string())>
                            <div class="hstack gap-2"><Dot variant="success".to_string() pulsing=true/><span class="h3">{format!("elastalert3 {}", s(&h, "version"))}</span></div>
                            <dl class="kv supporting">
                                <dt>{t("health.uptime")}</dt><dd>{dur(f(&h, "uptime"))}</dd>
                                <dt>{t("health.started")}</dt><dd>{when(&s(&h, "started"))}</dd>
                                <dt>"config"</dt><dd class="mono">{s(&h, "config")}</dd>
                                <dt>"run_every"</dt><dd>{dur(f(&h, "run_every"))}</dd>
                                <dt>"rules_folder"</dt><dd class="mono">{arr(&h, "rules_folders").iter().filter_map(|x| x.as_str()).collect::<Vec<_>>().join(", ")}</dd>
                                <dt>{t("health.mode")}</dt><dd class="hstack gap-1 wrap">
                                    {(h["pinned"] == Value::Bool(true)).then(|| view! { <Badge label="--pin_rules".to_string() variant="info".to_string()/> })}
                                    {(h["daemon"] != Value::Bool(true)).then(|| view! { <Badge label=t("health.no_daemon").to_string() variant="error".to_string()/> })}
                                    {(h["daemon"] == Value::Bool(true) && h["pinned"] != Value::Bool(true)).then(|| view! { <Badge label=t("health.normal").to_string() variant="success".to_string()/> })}
                                </dd>
                            </dl>
                        </Card>
                        <Card title=Signal::derive(|| t("health.cluster").to_string()) sub=Signal::derive(|| t("health.cluster_sub").to_string())>
                            <div class="hstack gap-2"><Dot variant=if es_ok { "success".to_string() } else { "error".to_string() } pulsing=!es_ok/><span class="h3">{if es_ok { s(&h2["es"], "name") } else { t("health.unreachable").to_string() }}</span></div>
                            <dl class="kv supporting">
                                <dt>"version"</dt><dd>{format!("{} {}", s(&h2["es"], "distribution"), s(&h2["es"], "version"))}</dd>
                                <dt>"writeback_index"</dt><dd class="hstack gap-2"><span class="mono">{s(&h2, "writeback_index")}</span>{if h2["writeback_ok"] == Value::Bool(true) { view! { <Badge label="OK".to_string() variant="success".to_string()/> }.into_any() } else { view! { <Badge label=t("health.missing").to_string() variant="error".to_string()/> }.into_any() }}</dd>
                            </dl>
                            {h2["es"]["error"].as_str().map(|e| view! { <crate::ui::Banner variant="error" text=e.to_string()/> })}
                        </Card>
                        <Card title=Signal::derive(|| t("dash.rules").to_string()) sub=Signal::derive(|| t("health.rules_sub").to_string())>
                            <div class="grid grid-2" style="grid-template-columns: 1fr 1fr">
                                {[("running", "state.running", "success"), ("disabled", "state.disabled", ""), ("invalid", "state.invalid", "error"), ("parked", "state.parked", "warning")].into_iter().map(|(k, l, v)| view! {
                                    <div class="vstack"><span class="hstack gap-2 supporting secondary"><Dot variant=v.to_string()/>{t(l)}</span><span class="h2 num">{num(f(&h3["rules"], k))}</span></div>
                                }).collect_view()}
                            </div>
                            {move || {
                                let bad: Vec<Value> = rules.ok().map(|v| arr(&v, "rules")).unwrap_or_default().into_iter().filter(|r| r["state"] == "invalid" || r["state"] == "parked" || !r["error"].is_null()).collect();
                                (!bad.is_empty()).then(|| view! {
                                    <div class="vstack gap-2">
                                        {bad.into_iter().map(|r| view! {
                                            <a class="vstack" href=format!("/rules/edit?path={}", enc(&s(&r, "path")))>
                                                <span class="label t-error">{s(&r, "name")}</span>
                                                <span class="supporting secondary" style="overflow-wrap: anywhere">{r["load_error"].as_str().or(r["error"].as_str()).unwrap_or("").chars().take(200).collect::<String>()}</span>
                                            </a>
                                        }).collect_view()}
                                    </div>
                                })
                            }}
                        </Card>
                    </div>
                }
            })}
            <Card title=Signal::derive(|| t("health.requests").to_string()) sub=Signal::derive(|| t("health.requests_sub").to_string())>
                {move || {
                    let m = metrics.ok().unwrap_or(Value::Null);
                    let le: Vec<f64> = m["le"].as_array().map(|a| a.iter().filter_map(Value::as_f64).collect()).unwrap_or_default();
                    let kinds: Vec<(String, Value)> = m["es"].as_object().map(|o| o.iter().map(|(k, v)| (k.clone(), v.clone())).collect()).unwrap_or_default();
                    // The bucket under which half the requests fall.
                    let median = |v: &Value| {
                        let b: Vec<f64> = v["buckets"].as_array().map(|b| b.iter().filter_map(Value::as_f64).collect()).unwrap_or_default();
                        let total: f64 = b.iter().sum();
                        let mut acc = 0.0;
                        for (i, x) in b.iter().enumerate() {
                            acc += x;
                            if acc >= total / 2.0 && total > 0.0 { return le.get(i).map(|l| dur(*l)).unwrap_or_else(|| "> 30 s".into()); }
                        }
                        "—".into()
                    };
                    view! {
                        <div class="table-wrap"><table class="table">
                            <thead><tr><th>{t("health.kind")}</th><th>{t("health.count")}</th><th>{t("health.avg")}</th><th>"p50"</th><th>{t("dash.errors")}</th></tr></thead>
                            <tbody>{kinds.iter().map(|(k, v)| view! {
                                <tr><td class="mono">{k.clone()}</td><td class="num">{num(f(v, "count"))}</td><td class="num">{dur(f(v, "sum") / f(v, "count").max(1.0))}</td><td class="num">{median(v)}</td>
                                <td>{if f(v, "errors") > 0.0 { view! { <Badge label=num(f(v, "errors")) variant="error".to_string()/> }.into_any() } else { view! { <span class="secondary">"0"</span> }.into_any() }}</td></tr>
                            }).collect_view()}</tbody>
                        </table></div>
                        <span class="supporting secondary">{format!("{}: {}", t("health.errors_total"), num(f(&m, "errors_total")))}</span>
                    }
                }}
            </Card>
            <section class="card">
                <div class="card-head wrap gap-2">
                    <div class="vstack fill"><h2 class="h4">{move || t("health.errors")}</h2><span class="supporting secondary">{move || t("health.errors_sub")}</span></div>
                    <div class="input-icon" style="width: calc(var(--spacing-12) * 6)"><Icon name="search" size=16/>
                        <input class="input" type="search" placeholder=move || t("health.search") on:change=move |e| { q.set(event_target_value(&e)); page.set(0); }/></div>
                    <button class="btn ghost icon" title=move || t("refresh") on:click=move |_| errors.refresh()><Icon name="refresh"/></button>
                </div>
                {move || state_view(&errors)}
                {move || errors.ok().map(|v| {
                    let list = arr(&v, "errors");
                    let total = v["total"].as_u64().unwrap_or(0);
                    if list.is_empty() {
                        return view! { <Empty icon="check" title=Signal::derive(|| t("health.no_errors").to_string())/> }.into_any();
                    }
                    view! {
                        <div class="vstack">
                            {list.into_iter().map(|e| {
                                let tb = arr(&e, "traceback");
                                view! {
                                    <details class="list-item" style="display: block">
                                        <summary class="hstack gap-3" style="cursor: pointer">
                                            <Dot variant="error".to_string()/>
                                            <span class="fill truncate">{s(&e, "message")}</span>
                                            <span class="supporting secondary" title=when(&s(&e, "@timestamp"))>{ago(&s(&e, "@timestamp"))}</span>
                                        </summary>
                                        <pre class="code-block mt-2">{format!("{}\n\n{}{}", s(&e, "message"), if e["data"].is_null() { String::new() } else { format!("data: {}\n", e["data"]) }, tb.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>().join("\n"))}</pre>
                                    </details>
                                }
                            }).collect_view()}
                            <div class="hstack between pad-4">
                                <span class="supporting secondary">{format!("{} {}", num(total as f64), t("health.errors").to_lowercase())}</span>
                                <div class="hstack gap-2">
                                    <button class="btn outline sm" disabled=move || page.get() == 0 on:click=move |_| page.update(|p| *p -= 1)>{t("prev")}</button>
                                    <button class="btn outline sm" disabled=move || (page.get() + 1) * 25 >= total on:click=move |_| page.update(|p| *p += 1)>{t("next")}</button>
                                </div>
                            </div>
                        </div>
                    }.into_any()
                })}
            </section>
            <Card title=Signal::derive(|| t("health.trash").to_string()) sub=Signal::derive(|| t("health.trash_sub").to_string())>
                {move || trash.ok().map(|v| {
                    let list = arr(&v, "deleted");
                    if list.is_empty() {
                        return view! { <div class="supporting secondary">{t("health.trash_empty")}</div> }.into_any();
                    }
                    list.into_iter().map(|d| {
                        let (p, id) = (s(&d, "path"), s(&d, "id"));
                        let p2 = p.clone();
                        view! {
                            <div class="hstack gap-2"><Icon name="trash" size=16/><span class="fill mono truncate">{p}</span><span class="supporting secondary">{ago(&s(&d, "time"))}</span>
                            <button class="btn outline sm admin-only" on:click=move |_| restore(p2.clone(), id.clone())><Icon name="history" size=14/>{t("edit.restore")}</button></div>
                        }
                    }).collect_view().into_any()
                })}
            </Card>
        </div>
    }
}
