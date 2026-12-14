//! ATT&CK coverage: the Enterprise matrix with the rules that detect each technique, coverage per tactic, and an
//! ATT&CK Navigator layer to download.

use crate::api::{enc, load};
use crate::i18n::t;
use crate::pages::dashboard::Card;
use crate::ui::{Badge, Dot, Icon, arr, download, num, s, state_view};
use leptos::prelude::*;
use serde_json::{Value, json};

/// Drops the disabled rules of a tactic's techniques and recounts the techniques still covered.
fn enabled_only(tactic: &mut Value) {
    let Some(techniques) = tactic["techniques"].as_array_mut() else { return };
    let mut covered = 0;
    for te in techniques {
        if let Some(rules) = te["rules"].as_array_mut() {
            rules.retain(|r| r["enabled"] == Value::Bool(true));
            covered += usize::from(!rules.is_empty());
        }
    }
    tactic["covered"] = json!(covered);
}

#[component]
pub fn Attack() -> impl IntoView {
    let data = load(|| Some("/mitre".into()));
    let covered_only = RwSignal::new(false);
    let q = RwSignal::new(String::new());
    let picked: RwSignal<Option<Value>> = RwSignal::new(None);
    // The coverage is that of the enabled rules, unless the disabled ones are asked for.
    let all_rules = RwSignal::new(false);
    let tactics = move || {
        let mut tactics = data.ok().map(|v| arr(&v, "tactics")).unwrap_or_default();
        if !all_rules.get() {
            tactics.iter_mut().for_each(enabled_only);
        }
        tactics
    };
    let rule_count = move || {
        tactics()
            .iter()
            .flat_map(|ta| arr(ta, "techniques"))
            .flat_map(|te| arr(&te, "rules"))
            .map(|r| (s(&r, "path"), s(&r, "name")))
            .collect::<std::collections::BTreeSet<_>>()
            .len()
    };
    let totals = move || {
        let mut seen_all = std::collections::BTreeSet::new();
        let mut seen_cov = std::collections::BTreeSet::new();
        for ta in tactics() {
            for te in arr(&ta, "techniques") {
                seen_all.insert(s(&te, "id"));
                if !arr(&te, "rules").is_empty() {
                    seen_cov.insert(s(&te, "id"));
                }
            }
        }
        (seen_cov.len(), seen_all.len())
    };
    let layer = move |_| {
        let mut techniques = vec![];
        for ta in tactics() {
            for te in arr(&ta, "techniques") {
                let rules = arr(&te, "rules");
                if rules.is_empty() {
                    continue;
                }
                techniques.push(json!({"techniqueID": s(&te, "id"), "tactic": s(&ta, "id"), "score": rules.len(), "comment": rules.iter().map(|r| s(r, "name")).collect::<Vec<_>>().join(", ")}));
            }
        }
        let max = techniques.iter().filter_map(|x| x["score"].as_u64()).max().unwrap_or(1);
        let l = json!({
            "name": "elastalert3", "domain": "enterprise-attack",
            "versions": {"attack": data.ok().map(|v| s(&v, "version").split('.').next().unwrap_or("").to_string()).unwrap_or_default(), "navigator": "5.3.2", "layer": "4.5"},
            "techniques": techniques, "gradient": {"colors": ["#ffffff", "#3182bd"], "minValue": 0, "maxValue": max},
            "layout": {"layout": "side", "showID": true}, "sorting": 3,
        });
        download("elastalert3-attack-layer.json", "application/json", &serde_json::to_string_pretty(&l).unwrap_or_default());
    };
    view! {
        <div class="page" style="max-width: none">
            {move || state_view(&data)}
            <div class="grid grid-4">
                <div class="card tile">
                    <div class="tile-top"><span class="tile-icon is-blue"><Icon name="target" size=16/></span><span class="label">{move || t("attack.coverage")}</span></div>
                    <div class="display">{move || { let (c, a) = totals(); if a == 0 { "—".into() } else { format!("{:.0} %", c as f64 * 100.0 / a as f64) } }}</div>
                    <div class="supporting secondary">{move || { let (c, a) = totals(); format!("{c} / {a} {}", t("attack.techniques")) }}</div>
                </div>
                <div class="card tile">
                    <div class="tile-top"><span class="tile-icon is-purple"><Icon name="rules" size=16/></span><span class="label">{move || t("attack.rules")}</span></div>
                    <div class="display">{move || data.ok().map(|_| num(rule_count() as f64)).unwrap_or_default()}</div>
                    <div class="supporting secondary">{move || format!("ATT&CK v{}", data.ok().map(|v| s(&v, "version")).unwrap_or_default())}</div>
                </div>
                <div class="card tile span-2">
                    <div class="tile-top"><span class="label fill">{move || t("attack.per_tactic")}</span></div>
                    <div class="grid" style="grid-template-columns: repeat(7, minmax(0, 1fr)); gap: var(--spacing-2)">
                        {move || tactics().into_iter().map(|ta| {
                            let (c, n) = (ta["covered"].as_f64().unwrap_or(0.0), ta["total"].as_f64().unwrap_or(1.0).max(1.0));
                            view! { <div class="vstack gap-1" title=s(&ta, "name")><span class="supporting secondary truncate">{s(&ta, "name")}</span><div class="progress"><span style=format!("width: {:.0}%", c * 100.0 / n)></span></div></div> }
                        }).collect_view()}
                    </div>
                </div>
            </div>
            <div class="hstack gap-3 wrap">
                <div class="input-icon" style="width: calc(var(--spacing-12) * 7)"><Icon name="search" size=16/>
                    <input class="input" type="search" placeholder=move || t("attack.search") on:input=move |e| q.set(event_target_value(&e))/></div>
                <label class="checkbox"><input type="checkbox" on:change=move |e| covered_only.set(event_target_checked(&e))/>{move || t("attack.covered_only")}</label>
                <label class="checkbox"><input type="checkbox" on:change=move |e| { all_rules.set(event_target_checked(&e)); picked.set(None); }/>{move || t("attack.include_disabled")}</label>
                <span class="fill"></span>
                <span class="hstack gap-2 supporting secondary">{move || t("attack.legend")}
                    <span class="matrix-cell">"0"</span><span class="matrix-cell c1">"1"</span><span class="matrix-cell c2">"2"</span><span class="matrix-cell c3">"3–4"</span><span class="matrix-cell c4">"5+"</span></span>
                <button class="btn outline" on:click=layer><Icon name="download" size=16/>{move || t("attack.layer")}</button>
            </div>
            <div class="matrix">
                {move || {
                    let ql = q.get().to_lowercase();
                    tactics().into_iter().map(|ta| {
                        let techs: Vec<Value> = arr(&ta, "techniques").into_iter()
                            .filter(|te| !covered_only.get() || !arr(te, "rules").is_empty())
                            .filter(|te| ql.is_empty() || s(te, "id").to_lowercase().contains(&ql) || s(te, "name").to_lowercase().contains(&ql))
                            .collect();
                        let tid = s(&ta, "id");
                        view! {
                            <div class="matrix-col">
                                <div class="matrix-head"><div class="label truncate" title=s(&ta, "name")>{s(&ta, "name")}</div><div class="supporting secondary">{format!("{} / {}", ta["covered"], ta["total"])}</div></div>
                                {techs.into_iter().map(|te| {
                                    let n = arr(&te, "rules").len();
                                    let level = match n { 0 => "", 1 => "c1", 2 => "c2", 3 | 4 => "c3", _ => "c4" };
                                    let id = s(&te, "id");
                                    let (id2, tid2) = (id.clone(), tid.clone());
                                    let mut te2 = te.clone();
                                    te2["tactic"] = json!(tid.clone());
                                    view! {
                                        <button class=format!("matrix-cell {level}") style="text-align: start" title=format!("{} — {} {}", s(&te, "name"), n, t("attack.rules").to_lowercase())
                                            class:is-selected=move || picked.get().is_some_and(|p| p["id"] == id2.as_str() && p["tactic"] == tid2.as_str())
                                            on:click=move |_| { if n > 0 { picked.set(Some(te2.clone())) } }>
                                            <span class="mono">{id}</span>" "{s(&te, "name")}
                                        </button>
                                    }
                                }).collect_view()}
                            </div>
                        }
                    }).collect_view()
                }}
            </div>
            {move || picked.get().map(|te| view! {
                <Card title=format!("{} {}", s(&te, "id"), s(&te, "name")) sub=s(&te, "tactic")>
                    <a class="link supporting" href=format!("https://attack.mitre.org/techniques/{}/", s(&te, "id")) target="_blank" rel="noopener">"attack.mitre.org"</a>
                    {arr(&te, "rules").into_iter().map(|r| view! {
                        <a class="hstack gap-2" href=format!("/rules/edit?path={}", enc(&s(&r, "path")))>
                            <Dot variant=if r["enabled"] == Value::Bool(true) { "success".to_string() } else { String::new() }/>
                            <span class="label fill">{s(&r, "name")}</span>
                            <span class="token mono">{s(&r, "id")}</span>
                            {(r["enabled"] != Value::Bool(true)).then(|| view! { <Badge label=t("state.disabled").to_string()/> })}
                        </a>
                    }).collect_view()}
                </Card>
            })}
        </div>
    }
}
