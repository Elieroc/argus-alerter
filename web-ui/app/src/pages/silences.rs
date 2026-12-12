//! Silences: what is silenced and until when, lift a silence, silence a rule or one query_key value.

use crate::api::{self, load};
use crate::i18n::t;
use crate::ui::{Badge, Dialog, Empty, Icon, ago, arr, err_toast, ok_toast, s, state_view, when};
use leptos::prelude::*;
use leptos::task::spawn_local;
use serde_json::{Value, json};

#[component]
pub fn SilenceDialog(open: RwSignal<bool>, path: RwSignal<String>, qk: RwSignal<String>, on_done: impl Fn() + Clone + Send + Sync + 'static) -> impl IntoView {
    let minutes = RwSignal::new("60".to_string());
    let rules = load(move || open.get().then(|| "/rules".to_string()));
    let busy = RwSignal::new(false);
    let on_done = StoredValue::new(on_done);
    let submit = move || {
        let m: f64 = minutes.get_untracked().parse().unwrap_or(0.0);
        if path.get_untracked().is_empty() || m <= 0.0 {
            return;
        }
        busy.set(true);
        spawn_local(async move {
            let body = json!({"path": path.get_untracked(), "query_key_value": qk.get_untracked(), "minutes": m});
            match api::post("/silences", &body).await {
                Ok(v) => {
                    ok_toast(format!("{} {} — {}", t("silence.done"), s(&v, "key"), when(&s(&v, "until"))));
                    open.set(false);
                    on_done.with_value(|f| f());
                }
                Err(e) => err_toast(e),
            }
            busy.set(false);
        });
    };
    let presets = [("15", "15 min"), ("60", "1 h"), ("240", "4 h"), ("1440", "24 h"), ("10080", "7 j / 7 d")];
    view! {
        <Dialog title=Signal::derive(|| t("silence.new").to_string()) open=open
            footer=move || view! {
                <button class="btn ghost" on:click=move |_| open.set(false)>{t("cancel")}</button>
                <button class="btn primary" disabled=move || busy.get() || path.get().is_empty() on:click=move |_| submit()><Icon name="bell-off" size=16/>{t("silence.submit")}</button>
            }>
            <label class="field">
                <span class="label">{move || t("alerts.rule")}</span>
                <select class="select" prop:value=move || path.get() on:change=move |e| path.set(event_target_value(&e))>
                    <option value="">{move || t("silence.pick_rule")}</option>
                    {move || rules.ok().map(|v| arr(&v, "rules").into_iter().map(|r| {
                        let p = s(&r, "path");
                        view! { <option value=p.clone() selected=move || path.get() == p>{s(&r, "name")}</option> }
                    }).collect_view())}
                </select>
            </label>
            <label class="field">
                <span class="label">{move || t("silence.qk")}</span>
                <input class="input" prop:value=move || qk.get() on:input=move |e| qk.set(event_target_value(&e)) placeholder=move || t("silence.qk_ph")/>
                <span class="hint">{move || t("silence.qk_hint")}</span>
            </label>
            <div class="field">
                <span class="label">{move || t("silence.duration")}</span>
                <div class="hstack gap-2 wrap">
                    {presets.into_iter().map(|(m, l)| view! {
                        <button class="btn sm" class:primary=move || minutes.get() == m on:click=move |_| minutes.set(m.into())>{l}</button>
                    }).collect_view()}
                    <input class="input" type="number" min="1" style="width: calc(var(--spacing-12) * 2)" prop:value=move || minutes.get() on:input=move |e| minutes.set(event_target_value(&e))/>
                    <span class="supporting secondary">"min"</span>
                </div>
            </div>
        </Dialog>
    }
}

#[component]
pub fn Silences() -> impl IntoView {
    let list = load(|| Some("/silences".into()));
    let open = RwSignal::new(false);
    let path = RwSignal::new(String::new());
    let qk = RwSignal::new(String::new());
    let show_all = RwSignal::new(false);
    let lift = move |key: String| {
        spawn_local(async move {
            match api::post("/silences/lift", &json!({"rule_name": key})).await {
                Ok(_) => {
                    ok_toast(t("silence.lifted"));
                    list.refresh();
                }
                Err(e) => err_toast(e),
            }
        })
    };
    let items = move || list.ok().map(|v| arr(&v, "silences")).unwrap_or_default().into_iter().filter(|x| show_all.get() || x["active"] == Value::Bool(true)).collect::<Vec<_>>();
    view! {
        <div class="page">
            <div class="hstack between wrap gap-3">
                <label class="checkbox"><input type="checkbox" prop:checked=move || show_all.get() on:change=move |e| show_all.set(event_target_checked(&e))/>{move || t("silence.show_expired")}</label>
                <div class="hstack gap-2">
                    <button class="btn ghost icon" title=move || t("refresh") on:click=move |_| list.refresh()><Icon name="refresh"/></button>
                    <button class="btn primary admin-only" on:click=move |_| { path.set(String::new()); qk.set(String::new()); open.set(true); }><Icon name="plus" size=16/>{move || t("silence.new")}</button>
                </div>
            </div>
            <div class="card">
                {move || state_view(&list)}
                {move || (list.ok().is_some() && items().is_empty()).then(|| view! {
                    <Empty icon="bell-off" title=Signal::derive(|| t("silence.none").to_string()) text=Signal::derive(|| t("silence.none_text").to_string())/>
                })}
                <Show when=move || !items().is_empty()>
                    <div class="table-wrap">
                        <table class="table">
                            <thead><tr>
                                <th>{move || t("silence.key")}</th>
                                <th>{move || t("silence.kind")}</th>
                                <th>{move || t("silence.until")}</th>
                                <th>{move || t("silence.since")}</th>
                                <th></th>
                            </tr></thead>
                            <tbody>
                                {move || items().into_iter().map(|x| {
                                    let key = s(&x, "rule_name");
                                    let active = x["active"] == Value::Bool(true);
                                    let manual = x["manual"] == Value::Bool(true);
                                    let k2 = key.clone();
                                    view! {
                                        <tr>
                                            <td class="label mono">{key}</td>
                                            <td>{if manual { view! { <Badge label=t("silence.manual").to_string() variant="info".to_string()/> }.into_any() } else { view! { <Badge label=format!("realert · exp {}", s(&x, "exponent")) variant="purple".to_string()/> }.into_any() }}</td>
                                            <td>{if active { view! { <span class="hstack gap-2"><Badge label=ago(&s(&x, "until")) variant="warning".to_string()/><span class="supporting secondary">{when(&s(&x, "until"))}</span></span> }.into_any() } else { view! { <span class="secondary">{t("silence.expired")}</span> }.into_any() }}</td>
                                            <td class="secondary">{ago(&s(&x, "@timestamp"))}</td>
                                            <td style="text-align: end">{active.then(|| view! { <button class="btn outline sm admin-only" on:click=move |_| lift(k2.clone())><Icon name="x" size=16/>{t("silence.lift")}</button> })}</td>
                                        </tr>
                                    }
                                }).collect_view()}
                            </tbody>
                        </table>
                    </div>
                </Show>
            </div>
        </div>
        <SilenceDialog open=open path=path qk=qk on_done=move || list.refresh()/>
    }
}
