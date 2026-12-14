//! Triage of alerts and the dialog that opens a case or adds alerts to one, shared by the alert list, the alert
//! drawer and the case page.

use crate::api::{self, load};
use crate::i18n::t;
use crate::ui::{Dialog, Icon, arr, err_toast, ok_toast, s};
use leptos::prelude::*;
use leptos::task::spawn_local;
use leptos_router::hooks::use_navigate;
use serde_json::{Value, json};

/// Triage statuses an analyst can give, in menu order (`new` removes the triage).
pub const TRIAGE: [&str; 5] = ["new", "acknowledged", "true_positive", "false_positive", "benign_true_positive"];

pub fn triage_label(v: &str) -> String {
    t(&format!("triage.{}", if v.is_empty() { "new" } else { v })).to_string()
}

pub fn triage_variant(v: &str) -> &'static str {
    match v {
        "true_positive" => "error",
        "false_positive" => "success",
        "benign_true_positive" => "teal",
        "acknowledged" => "info",
        _ => "neutral",
    }
}

pub fn triage_icon(v: &str) -> &'static str {
    match v {
        "true_positive" => "alert",
        "false_positive" => "check",
        "benign_true_positive" => "shield",
        "acknowledged" => "eye",
        _ => "refresh",
    }
}

/// The triage status of an alert doc (`new` when none).
pub fn alert_triage(a: &Value) -> String {
    a["triage"]["status"].as_str().unwrap_or("new").to_string()
}

pub const SEVERITY: [&str; 4] = ["low", "medium", "high", "critical"];

pub fn severity_variant(v: &str) -> &'static str {
    match v {
        "critical" => "error",
        "high" => "orange",
        "medium" => "warning",
        "low" => "info",
        _ => "neutral",
    }
}

pub const CASE_STATUS: [&str; 3] = ["open", "in_progress", "closed"];

pub fn case_status_variant(v: &str) -> &'static str {
    match v {
        "open" => "info",
        "in_progress" => "warning",
        "closed" => "neutral",
        _ => "neutral",
    }
}

/// Sets the triage of `ids`, then runs `done`.
pub fn set_triage(ids: Vec<String>, status: &'static str, done: Callback<()>) {
    if ids.is_empty() {
        return;
    }
    spawn_local(async move {
        let n = ids.len();
        match api::post("/alerts/triage", &json!({"ids": ids, "status": status})).await {
            Ok(_) => {
                ok_toast(format!("{} — {n} {}", triage_label(status), t("triage.alerts_n")));
                done.run(());
                crate::refresh_todo();
            }
            Err(e) => err_toast(e),
        }
    });
}

/// The triage buttons for `ids`: one per status.
#[component]
pub fn TriageButtons(#[prop(into)] ids: Signal<Vec<String>>, done: Callback<()>, #[prop(optional)] current: Option<Signal<String>>) -> impl IntoView {
    view! {
        <div class="hstack gap-1 wrap admin-only">
            {TRIAGE.into_iter().map(|st| {
                let pressed = move || current.map(|c| c.get() == st).unwrap_or(false);
                view! {
                    <button class=move || format!("btn sm {}", if pressed() { "primary" } else { "outline" }) title=move || triage_label(st)
                        on:click=move |_| set_triage(ids.get_untracked(), st, done)>
                        <Icon name=triage_icon(st) size=14/>{move || triage_label(st)}
                    </button>
                }
            }).collect_view()}
        </div>
    }
}

/// Opens a new case with `ids`, or adds them to an open case. `done` runs after; a new case is opened.
#[component]
pub fn CaseDialog(open: RwSignal<bool>, #[prop(into)] ids: Signal<Vec<String>>, #[prop(into)] suggested: Signal<String>, done: Callback<()>) -> impl IntoView {
    let mode = RwSignal::new("new".to_string());
    let title = RwSignal::new(String::new());
    let description = RwSignal::new(String::new());
    let severity = RwSignal::new("medium".to_string());
    let target = RwSignal::new(String::new());
    let busy = RwSignal::new(false);
    let cases = load(move || open.get().then(|| "/cases?status=open,in_progress&size=200".to_string()));
    let navigate = use_navigate();
    Effect::new(move |_| {
        if open.get() {
            if ids.get_untracked().is_empty() {
                mode.set("new".into());
            }
            title.set(suggested.get_untracked());
            description.set(String::new());
            busy.set(false);
        }
    });
    let submit = move || {
        let ids = ids.get_untracked();
        let navigate = navigate.clone();
        busy.set(true);
        spawn_local(async move {
            let r = if mode.get_untracked() == "new" {
                api::post("/cases", &json!({"title": title.get_untracked(), "description": description.get_untracked(), "severity": severity.get_untracked(), "alert_ids": ids})).await
            } else {
                api::post("/case/alerts", &json!({"id": target.get_untracked(), "add": ids})).await
            };
            busy.set(false);
            match r {
                Ok(v) => {
                    let c = &v["case"];
                    ok_toast(format!("{} #{} — {}", t("case.saved"), c["number"], s(c, "title")));
                    open.set(false);
                    done.run(());
                    navigate(&format!("/cases/view?id={}", api::enc(&s(c, "_id"))), Default::default());
                }
                Err(e) => err_toast(e),
            }
        });
    };
    let submit = StoredValue::new(submit);
    view! {
        <Dialog title=Signal::derive(move || if ids.get().is_empty() { t("case.new").to_string() } else { format!("{} · {} {}", t("case.for_alerts"), ids.get().len(), t("triage.alerts_n")) }) open=open
            footer=move || view! {
                <button class="btn ghost" on:click=move |_| open.set(false)>{t("cancel")}</button>
                <button class="btn primary" disabled=move || busy.get() || (mode.get() == "new" && title.get().trim().is_empty()) || (mode.get() == "add" && target.get().is_empty())
                    on:click=move |_| submit.with_value(|f| f())>
                    <Icon name="folder" size=16/>{move || if mode.get() == "new" { t("case.create") } else { t("case.add") }}
                </button>
            }>
            <Show when=move || !ids.get().is_empty()>
                <crate::ui::Segmented options=vec![("new", "case.mode_new"), ("add", "case.mode_add")] value=mode/>
            </Show>
            <Show when=move || mode.get() == "new" fallback=move || view! {
                <label class="field">
                    <span class="label">{move || t("case.pick")}</span>
                    <select class="select" prop:value=move || target.get() on:change=move |e| target.set(event_target_value(&e))>
                        <option value="">"—"</option>
                        {move || cases.ok().map(|v| arr(&v, "cases").into_iter().map(|c| {
                            let id = s(&c, "_id");
                            view! { <option value=id>{format!("#{} · {} ({} {})", c["number"], s(&c, "title"), c["alert_count"], t("triage.alerts_n"))}</option> }
                        }).collect_view())}
                    </select>
                    {move || cases.ok().filter(|v| arr(v, "cases").is_empty()).map(|_| view! { <span class="hint">{t("case.none_open")}</span> })}
                </label>
            }>
                <label class="field">
                    <span class="label">{move || t("case.title")}</span>
                    <input class="input" prop:value=move || title.get() on:input=move |e| title.set(event_target_value(&e))/>
                </label>
                <label class="field">
                    <span class="label">{move || t("case.severity")}</span>
                    <select class="select" prop:value=move || severity.get() on:change=move |e| severity.set(event_target_value(&e))>
                        {SEVERITY.into_iter().map(|v| view! { <option value=v selected=move || severity.get() == v>{move || t(&format!("sev.{v}"))}</option> }).collect_view()}
                    </select>
                </label>
                <label class="field">
                    <span class="label">{move || t("case.description")}</span>
                    <textarea class="textarea" rows="4" prop:value=move || description.get() on:input=move |e| description.set(event_target_value(&e))></textarea>
                </label>
            </Show>
        </Dialog>
    }
}
