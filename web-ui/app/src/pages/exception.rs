//! "Exception with AI": the LLM reads an alert and its rule, proposes an `exceptions` entry for the rule, and changes it
//! as the analyst asks; the entry is then added to the rule file by the daemon (`POST /rule/exception`).

use crate::api::{self, enc, load};
use crate::editor::Editor;
use crate::i18n::t;
use crate::pages::alert_view::{flat_fields, key_fields};
use crate::pages::rule_edit::sleep;
use crate::ui::{Banner, Icon, Spinner, arr, err_toast, f, num, ok_toast, s, state_view};
use leptos::prelude::*;
use leptos::task::spawn_local;
use leptos_router::hooks::{use_navigate, use_query_map};
use serde_json::{Value, json};

#[component]
pub fn ExceptionPage() -> impl IntoView {
    let q = use_query_map();
    let id = Memo::new(move |_| q.get().get("id").unwrap_or_default());
    let detail = load(move || Some(id.get()).filter(|i| !i.is_empty()).map(|i| format!("/alert?id={}", enc(&i))));
    let rules = load(|| Some("/rules".into()));
    let navigate = use_navigate();
    let entry = RwSignal::new(String::new());
    let prompt = RwSignal::new(String::new());
    let busy = RwSignal::new(false);
    let saved = RwSignal::new(false);
    let progress: RwSignal<Option<Value>> = RwSignal::new(None);
    let started = RwSignal::new(false);
    let alive = RwSignal::new(true);
    on_cleanup(move || alive.set(false));
    let rule_path = move || {
        let name = detail.ok().map(|d| s(&d["alert"], "rule_name"))?;
        rules.ok().and_then(|v| arr(&v, "rules").into_iter().find(|r| r["name"] == name.as_str()).map(|r| s(&r, "path")))
    };
    // First proposal (no instruction), then each instruction changes the entry in the editor.
    let run = move || {
        if busy.get_untracked() {
            return;
        }
        busy.set(true);
        saved.set(false);
        progress.set(None);
        let lang = if crate::i18n::lang().get_untracked() == crate::i18n::Lang::Fr { "fr" } else { "en" };
        let current = Some(entry.get_untracked()).filter(|c| !c.trim().is_empty());
        let body = json!({"description": prompt.get_untracked(), "alert": id.get_untracked(), "current": current, "lang": lang});
        spawn_local(async move {
            let job = match api::post("/rule/generate", &body).await {
                Ok(v) => s(&v, "id"),
                Err(e) => {
                    progress.set(Some(json!({"error": e})));
                    busy.set(false);
                    return;
                }
            };
            let mut misses = 0;
            loop {
                sleep(1500).await;
                if alive.try_get_untracked() != Some(true) {
                    return;
                }
                match api::get(&format!("/rule/generate?id={}", enc(&job))).await {
                    Ok(v) => {
                        misses = 0;
                        let done = v["done"] == Value::Bool(true);
                        progress.set(Some(v.clone()));
                        if !done {
                            continue;
                        }
                        if let Some(text) = v["content"].as_str() {
                            entry.set(text.to_string());
                            if v["error"].is_null() {
                                prompt.set(String::new());
                            }
                        }
                        break;
                    }
                    Err(e) => {
                        misses += 1;
                        if misses >= 3 {
                            progress.set(Some(json!({"error": e})));
                            break;
                        }
                    }
                }
            }
            busy.set(false);
        });
    };
    Effect::new(move |_| {
        if detail.ok().is_some() && !started.get_untracked() {
            started.set(true);
            run();
        }
    });
    let save = move |_| {
        let Some(path) = rule_path() else { return };
        spawn_local(async move {
            match api::post("/rule/exception", &json!({"path": path, "exception": entry.get_untracked()})).await {
                Ok(_) => {
                    saved.set(true);
                    ok_toast(t("exc.saved"));
                }
                Err(e) => err_toast(e),
            }
        });
    };
    let back = {
        let navigate = navigate.clone();
        move |_| navigate(&format!("/alerts/view?id={}", enc(&id.get_untracked())), Default::default())
    };
    let open_rule = move |_| {
        if let Some(p) = rule_path() {
            navigate(&format!("/rules/edit?path={}", enc(&p)), Default::default());
        }
    };
    view! {
        <div class="page">
            {move || state_view(&detail)}
            {move || detail.ok().map(|d| {
                let a = d["alert"].clone();
                let subj = { let x = s(&a, "alert_subject"); if x.is_empty() { s(&a, "rule_name") } else { x } };
                let keys = key_fields(&flat_fields(&a["match_body"]));
                view! {
                    <div class="card card-pad vstack gap-2">
                        <span class="label">{t("exc.context")}</span>
                        <span class="supporting secondary">{s(&a, "rule_name")}</span>
                        <div class="h4">{subj}</div>
                        <table class="table fields-table"><tbody>
                            {keys.into_iter().take(8).map(|(k, v)| view! { <tr><td class="mono secondary field-key">{k}</td><td class="mono field-val">{v}</td></tr> }).collect_view()}
                        </tbody></table>
                    </div>
                }
            })}
            <div class="card card-pad vstack gap-3">
                <div class="hstack gap-2 wrap">
                    <h2 class="h4 fill">{move || t("exc.proposal")}</h2>
                    {move || busy.get().then(|| view! { <Spinner/> })}
                </div>
                <Editor value=entry label="exceptions".to_string() min_lines=10/>
                <Banner variant="warning" text=Signal::derive(|| t("exc.warn").to_string())/>
                {move || saved.get().then(|| view! { <Banner variant="success" text=Signal::derive(|| t("exc.saved").to_string())/> })}
                <div class="hstack gap-2 wrap">
                    <button class="btn primary admin-only" disabled=move || busy.get() || saved.get() || entry.get().trim().is_empty() || rule_path().is_none() on:click=save><Icon name="check" size=16/>{move || t("exc.add")}</button>
                    <button class="btn outline" on:click=open_rule disabled=move || rule_path().is_none()><Icon name="edit" size=16/>{move || t("alerts.open_rule")}</button>
                    <button class="btn ghost" on:click=back><Icon name="chevron-left" size=16/>{move || t("exc.back")}</button>
                </div>
            </div>
            <div class="card card-pad vstack gap-3">
                <span class="label">{move || t("exc.refine")}</span>
                <textarea class="textarea" rows="3" placeholder=move || t("exc.prompt") prop:value=move || prompt.get()
                    on:input=move |e| prompt.set(event_target_value(&e))
                    on:keydown=move |e: leptos::ev::KeyboardEvent| if e.key() == "Enter" && (e.ctrl_key() || e.meta_key()) { e.prevent_default(); if !prompt.get_untracked().trim().is_empty() { run() } }></textarea>
                <div class="hstack gap-2 wrap">
                    <button class="btn primary" disabled=move || busy.get() || prompt.get().trim().is_empty() on:click=move |_| run()>
                        {move || if busy.get() { view! { <Spinner/> }.into_any() } else { view! { <Icon name="sparkles" size=16/> }.into_any() }}
                        {move || t("exc.refine")}
                    </button>
                    <span class="supporting secondary fill">{move || if busy.get() { t("exc.running") } else { t("exc.hint") }}</span>
                    {move || progress.get().filter(|p| f(p, "tokens_in") > 0.0).map(|p| view! { <span class="supporting secondary num">{format!("{} / {} tokens", num(f(&p, "tokens_in")), num(f(&p, "tokens_out")))}</span> })}
                </div>
                {move || progress.get().map(|p| {
                    let steps = arr(&p, "steps");
                    let n = steps.len();
                    view! {
                        {p["explanation"].as_str().map(|e| view! { <Banner variant="info" text=e.to_string()/> })}
                        {p["error"].as_str().map(|e| view! { <Banner variant="error" text=e.to_string()/> })}
                        {(!steps.is_empty()).then(|| view! {
                            <details class="supporting secondary">
                                <summary style="cursor: pointer">{format!("{} ({n})", t("ai.steps"))}</summary>
                                <ol class="vstack gap-1 mono" style="margin: var(--spacing-2) 0 0; padding-left: var(--spacing-5)">
                                    {steps.into_iter().map(|x| view! { <li class="truncate">{x.as_str().unwrap_or_default().to_string()}</li> }).collect_view()}
                                </ol>
                            </details>
                        })}
                    }
                })}
            </div>
        </div>
    }
}
