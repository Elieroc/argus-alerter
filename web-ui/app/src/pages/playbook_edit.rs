//! Playbook editor (`/playbooks/edit?id=`, `/playbooks/new`), laid out like the rule editor: the YAML with live
//! validation, the unsaved diff and the version history, and below the playbook as it will be shown.

use crate::api::{self, enc};
use crate::editor::Editor;
use crate::i18n::t;
use crate::pages::dashboard::Card;
use crate::pages::playbook::Playbook;
use crate::pages::rule_edit::{Diff, HistoryPanel};
use crate::ui::{Badge, Banner, Dialog, Icon, Spinner, err_toast, ok_toast, s};
use leptos::prelude::*;
use leptos::task::spawn_local;
use leptos_router::hooks::{use_location, use_navigate, use_query_map};
use serde_json::{Value, json};

const TEMPLATE: &str = "id: ID
title: What happened
summary: What fired and what to decide.
mitre_attack: [T1078]
inputs:
  host.name: {description: 'host of the alert', required: true}
steps:
- id: read-event
  phase: qualify
  title: Read the event
  manual: \"Look at what {{host.name}} did around the alert.\"
  tool: search_logs
  args: {query: 'host.name:\"{{host.name}}\"', from: alert-30m, to: alert+1h, size: 50}
- id: close
  phase: close
  title: Record the verdict
  manual: \"Note what was found and why.\"
escalate_if:
- The activity is not explained.
close_if:
- {when: \"A ticket explains it\", verdict: benign_true_positive}
";

#[component]
pub fn PlaybookEdit() -> impl IntoView {
    let query = use_query_map();
    let is_new = use_location().pathname.get_untracked().ends_with("/new");
    let navigate = use_navigate();
    let id = RwSignal::new(if is_new { "my-playbook".to_string() } else { query.with_untracked(|q| q.get("id")).unwrap_or_default() });
    let pack = RwSignal::new("custom".to_string());
    let path = RwSignal::new(String::new());
    let content = RwSignal::new(if is_new { TEMPLATE.replace("id: ID", "id: my-playbook") } else { String::new() });
    let saved = RwSignal::new(String::new());
    let validation: RwSignal<Option<Value>> = RwSignal::new(None);
    let preview = RwSignal::new(Value::Null);
    let load_error = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let save_open = RwSignal::new(false);
    let delete_open = RwSignal::new(false);
    if !is_new {
        spawn_local(async move {
            match api::get(&format!("/playbook?id={}", enc(&id.get_untracked()))).await {
                Ok(v) => {
                    path.set(s(&v, "path"));
                    saved.set(s(&v, "content"));
                    content.set(s(&v, "content"));
                }
                Err(e) => load_error.set(Some(e)),
            }
        });
    }
    let body = move || {
        let mut b = json!({"id": id.get_untracked(), "content": content.get_untracked()});
        if is_new {
            b["pack"] = json!(pack.get_untracked());
        }
        b
    };
    Effect::new(move |_| {
        let key = (content.get(), id.get(), pack.get());
        if key.0.is_empty() {
            return;
        }
        set_timeout(
            move || {
                if (content.get_untracked(), id.get_untracked(), pack.get_untracked()) != key {
                    return;
                }
                spawn_local(async move {
                    let r = api::post("/playbook/validate", &body()).await.unwrap_or_else(|e| json!({"ok": false, "error": e}));
                    // The preview keeps the last valid text while the next one is being typed.
                    if r["ok"] == Value::Bool(true) {
                        preview.set(r["view"].clone());
                    }
                    validation.set(Some(r));
                });
            },
            std::time::Duration::from_millis(600),
        );
    });
    let valid = move || validation.get().is_some_and(|v| v["ok"] == Value::Bool(true));
    let dirty = move || content.get() != saved.get();
    let nav = navigate.clone();
    let save = move || {
        busy.set(true);
        let navigate = nav.clone();
        spawn_local(async move {
            let r = api::send(if is_new { "POST" } else { "PUT" }, "/playbook", &body()).await;
            match r {
                Ok(_) => {
                    ok_toast(t("pbs.saved"));
                    saved.set(content.get_untracked());
                    save_open.set(false);
                    if is_new {
                        navigate(&format!("/playbooks/edit?id={}", enc(&id.get_untracked())), Default::default());
                    }
                }
                Err(e) => err_toast(e),
            }
            busy.set(false);
        });
    };
    let nav = navigate.clone();
    let delete = move || {
        let navigate = nav.clone();
        spawn_local(async move {
            match api::send("DELETE", &format!("/playbook?id={}", enc(&id.get_untracked())), &json!({})).await {
                Ok(_) => {
                    ok_toast(t("pbs.deleted"));
                    navigate("/playbooks", Default::default());
                }
                Err(e) => err_toast(e),
            }
        });
    };
    let h = window_event_listener(leptos::ev::beforeunload, move |e| {
        if content.get_untracked() != saved.get_untracked() && !is_new {
            e.prevent_default();
        }
    });
    on_cleanup(move || h.remove());

    view! {
        <div class="page" style="max-width: none">
            <a class="btn ghost sm" style="align-self: flex-start" href="/playbooks"><Icon name="chevron-left" size=16/>{move || t("nav.playbooks")}</a>
            {move || load_error.get().map(|e| view! { <Banner variant="error" text=e/> })}
            <div class="hstack gap-3 wrap">
                {if is_new {
                    view! {
                        <label class="field">
                            <span class="label">{move || t("pbs.pack")}</span>
                            <input class="input mono" prop:value=move || pack.get() on:input=move |e| pack.set(event_target_value(&e))/>
                        </label>
                        <label class="field fill">
                            <span class="label">{move || t("pbs.new_id")}</span>
                            <input class="input mono" prop:value=move || id.get() on:input=move |e| {
                                // The `id:` line follows the field: both name the file.
                                let new = event_target_value(&e);
                                content.update(|c| *c = c.replacen(&format!("id: {}\n", id.get_untracked()), &format!("id: {new}\n"), 1));
                                id.set(new);
                            }/>
                            <span class="hint">{move || t("pbs.new_hint")}</span>
                        </label>
                    }.into_any()
                } else {
                    view! {
                        <div class="vstack fill">
                            <span class="h3 truncate">{move || preview.with(|p| s(&p["playbook"], "title"))}</span>
                            <span class="supporting secondary mono">{move || path.get()}</span>
                        </div>
                        <a class="btn outline sm" href=move || format!("/playbooks/view?id={}", enc(&id.get()))><Icon name="eye" size=16/>{move || t("pbs.open")}</a>
                        <button class="btn outline sm admin-only" on:click=move |_| delete_open.set(true)><Icon name="trash" size=16/>{move || t("delete")}</button>
                    }.into_any()
                }}
                <button class="btn primary admin-only" disabled=move || !dirty() || !valid() || busy.get() on:click=move |_| save_open.set(true)>
                    <Icon name="check" size=16/>{move || t("save")}
                </button>
            </div>
            <div class="rule-grid">
                <div class="rule-col is-main">
                    <Card class="rule-editor" title=Signal::derive(|| "YAML".to_string())>
                        <div class="hstack gap-2 supporting">
                            {move || match validation.get() {
                                Some(v) if v["ok"] == Value::Bool(true) => view! { <span class="hstack gap-2 t-success"><Icon name="check" size=16/>{t("edit.valid")}</span> }.into_any(),
                                Some(_) => view! { <span class="hstack gap-2 t-error"><Icon name="alert" size=16/>{t("edit.invalid")}</span> }.into_any(),
                                None => view! { <Spinner/> }.into_any(),
                            }}
                            <span class="fill"></span>
                            {move || dirty().then(|| view! { <Badge label=t("edit.unsaved").to_string() variant="warning".to_string()/> })}
                        </div>
                        <Editor value=content label="YAML".to_string() min_lines=20 readonly=api::read_only()/>
                        {move || validation.get().filter(|v| v["ok"] != Value::Bool(true)).map(|v| view! { <Banner variant="error" text=s(&v, "error")/> })}
                    </Card>
                </div>
                <div class="rule-col">
                    <Card class="rule-diff" title=Signal::derive(|| t("edit.tab_diff").to_string())>
                        <Diff old=saved new=content/>
                    </Card>
                    {(!is_new).then(|| view! {
                        <Card class="rule-history" title=Signal::derive(|| t("edit.tab_history").to_string()) sub=Signal::derive(|| t("edit.history_help").to_string())>
                            <HistoryPanel path=path content=content saved=saved restore_url="/playbook/restore" on_restore=move |c: String| { content.set(c.clone()); saved.set(c); }/>
                        </Card>
                    })}
                </div>
            </div>
            <Show when=move || preview.with(Value::is_object)>
                <Card class="rule-playbook" title=Signal::derive(|| t("pbs.preview").to_string())>
                    <Playbook id=Signal::derive(String::new) data=preview/>
                </Card>
            </Show>
        </div>
        <Dialog title=Signal::derive(|| t("edit.confirm_save").to_string()) open=save_open wide=true
            footer=move || {
                let save = save.clone();
                view! {
                    <button class="btn ghost" on:click=move |_| save_open.set(false)>{t("cancel")}</button>
                    <button class="btn primary" disabled=move || busy.get() on:click=move |_| save()><Icon name="check" size=16/>{t("save")}</button>
                }
            }>
            <p class="supporting secondary">{move || t("pbs.save_text")}</p>
            <Diff old=saved new=content/>
        </Dialog>
        <Dialog title=Signal::derive(|| t("pbs.delete_title").to_string()) open=delete_open
            footer=move || {
                let delete = delete.clone();
                view! {
                    <button class="btn ghost" on:click=move |_| delete_open.set(false)>{t("cancel")}</button>
                    <button class="btn danger" on:click=move |_| delete()><Icon name="trash" size=16/>{t("delete")}</button>
                }
            }>
            <p>{move || format!("{} — {}", path.get(), t("pbs.delete_text"))}</p>
        </Dialog>
    }
}
