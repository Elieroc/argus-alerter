//! The playbook of a rule (`omega.playbook`), read from `/playbook`: what an analyst does when the rule fires, as steps by
//! phase. In an alert the `{{fields}}` take the alert's values and each step can be ticked off (kept in this browser);
//! on the rule page they show as placeholders. A step can name a read-only tool or a response action: they are shown with
//! what they would run and, for an action, what it risks and who must approve it.

use crate::api::{enc, load};
use crate::i18n::t;
use crate::pages::llm::{verdict_label, verdict_variant};
use crate::ui::{Badge, Icon, arr, copy, s, state_view};
use crate::{storage_get, storage_set};
use leptos::prelude::*;
use serde_json::Value;

const PHASES: [&str; 6] = ["qualify", "scope", "contain", "eradicate", "recover", "close"];

pub type Values = Vec<(String, String)>;

enum Seg {
    Text(String),
    Val(String),
    Missing(String),
}

/// The value of a field in the alert: the dotted name, or the name with underscores (how some Graylog indices store it).
fn value_of(values: &[(String, String)], key: &str) -> Option<String> {
    let flat = key.replace('.', "_");
    values.iter().find(|(k, _)| k == key || *k == flat).map(|(_, v)| v.clone()).filter(|v| !v.is_empty())
}

/// `text` cut at its `{{field}}` placeholders.
fn segments(text: &str, values: &[(String, String)]) -> Vec<Seg> {
    let mut out = vec![];
    let mut rest = text;
    while let Some(a) = rest.find("{{") {
        let Some(b) = rest[a..].find("}}") else { break };
        if a > 0 {
            out.push(Seg::Text(rest[..a].to_string()));
        }
        let key = rest[a + 2..a + b].trim();
        out.push(match value_of(values, key) {
            Some(v) => Seg::Val(v),
            None => Seg::Missing(key.to_string()),
        });
        rest = &rest[a + b + 2..];
    }
    if !rest.is_empty() {
        out.push(Seg::Text(rest.to_string()));
    }
    out
}

/// Plain text with the alert's values put in; what has no value stays `{{field}}`.
fn filled(text: &str, values: &[(String, String)]) -> String {
    segments(text, values)
        .into_iter()
        .map(|g| match g {
            Seg::Text(x) | Seg::Val(x) => x,
            Seg::Missing(k) => format!("{{{{{k}}}}}"),
        })
        .collect()
}

/// The text with the values highlighted and the fields without value shown as placeholders.
fn rich(text: &str, values: &[(String, String)]) -> impl IntoView + use<> {
    segments(text, values)
        .into_iter()
        .map(|g| match g {
            Seg::Text(x) => view! { <span>{x}</span> }.into_any(),
            Seg::Val(x) => view! { <span class="pb-val mono">{x}</span> }.into_any(),
            Seg::Missing(k) => view! { <span class="pb-ph mono">{k}</span> }.into_any(),
        })
        .collect_view()
}

/// The arguments of a step as `key: value` lines, with the alert's values put in.
fn args_text(args: &Value, values: &[(String, String)]) -> String {
    args.as_object()
        .map(|o| {
            o.iter()
                .map(|(k, v)| {
                    let x = v.as_str().map(|x| filled(x, values)).unwrap_or_else(|| filled(&v.to_string(), values));
                    format!("{k}: {x}")
                })
                .collect::<Vec<_>>()
                .join("\n")
        })
        .unwrap_or_default()
}

fn phase_label(p: &str) -> &'static str {
    match p {
        "qualify" => t("pb.qualify"),
        "scope" => t("pb.scope"),
        "contain" => t("pb.contain"),
        "eradicate" => t("pb.eradicate"),
        "recover" => t("pb.recover"),
        _ => t("pb.close"),
    }
}

fn approval_label(a: &str) -> &'static str {
    match a {
        "two_person" => t("pb.approval_two"),
        "analyst" => t("pb.approval_analyst"),
        _ => t("pb.approval_none"),
    }
}

/// The ids of the steps ticked off for an alert.
fn load_done(key: &str) -> Vec<String> {
    storage_get(&format!("argus-pb:{key}")).and_then(|x| serde_json::from_str(&x).ok()).unwrap_or_default()
}

/// A tool result (stored as JSON text) as a short line: how many documents, or the top values.
fn result_line(text: &str, docs: &str) -> Option<String> {
    let v: Value = serde_json::from_str(text).ok()?;
    let total = v["total"].as_u64().or_else(|| v["total"]["value"].as_u64());
    let top: Vec<String> = v["top"].as_array().map(|a| a.iter().take(3).map(|x| format!("{} ({})", x["value"].as_str().map(String::from).unwrap_or_else(|| x["value"].to_string()), x["count"])).collect()).unwrap_or_default();
    match (total, top.is_empty()) {
        (Some(n), true) => Some(format!("{n} {docs}")),
        (Some(n), false) => Some(format!("{n} {docs} · {}", top.join(", "))),
        (None, _) => None,
    }
}

/// An error text cut to a line or two (the whole of it is in the alert's JSON).
fn short(text: &str, max: usize) -> String {
    if text.chars().count() <= max { text.to_string() } else { format!("{}…", text.chars().take(max).collect::<String>()) }
}

fn pretty(text: &str) -> String {
    serde_json::from_str::<Value>(text).ok().and_then(|v| serde_json::to_string_pretty(&v).ok()).unwrap_or_else(|| text.to_string())
}

/// What a run found for one step: a line, and the whole result to unfold.
#[component]
fn StepResult(results: Signal<Value>, id: String) -> impl IntoView {
    move || {
        let step = arr(&results.get(), "steps").into_iter().find(|x| x["id"] == id.as_str())?;
        Some(match s(&step, "status").as_str() {
            "ok" => {
                let text = s(&step, "result");
                let line = result_line(&text, t("pb.docs")).unwrap_or_default();
                view! {
                    <details class="pb-result">
                        <summary class="hstack gap-2 supporting"><Badge label=t("pb.found").to_string() variant="success".to_string()/><span class="fill">{line}</span><span class="secondary">{format!("{} ms", step["ms"].as_u64().unwrap_or(0))}</span></summary>
                        <pre class="code-block">{format!("{}\n\n{}", s(&step, "args"), pretty(&text))}</pre>
                    </details>
                }
                .into_any()
            }
            "skipped" => view! { <div class="hstack gap-2 supporting"><Badge label=t("pb.skipped").to_string() variant="neutral".to_string()/><span class="secondary">{s(&step, "reason")}</span></div> }.into_any(),
            _ => view! { <div class="hstack gap-2 supporting"><Badge label=t("pb.failed").to_string() variant="error".to_string()/><span class="secondary">{short(&s(&step, "error"), 220)}</span></div> }.into_any(),
        })
    }
}

#[component]
fn CallBox(kind: &'static str, args: String) -> impl IntoView {
    let text = StoredValue::new(args);
    view! {
        <div class="vstack gap-1">
            {(!text.with_value(String::is_empty)).then(|| view! {
                <div class="hstack gap-2 pb-args">
                    <pre class="code-block fill">{text.get_value()}</pre>
                    <button class="btn ghost icon sm" title=move || t("copy") aria-label=kind on:click=move |_| copy(&text.get_value())><Icon name="copy" size=14/></button>
                </div>
            })}
        </div>
    }
}

/// One playbook. `id` is the file name of the playbook; `values` the fields of the alert (empty: placeholders);
/// `progress` a key under which the ticked steps are kept (an alert id), empty for no checklist.
#[component]
pub fn Playbook(
    #[prop(into)] id: Signal<String>,
    #[prop(optional, into)] values: Signal<Values>,
    #[prop(optional, into)] progress: Signal<String>,
    /// What the read-only steps found for this alert (`match_body.playbook`, or the answer of a run); null when never run.
    #[prop(optional, into)]
    results: Signal<Value>,
    /// Runs the read-only steps now (an alert only).
    #[prop(optional)]
    on_run: Option<Callback<()>>,
    #[prop(optional, into)] running: Signal<bool>,
    /// The playbook itself (the answer of `/playbook`), shown instead of reading `id`: the preview of the editor.
    #[prop(optional, into)]
    data: Signal<Value>,
    /// What the model made of the steps for this alert (`match_body.llm.playbook`); null when it did not.
    #[prop(optional, into)]
    ai: Signal<Value>,
    /// Has the model go through the playbook (an alert only).
    #[prop(optional)]
    on_ai: Option<Callback<()>>,
    #[prop(optional, into)] ai_running: Signal<bool>,
) -> impl IntoView {
    let detail = load(move || Some(id.get()).filter(|i| !i.is_empty()).map(|i| format!("/playbook?id={}", enc(&i))));
    let done = RwSignal::new(Vec::<String>::new());
    Effect::new(move |_| done.set(if progress.get().is_empty() { vec![] } else { load_done(&progress.get()) }));
    let toggle = move |step: String| {
        done.update(|d| match d.iter().position(|x| *x == step) {
            Some(i) => {
                d.remove(i);
            }
            None => d.push(step),
        });
        let key = progress.get_untracked();
        if !key.is_empty() {
            storage_set(&format!("argus-pb:{key}"), &serde_json::to_string(&done.get_untracked()).unwrap_or_default());
        }
    };
    view! {
        {move || (!data.get().is_object()).then(|| state_view(&detail))}
        {move || Some(data.get()).filter(Value::is_object).or_else(|| detail.ok()).map(|d| {
            let pb = d["playbook"].clone();
            let actions = d["actions"].clone();
            let vals = values.get();
            let steps = arr(&pb, "steps");
            let total = steps.len();
            let ids: Vec<String> = steps.iter().map(|x| s(x, "id")).collect();
            let tracked = !progress.get().is_empty();
            let inputs: Vec<(String, Value)> = pb["inputs"].as_object().map(|o| o.iter().map(|(k, v)| (k.clone(), v.clone())).collect()).unwrap_or_default();
            let mitre: Vec<String> = arr(&pb, "mitre_attack").iter().filter_map(|x| x.as_str().map(String::from)).collect();
            let escalate: Vec<String> = arr(&pb, "escalate_if").iter().filter_map(|x| x.as_str().map(String::from)).collect();
            let close_if = arr(&pb, "close_if");
            let by_phase: Vec<(&str, Vec<(usize, Value)>)> = PHASES.iter().map(|p| (*p, steps.iter().cloned().enumerate().filter(|(_, x)| s(x, "phase") == *p).collect::<Vec<_>>())).filter(|(_, v)| !v.is_empty()).collect();
            let vals2 = vals.clone();
            view! {
                <div class="vstack gap-4 playbook">
                    <div class="vstack gap-2">
                        <div class="hstack gap-2 wrap">
                            <Badge label=s(&d, "pack") variant="neutral".to_string()/>
                            {mitre.into_iter().map(|x| { let url = format!("https://attack.mitre.org/techniques/{}/", x.replace('.', "/")); view! { <a class="token mono link" href=url target="_blank" rel="noopener">{x}</a> } }).collect_view()}
                            {tracked.then(|| { let ids = ids.clone(); view! { <span class="badge info">{move || format!("{}/{total} {}", ids.iter().filter(|i| done.get().contains(i)).count(), t("pb.steps_done"))}</span> } })}
                        </div>
                        <p class="supporting">{s(&pb, "summary")}</p>
                        {on_run.map(|run| view! {
                            <div class="hstack gap-2 wrap">
                                <button class="btn outline sm" disabled=move || running.get() on:click=move |_| run.run(())>
                                    {move || if running.get() { view! { <crate::ui::Spinner/> }.into_any() } else { view! { <Icon name="play" size=14/> }.into_any() }}
                                    {move || t("pb.run")}
                                </button>
                                {move || {
                                    let r = results.get();
                                    r.is_object().then(|| {
                                        let st = s(&r, "status");
                                        let variant = match st.as_str() { "ok" => "success", "partial" => "warning", "error" => "error", _ => "neutral" };
                                        view! {
                                            <Badge label=st variant=variant.to_string()/>
                                            <span class="supporting secondary">{format!("{}{}", crate::ui::when(&s(&r, "ran_at")), if r["cached"] == Value::Bool(true) { format!(" · {}", t("pb.cached")) } else { String::new() })}</span>
                                        }
                                    })
                                }}
                                {on_ai.map(|run| view! {
                                    <button class="btn primary sm admin-only" disabled=move || ai_running.get() || running.get() on:click=move |_| run.run(())>
                                        {move || if ai_running.get() { view! { <crate::ui::Spinner/> }.into_any() } else { view! { <Icon name="sparkles" size=14/> }.into_any() }}
                                        {move || t("pb.ai")}
                                    </button>
                                })}
                                <span class="supporting secondary">{t("pb.run_help")}</span>
                            </div>
                        })}
                        {move || Some(ai.get()).filter(Value::is_object).map(|a| {
                            let actions = arr(&a, "actions");
                            let escalate = a["escalate"] == Value::Bool(true);
                            let done = arr(&a, "steps").iter().filter(|x| x["status"] == "done").count();
                            view! {
                                <div class="vstack gap-2 pb-ai">
                                    <div class="hstack gap-2 wrap">
                                        <Icon name="sparkles" size=16/>
                                        <Badge label=t(if escalate { "pb.ai_escalate" } else { "pb.ai_no_escalate" }).to_string() variant=if escalate { "error" } else { "neutral" }.to_string()/>
                                        <span class="supporting secondary">{format!("{done}/{} {}", arr(&a, "steps").len(), t("pb.ai_done_steps"))}</span>
                                    </div>
                                    <span class="supporting">{s(&a, "reason")}</span>
                                    {(!actions.is_empty()).then(|| view! {
                                        <span class="label">{t("pb.ai_actions")}</span>
                                        <ul class="supporting pb-list">
                                            {actions.into_iter().map(|x| view! { <li><span class="badge purple">{s(&x, "action")}</span>" "<span class="mono">{s(&x, "args").replace('\n', " · ")}</span>" — "{s(&x, "why")}</li> }).collect_view()}
                                        </ul>
                                    })}
                                </div>
                            }
                        })}
                    </div>
                    {(!inputs.is_empty()).then(|| view! {
                        <details class="pb-inputs">
                            <summary class="label">{t("pb.inputs")}</summary>
                            <dl class="kv kv-fields mt-2">
                                {inputs.into_iter().map(|(k, v)| {
                                    let val = value_of(&vals, &k);
                                    view! {
                                        <dt class="mono" title=s(&v, "description")>{k}</dt>
                                        <dd class="mono">{match val { Some(x) => view! { <span class="pb-val">{x}</span> }.into_any(), None => view! { <span class="secondary">{s(&v, "description")}</span> }.into_any() }}</dd>
                                    }
                                }).collect_view()}
                            </dl>
                        </details>
                    })}
                    <div class="pb-steps vstack gap-2">
                    {by_phase.into_iter().map(|(phase, list)| {
                        let (vals, actions, toggle) = (vals2.clone(), actions.clone(), toggle);
                        view! {
                            <div class="label pb-phase">{phase_label(phase)}</div>
                                {list.into_iter().map(|(i, st)| {
                                    let sid = s(&st, "id");
                                    let (sid2, sid3) = (sid.clone(), sid.clone());
                                    let tool = s(&st, "tool");
                                    let action = s(&st, "action");
                                    let def = actions[&action].clone();
                                    let call = args_text(&st["args"], &vals);
                                    let decide = s(&st, "decide");
                                    let vals = vals.clone();
                                    view! {
                                        <article class="pb-step" class:is-done=move || done.get().contains(&sid2)>
                                            <div class="hstack gap-2">
                                                {tracked.then(|| view! { <input type="checkbox" class="pb-check" aria-label=s(&st, "title") prop:checked=move || done.get().contains(&sid3) on:change={ let sid = sid.clone(); move |_| toggle(sid.clone()) }/> })}
                                                <span class="pb-num secondary">{i + 1}</span>
                                                <span class="label fill">{s(&st, "title")}</span>
                                                {(!tool.is_empty()).then(|| view! { <span class=format!("token mono tool-{tool}") title=t("pb.tool_note")>{tool.clone()}</span> })}
                                                {(!action.is_empty()).then(|| view! { <span class="badge purple" title=t("pb.action_note")>{action.clone()}</span> })}
                                            </div>
                                            <div class="pb-text supporting">{rich(&s(&st, "manual"), &vals)}</div>
                                            {
                                                let sid4 = s(&st, "id");
                                                move || arr(&ai.get(), "steps").into_iter().find(|x| x["id"] == sid4.as_str()).filter(|x| !s(x, "finding").is_empty()).map(|x| {
                                                    let done = x["status"] == "done";
                                                    view! {
                                                        <div class="hstack gap-2 supporting">
                                                            <Badge label=t(if done { "pb.ai_done" } else { "pb.ai_human" }).to_string() variant=if done { "success" } else { "warning" }.to_string()/>
                                                            <span class="fill">{s(&x, "finding")}</span>
                                                        </div>
                                                    }
                                                })
                                            }
                                            {(!decide.is_empty()).then(|| view! { <div class="pb-decide supporting"><span class="label">{t("pb.decide")}</span>" "{rich(&decide, &vals)}</div> })}
                                            {(!tool.is_empty()).then(|| view! { <CallBox kind="tool" args=call.clone()/> })}
                                            {(!tool.is_empty() && on_run.is_some()).then(|| view! { <StepResult results=results id=s(&st, "id")/> })}
                                            {(!action.is_empty()).then(|| {
                                                let risk = s(&def, "risk");
                                                view! {
                                                    <div class="vstack gap-1">
                                                        <div class="hstack gap-1 wrap">
                                                            <Badge label=if risk == "destructive" { t("pb.risk_destructive") } else { t("pb.risk_write") }.to_string() variant=if risk == "destructive" { "error" } else { "warning" }.to_string()/>
                                                            <Badge label=approval_label(&s(&def, "approval")).to_string() variant="neutral".to_string()/>
                                                            {(def["protected"] == Value::Bool(true)).then(|| view! { <Badge label=t("pb.protected").to_string() variant="orange".to_string()/> })}
                                                            {def["rollback"].as_str().map(|r| view! { <span class="supporting secondary">{format!("{}: {r}", t("pb.rollback"))}</span> })}
                                                        </div>
                                                        <span class="supporting secondary">{s(&def, "description")}</span>
                                                        <CallBox kind="action" args=call.clone()/>
                                                    </div>
                                                }
                                            })}
                                        </article>
                                    }
                                }).collect_view()}
                        }
                    }).collect_view()}
                    </div>
                    <div class="pb-end">
                        <section class="vstack gap-2">
                            <span class="label t-error">{t("pb.escalate")}</span>
                            <ul class="supporting pb-list">{escalate.into_iter().map(|x| view! { <li>{x}</li> }).collect_view()}</ul>
                        </section>
                        <section class="vstack gap-2">
                            <span class="label t-success">{t("pb.close_if")}</span>
                            <ul class="supporting pb-list">
                                {close_if.into_iter().map(|c| { let v = s(&c, "verdict"); view! { <li><Badge label=verdict_label(&v) variant=verdict_variant(&v).to_string()/>" "{s(&c, "when")}</li> } }).collect_view()}
                            </ul>
                        </section>
                    </div>
                </div>
            }
        })}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vals() -> Values {
        vec![("source.ip".into(), "203.0.113.7".into()), ("user_name".into(), "admin".into()), ("empty".into(), String::new())]
    }

    #[test]
    fn puts_the_alert_values_in_and_keeps_unknown_fields() {
        assert_eq!(filled("block {{source.ip}} for {{ user.name }} ({{host.name}})", &vals()), "block 203.0.113.7 for admin ({{host.name}})");
        assert_eq!(filled("no placeholder", &vals()), "no placeholder");
        assert_eq!(filled("{{empty}} and {{ broken", &vals()), "{{empty}} and {{ broken");
        assert_eq!(filled("{{source.ip}}{{source.ip}}", &vals()), "203.0.113.7203.0.113.7");
    }

    #[test]
    fn reads_flattened_names() {
        assert_eq!(value_of(&vals(), "user.name").as_deref(), Some("admin"));
        assert_eq!(value_of(&vals(), "source_ip"), None);
    }

    #[test]
    fn sums_up_a_stored_result() {
        assert_eq!(result_line(r#"{"total": 12, "returned": 3, "hits": []}"#, "documents").as_deref(), Some("12 documents"));
        assert_eq!(result_line(r#"{"total": {"value": 5}, "top": [{"value": "a", "count": 4}, {"value": "b", "count": 1}]}"#, "documents").as_deref(), Some("5 documents · a (4), b (1)"));
        assert_eq!(result_line("not json", "documents"), None);
        assert_eq!(pretty("{\"a\":1}"), "{\n  \"a\": 1\n}");
        assert_eq!(pretty("plain"), "plain");
    }

    #[test]
    fn renders_args_as_lines() {
        let a = serde_json::json!({"query": "source.ip:\"{{source.ip}}\"", "size": 50, "fields": ["a", "b"]});
        assert_eq!(args_text(&a, &vals()), "fields: [\"a\",\"b\"]\nquery: source.ip:\"203.0.113.7\"\nsize: 50");
        assert_eq!(args_text(&Value::Null, &vals()), "");
    }
}
