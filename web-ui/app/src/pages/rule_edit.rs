//! Rule editor: tiles on one page. YAML editor with live validation and a dry run over past data on the left; the
//! compiled summary, the unsaved diff and the version history on the right.

use crate::api::{self, enc};
use crate::editor::Editor;
use crate::i18n::t;
use crate::pages::dashboard::Card;
use crate::pages::rules::state_label;
use crate::pages::silences::SilenceDialog;
use crate::ui::{Badge, Banner, Dialog, Dot, Icon, Segmented, Spinner, Switch, ago, arr, dur, err_toast, f, num, ok_toast, s, when};
use leptos::prelude::*;
use leptos::task::spawn_local;
use leptos_router::hooks::{use_location, use_navigate, use_query_map};
use serde_json::{Value, json};

pub const TEMPLATES: [(&str, &str); 19] = [
    ("any", "name: My rule\ntype: any\nindex: logs-*\n\nfilter:\n  - query:\n      query_string:\n        query: \"event.outcome: failure\"\n\nalert:\n  - debug\n"),
    ("blacklist", "name: Forbidden account used\ntype: blacklist\nindex: logs-*\ncompare_key: user.name\nblacklist:\n  - root\n  - admin\n\nrealert:\n  minutes: 30\n\nalert:\n  - debug\n"),
    ("whitelist", "name: Unexpected country\ntype: whitelist\nindex: logs-*\ncompare_key: source.geo.country_iso_code\nignore_null: true\nwhitelist:\n  - FR\n  - BE\n\nalert:\n  - debug\n"),
    ("change", "name: User changed country\ntype: change\nindex: logs-*\nquery_key: user.name\ncompare_key:\n  - source.geo.country_iso_code\nignore_null: true\ntimeframe:\n  days: 1\n\nalert:\n  - debug\n"),
    ("frequency", "name: Too many failed logins\ntype: frequency\nindex: logs-*\nnum_events: 20\ntimeframe:\n  minutes: 5\nquery_key: user.name\n\nfilter:\n  - term:\n      event.outcome: failure\n\nrealert:\n  minutes: 30\n\nalert:\n  - debug\n"),
    ("spike", "name: Traffic spike\ntype: spike\nindex: logs-*\nspike_height: 3\nspike_type: up\ntimeframe:\n  minutes: 10\nthreshold_cur: 100\n\nalert:\n  - debug\n"),
    ("flatline", "name: Log source silent\ntype: flatline\nindex: logs-*\nthreshold: 1\ntimeframe:\n  minutes: 15\nquery_key: host.name\n\nalert:\n  - debug\n"),
    ("new_term", "name: New process seen\ntype: new_term\nindex: logs-*\nfields:\n  - process.name\nterms_window_size:\n  days: 30\n\nalert:\n  - debug\n"),
    ("cardinality", "name: Many distinct hosts per user\ntype: cardinality\nindex: logs-*\ncardinality_field: host.name\nmax_cardinality: 10\ntimeframe:\n  hours: 1\nquery_key: user.name\n\nalert:\n  - debug\n"),
    ("metric_aggregation", "name: High average latency\ntype: metric_aggregation\nindex: metrics-*\nmetric_agg_key: http.response.time\nmetric_agg_type: avg\nmax_threshold: 500\nbuffer_time:\n  minutes: 5\n\nalert:\n  - debug\n"),
    ("spike_aggregation", "name: Outbound bytes spike\ntype: spike_aggregation\nindex: logs-*\nmetric_agg_key: network.bytes\nmetric_agg_type: sum\nspike_height: 5\nspike_type: up\ntimeframe:\n  hours: 1\nquery_key: host.name\nthreshold_cur: 1000000\n\nalert:\n  - debug\n"),
    ("percentage_match", "name: High error rate\ntype: percentage_match\nindex: logs-*\nbuffer_time:\n  minutes: 15\nmatch_bucket_filter:\n  - range:\n      http.response.status_code:\n        gte: 500\nmax_percentage: 10\nmin_denominator: 100\n\nalert:\n  - debug\n"),
    ("correlation", "name: Login then sensitive action\ntype: correlation\nindex: logs-*\nquery_key: user.name\ntimeframe:\n  minutes: 10\ncorrelation_leaves:\n  login:\n    filter:\n      - term:\n          event.action: login\n  sudo:\n    filter:\n      - term:\n          process.name: sudo\ncorrelation_query: login THEN sudo\n\nalert:\n  - debug\n"),
    ("geo_velocity", "name: Impossible travel\ntype: geo_velocity\nindex: logs-*\nquery_key: user.name\ngeo_field: source.geo.location\ntimeframe:\n  hours: 24\nmax_speed_kmh: 900\n\nfilter:\n  - term:\n      event.outcome: success\n\nalert:\n  - debug\n"),
    ("beacon", "name: Regular outbound connections\ntype: beacon\nindex: logs-*\nquery_key:\n  - source.ip\n  - destination.ip\ntimeframe:\n  hours: 6\nmin_events: 20\nmax_jitter: 0.15\nmin_interval:\n  seconds: 30\n\nrealert:\n  hours: 6\n\nalert:\n  - debug\n"),
    ("baseline", "name: Unusual event volume\ntype: baseline\nindex: logs-*\nbucket:\n  hours: 1\nhistory:\n  weeks: 4\nseasonality: hour_of_week\nquery_key: host.name\nthreshold: 4\n\nalert:\n  - debug\n"),
    ("log_loss", "name: Log source lost\ntype: log_loss\nindex: logs-*\nquery_key: host.name\nhistory:\n  weeks: 4\nmin_threshold:\n  hours: 1\n\nalert:\n  - debug\n"),
    ("outlier", "name: User downloads far more than peers\ntype: outlier\nindex: logs-*\nquery_key: user.name\nmetric_agg_key: network.bytes\nmetric_agg_type: sum\ntimeframe:\n  hours: 24\noutlier_factor: 10\nmin_population: 10\n\nalert:\n  - debug\n"),
    ("risk", "name: Risky host\ntype: risk\nrisk_threshold: 100\ntimeframe:\n  hours: 24\nrisk_object_type: host\nmin_distinct_rules: 2\n\nrealert:\n  hours: 12\n\nalert:\n  - debug\n"),
];

/// Line diff of `old` and `new`, every line marked.
#[component]
pub fn Diff(#[prop(into)] old: Signal<String>, #[prop(into)] new: Signal<String>) -> impl IntoView {
    move || {
        let (o, n) = (old.get(), new.get());
        let diff = similar::TextDiff::from_lines(&o, &n);
        let lines: Vec<(&'static str, String)> = diff
            .iter_all_changes()
            .map(|c| {
                let (cls, mark) = match c.tag() {
                    similar::ChangeTag::Delete => ("del", "-"),
                    similar::ChangeTag::Insert => ("add", "+"),
                    similar::ChangeTag::Equal => ("", " "),
                };
                (cls, format!("{mark} {}", c.value().trim_end_matches('\n')))
            })
            .collect();
        let changed = lines.iter().filter(|l| !l.0.is_empty()).count();
        if changed == 0 {
            return view! { <div class="supporting secondary">{t("edit.no_change")}</div> }.into_any();
        }
        view! { <div class="diff">{lines.into_iter().map(|(c, l)| view! { <div class=c>{l}</div> }).collect_view()}</div> }.into_any()
    }
}

/// What a new hunt starts from (the omega hunt conventions: silent, no risk, an `omega:` block to fill).
pub const HUNT_TEMPLATE: &str = "name: omega-hunt-lnx-my-hunt-new-term\ntype: new_term\nindex: logs-endpoint.events.process*,auditbeat-*\ntimestamp_field: '@timestamp'\npriority: 3\nmitre_attack: [T1059]\nfilter:\n  - term: {host.os.type: linux}\n  - term: {event.type: start}\nfields: [process.executable]\nterms_window_size: {days: 30}\nmax_occurrences: 2\nuse_keyword_postfix: false\nalert: []\nomega:\n  tier: H\n  method: hypothesis\n  hypothesis: What the attacker does, and where it shows in the logs.\n  description: What the hunt lists.\n  source: [process]\n  lookback: {days: 30}\n  entities: {host: host.name, user: user.name}\n  investigation:\n    - First step an analyst takes on a result.\n  false_positives: Legitimate activity that looks the same.\n  related: []\n  references: []\n";

#[component]
pub fn RuleEdit(#[prop(optional)] hunt: bool) -> impl IntoView {
    let location = use_location();
    let query = use_query_map();
    let navigate = use_navigate();
    // A hunt is edited with the same page: its own routes, its own folders, no enable switch or alerter test.
    let base = if hunt { "/hunting" } else { "/rules" };
    let is_new = Memo::new(move |_| location.pathname.get() == format!("{base}/new"));
    let path = RwSignal::new(String::new());
    let content = RwSignal::new(String::new());
    let saved = RwSignal::new(String::new());
    let info: RwSignal<Option<Value>> = RwSignal::new(None);
    let load_error = RwSignal::new(None::<String>);
    let validation: RwSignal<Option<Value>> = RwSignal::new(None);
    let validating = RwSignal::new(false);
    let save_open = RwSignal::new(false);
    let delete_open = RwSignal::new(false);
    let silence_open = RwSignal::new(false);
    let silence_path = RwSignal::new(String::new());
    let silence_qk = RwSignal::new(String::new());
    let busy = RwSignal::new(false);
    let folders: RwSignal<Vec<String>> = RwSignal::new(vec![]);
    // The template the editor started from; empty for a draft (Sigma conversion, import).
    let template = RwSignal::new(String::new());
    // YAML text or form; both edit `content`.
    let mode = RwSignal::new(crate::storage_get("argus-rule-mode").unwrap_or_else(|| "yaml".into()));
    Effect::new(move |_| crate::storage_set("argus-rule-mode", &mode.get()));
    let doc = Memo::new(move |_| content.with(|c| crate::rule_form::parse(c)));
    let is_corr = Memo::new(move |_| doc.with(|d| d.as_ref().is_some_and(|d| d["type"].as_str() == Some("correlation"))));
    let is_risk = Memo::new(move |_| doc.with(|d| d.as_ref().is_some_and(|d| d["type"].as_str() == Some("risk"))));

    // Load the file, or start a new one from the draft or a template.
    Effect::new(move |_| {
        let new = is_new.get();
        let p = query.get().get("path").unwrap_or_default();
        validation.set(None);
        if new {
            info.set(None);
            let draft = crate::draft().get_untracked();
            template.set(if draft.is_some() || hunt { String::new() } else { TEMPLATES[0].0.to_string() });
            let text = draft.unwrap_or_else(|| if hunt { HUNT_TEMPLATE.to_string() } else { TEMPLATES[0].1.to_string() });
            crate::draft().set(None);
            content.set(text);
            saved.set(String::new());
            spawn_local(async move {
                if let Ok(v) = api::get(if hunt { "/hunts" } else { "/rules" }).await {
                    let f: Vec<String> = arr(&v, "folders").iter().filter_map(|x| x.as_str().map(String::from)).collect();
                    if path.get_untracked().is_empty() {
                        path.set(format!("{}/{}", f.first().cloned().unwrap_or_else(|| if hunt { "hunts".into() } else { "rules".into() }), if hunt { "new-hunt.yaml" } else { "new-rule.yaml" }));
                    }
                    folders.set(f);
                }
            });
        } else if !p.is_empty() {
            path.set(p.clone());
            spawn_local(async move {
                match api::get(&format!("/rule?path={}", enc(&p))).await {
                    Ok(v) => {
                        let c = s(&v, "content");
                        content.set(c.clone());
                        saved.set(c);
                        info.set(Some(v));
                        load_error.set(None);
                    }
                    Err(e) => load_error.set(Some(e)),
                }
            });
        }
    });
    // Validation 600 ms after the last keystroke.
    Effect::new(move |_| {
        let c = content.get();
        if c.is_empty() {
            return;
        }
        set_timeout(
            move || {
                if content.get_untracked() != c {
                    return;
                }
                validating.set(true);
                spawn_local(async move {
                    let r = api::post("/rule/validate", &json!({"path": path.get_untracked(), "content": c})).await;
                    validation.set(Some(r.unwrap_or_else(|e| json!({"ok": false, "error": e}))));
                    validating.set(false);
                });
            },
            std::time::Duration::from_millis(600),
        );
    });
    let valid = move || validation.get().is_some_and(|v| v["ok"] == Value::Bool(true));
    let dirty = move || content.get() != saved.get();
    let summary = move || validation.get().filter(|v| v["ok"] == Value::Bool(true)).map(|v| v["summary"].clone()).or_else(|| info.get().map(|i| i["summary"].clone()));
    let playbook_id = move || summary().and_then(|v| v["omega"]["playbook"].as_str().map(String::from)).unwrap_or_default();
    let error_line = Signal::derive(move || validation.get().and_then(|v| v["line"].as_u64()));

    let nav_save = navigate.clone();
    let save = move || {
        busy.set(true);
        let new = is_new.get_untracked();
        let navigate = nav_save.clone();
        spawn_local(async move {
            let body = json!({"path": path.get_untracked(), "content": content.get_untracked()});
            let r = if new { api::post("/rule", &body).await } else { api::send("PUT", "/rule", &body).await };
            match r {
                Ok(_) => {
                    ok_toast(t("edit.saved"));
                    saved.set(content.get_untracked());
                    save_open.set(false);
                    if new {
                        navigate(&format!("{base}/edit?path={}", enc(&path.get_untracked())), Default::default());
                    }
                }
                Err(e) => err_toast(e),
            }
            busy.set(false);
        });
    };
    let nav_del = navigate.clone();
    let delete = move || {
        let navigate = nav_del.clone();
        spawn_local(async move {
            match api::send("DELETE", &format!("/rule?path={}", enc(&path.get_untracked())), &json!({})).await {
                Ok(_) => {
                    ok_toast(t("rules.deleted_done"));
                    navigate(base, Default::default());
                }
                Err(e) => err_toast(e),
            }
        });
    };
    let test_alert = move |_| {
        spawn_local(async move {
            match api::post("/rule/test-alert", &json!({"path": path.get_untracked()})).await {
                Ok(v) => {
                    for r in arr(&v, "results") {
                        if r["ok"] == Value::Bool(true) { ok_toast(format!("{} — {}", s(&r, "alerter"), t("edit.alert_ok"))) } else { err_toast(format!("{}: {}", s(&r, "alerter"), s(&r, "error"))) }
                    }
                    if arr(&v, "results").is_empty() {
                        err_toast(t("edit.no_alerter"));
                    }
                }
                Err(e) => err_toast(e),
            }
        })
    };
    let enabled = move || summary().is_some_and(|s| s["enabled"] != Value::Bool(false));
    let toggle = move |v: bool| {
        spawn_local(async move {
            match api::post("/rules/enable", &json!({"paths": [path.get_untracked()], "enabled": v})).await {
                Ok(_) => {
                    ok_toast(t(if v { "rules.enabled_done" } else { "rules.disabled_done" }));
                    if let Ok(r) = api::get(&format!("/rule?path={}", enc(&path.get_untracked()))).await {
                        let c = s(&r, "content");
                        content.set(c.clone());
                        saved.set(c);
                        info.set(Some(r));
                    }
                }
                Err(e) => err_toast(e),
            }
        })
    };
    // Leaving with unsaved changes asks first.
    let h = window_event_listener(leptos::ev::beforeunload, move |e| {
        if content.get_untracked() != saved.get_untracked() {
            e.prevent_default();
        }
    });
    on_cleanup(move || h.remove());

    view! {
        <div class="page" style="max-width: none">
            {move || load_error.get().map(|e| view! { <Banner variant="error" text=e/> })}
            <div class="hstack gap-3 wrap">
                {move || if is_new.get() {
                    view! {
                        <div class="hstack gap-2 fill wrap">
                            <label class="field fill" style="min-width: calc(var(--spacing-12) * 6)">
                                <span class="label">{t("edit.path")}</span>
                                <input class="input mono" prop:value=move || path.get() on:input=move |e| path.set(event_target_value(&e))/>
                                <span class="hint">{move || format!("{} {}", t("edit.path_hint"), folders.get().join(", "))}</span>
                            </label>
                            <label class="field" class:hidden=hunt>
                                <span class="label">{t("edit.template")}</span>
                                <select class="select" on:change=move |e| {
                                    let k = event_target_value(&e);
                                    if let Some((_, tpl)) = TEMPLATES.iter().find(|(n, _)| *n == k) { content.set(tpl.to_string()); }
                                    template.set(k);
                                }>
                                    <option value="" selected=move || template.get().is_empty()>"—"</option>
                                    {TEMPLATES.iter().map(|(n, _)| view! { <option value=*n selected=move || template.get() == *n>{*n}</option> }).collect_view()}
                                </select>
                            </label>
                        </div>
                    }.into_any()
                } else {
                    view! {
                        <div class="vstack fill" style="min-width: calc(var(--spacing-12) * 6)">
                            <div class="hstack gap-2">
                                <span class="h3 truncate">{move || summary().map(|s| crate::ui::s(&s, "name")).unwrap_or_default()}</span>
                                {move || info.get().map(|i| {
                                    let st = s(&i["summary"], "state");
                                    (!st.is_empty()).then(|| view! { <Badge label=state_label(&st) variant=crate::ui::state_variant(&st).to_string()/> })
                                })}
                            </div>
                            <span class="supporting secondary mono">{move || path.get()}</span>
                        </div>
                        {(!hunt).then(|| view! {
                            <span class="hstack gap-2 label"><Switch checked=Signal::derive(enabled) label=t("rules.on").to_string() disabled=Signal::derive(api::read_only) on_change=toggle/>{move || t(if enabled() { "rules.on" } else { "state.disabled" })}</span>
                            <button class="btn outline sm admin-only" on:click=test_alert><Icon name="send" size=16/>{t("edit.test_alert")}</button>
                            <button class="btn outline sm admin-only" on:click=move |_| { silence_path.set(path.get_untracked()); silence_qk.set(String::new()); silence_open.set(true); }><Icon name="bell-off" size=16/>{t("alerts.silence")}</button>
                        })}
                        <button class="btn outline sm admin-only" on:click=move |_| delete_open.set(true)><Icon name="trash" size=16/>{t("delete")}</button>
                    }.into_any()
                }}
                <button class="btn primary admin-only" disabled=move || !dirty() || !valid() || busy.get() on:click=move |_| save_open.set(true)>
                    <Icon name="check" size=16/>{move || t("save")}
                </button>
            </div>
            // The tree takes the whole width of the page, above the two columns.
            <Show when=move || is_corr.get()>
                <Card class="rule-corr" title=Signal::derive(|| t("corr.title").to_string()) sub=Signal::derive(|| t("corr.sub").to_string())>
                    <crate::corr_tree::CorrTree doc=doc/>
                </Card>
            </Show>
            // The entities of a saved risk rule, as the running daemon holds them.
            <Show when=move || is_risk.get() && !is_new.get()>
                <Card class="rule-risk" title=Signal::derive(|| t("risk.title").to_string()) sub=Signal::derive(|| t("risk.sub").to_string())>
                    <crate::risk_view::RiskView path=path/>
                </Card>
            </Show>
            <div class="rule-grid">
                <div class="rule-col is-main">
                    <Show when=move || is_new.get() && !api::read_only()>
                        <Card class="rule-ai" title=Signal::derive(move || t(if hunt { "ai.title_hunt" } else { "ai.title" }).to_string()) sub=Signal::derive(move || t(if hunt { "ai.help_hunt" } else { "ai.help" }).to_string())>
                            <AiPanel path=path content=content hunt=hunt/>
                        </Card>
                    </Show>
                    <Card class="rule-editor" title=Signal::derive(|| t("edit.rule").to_string())>
                        <div class="hstack gap-2 supporting">
                            {move || match validation.get() {
                                _ if validating.get() => view! { <span class="hstack gap-2 secondary"><Spinner/>{t("edit.validating")}</span> }.into_any(),
                                Some(v) if v["ok"] == Value::Bool(true) => view! { <span class="hstack gap-2 t-success"><Icon name="check" size=16/>{t("edit.valid")}</span> }.into_any(),
                                Some(_) => view! { <span class="hstack gap-2 t-error"><Icon name="alert" size=16/>{t("edit.invalid")}</span> }.into_any(),
                                None => view! { <span></span> }.into_any(),
                            }}
                            <span class="fill"></span>
                            <Segmented options=vec![("gui", "form.gui"), ("yaml", "form.yaml")] value=mode/>
                            {move || dirty().then(|| view! { <Badge label=t("edit.unsaved").to_string() variant="warning".to_string()/> })}
                        </div>
                        {move || if mode.get() == "gui" {
                            view! { <crate::rule_form::RuleForm content=content doc=doc/> }.into_any()
                        } else {
                            view! { <Editor value=content error_line=error_line label=t("edit.editor").to_string() min_lines=20/> }.into_any()
                        }}
                        {move || validation.get().filter(|v| v["ok"] != Value::Bool(true)).map(|v| view! { <Banner variant="error" text=s(&v, "error")/> })}
                    </Card>
                    <Card class="rule-test" title=Signal::derive(|| t("edit.tab_test").to_string()) sub=Signal::derive(|| t("edit.test_help").to_string())>
                        <TestPanel path=path content=content hunt=hunt/>
                    </Card>
                </div>
                <div class="rule-col">
                    {hunt.then(|| view! {
                        <Card class="rule-hunt" title=Signal::derive(|| t("hunt.guide").to_string())>
                            <HuntGuide summary=Signal::derive(summary)/>
                        </Card>
                    })}
                    <Card class="rule-preview" title=Signal::derive(|| t("edit.tab_preview").to_string())>
                        <Preview summary=Signal::derive(summary)/>
                    </Card>
                    <Card class="rule-diff" title=Signal::derive(|| t("edit.tab_diff").to_string())>
                        <Diff old=saved new=content/>
                    </Card>
                    <Show when=move || !is_new.get()>
                        <Card class="rule-history" title=Signal::derive(|| t("edit.tab_history").to_string()) sub=Signal::derive(|| t("edit.history_help").to_string())>
                            <HistoryPanel path=path content=content saved=saved on_restore=move |c: String| { content.set(c.clone()); saved.set(c); }/>
                        </Card>
                    </Show>
                </div>
            </div>
            {(!hunt).then(|| view! {
                <Show when=move || !playbook_id().is_empty()>
                    <Card class="rule-playbook" title=Signal::derive(|| t("pb.title").to_string()) sub=Signal::derive(|| t("pb.sub").to_string())>
                        <a class="btn outline sm" style="align-self: flex-start" href=move || format!("/playbooks/view?id={}", enc(&playbook_id()))><Icon name="external" size=14/>{move || t("pbs.expand")}</a>
                        <crate::pages::playbook::Playbook id=Signal::derive(playbook_id)/>
                    </Card>
                </Show>
            })}
        </div>
        <Dialog title=Signal::derive(|| t("edit.confirm_save").to_string()) open=save_open wide=true
            footer=move || {
                let save = save.clone();
                view! {
                    <button class="btn ghost" on:click=move |_| save_open.set(false)>{t("cancel")}</button>
                    <button class="btn primary" disabled=move || busy.get() on:click=move |_| save()><Icon name="check" size=16/>{t("save")}</button>
                }
            }>
            <p class="supporting secondary">{move || t("edit.confirm_save_text")}</p>
            <Diff old=saved new=content/>
        </Dialog>
        <Dialog title=Signal::derive(|| t("rules.delete_title").to_string()) open=delete_open
            footer=move || {
                let delete = delete.clone();
                view! {
                    <button class="btn ghost" on:click=move |_| delete_open.set(false)>{t("cancel")}</button>
                    <button class="btn danger" on:click=move |_| delete()><Icon name="trash" size=16/>{t("delete")}</button>
                }
            }>
            <p>{move || format!("{} — {}", path.get(), t("edit.delete_text"))}</p>
        </Dialog>
        <SilenceDialog open=silence_open path=silence_path qk=silence_qk on_done=|| {}/>
    }
}

pub async fn sleep(ms: i32) {
    let p = js_sys::Promise::new(&mut |res, _| {
        let _ = window().set_timeout_with_callback_and_timeout_and_arguments_0(&res, ms);
    });
    let _ = wasm_bindgen_futures::JsFuture::from(p).await;
}

/// A file name from a rule name: lower case, words joined by `-`.
fn slug(name: &str) -> String {
    let mut out = String::new();
    for c in name.to_lowercase().chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c);
        } else if !out.ends_with('-') && !out.is_empty() {
            out.push('-');
        }
    }
    out.trim_end_matches('-').chars().take(80).collect()
}

/// Writes the rule from a description with the LLM of `llm:`; once a rule is written, the next description changes it.
#[component]
fn AiPanel(path: RwSignal<String>, content: RwSignal<String>, #[prop(optional)] hunt: bool) -> impl IntoView {
    let description = RwSignal::new(String::new());
    let busy = RwSignal::new(false);
    let progress: RwSignal<Option<Value>> = RwSignal::new(None);
    let generated = RwSignal::new(None::<String>);
    let alive = RwSignal::new(true);
    on_cleanup(move || alive.set(false));
    let run = move || {
        let d = description.get_untracked();
        if d.trim().len() < 10 || busy.get_untracked() {
            return;
        }
        busy.set(true);
        progress.set(None);
        // After a generation, unless the editor was emptied, the description changes the rule in the editor.
        let current = generated.get_untracked().map(|_| content.get_untracked()).filter(|c| !c.trim().is_empty());
        let lang = if crate::i18n::lang().get_untracked() == crate::i18n::Lang::Fr { "fr" } else { "en" };
        spawn_local(async move {
            let body = json!({"description": d, "path": path.get_untracked(), "current": current, "lang": lang, "hunt": hunt});
            let id = match api::post("/rule/generate", &body).await {
                Ok(v) => s(&v, "id"),
                Err(e) => {
                    err_toast(e);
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
                match api::get(&format!("/rule/generate?id={}", enc(&id))).await {
                    Ok(v) => {
                        misses = 0;
                        let done = v["done"] == Value::Bool(true);
                        progress.set(Some(v.clone()));
                        if !done {
                            continue;
                        }
                        if let Some(text) = v["content"].as_str() {
                            content.set(text.to_string());
                            if v["error"].is_null() {
                                generated.set(Some(text.to_string()));
                                // A new file still named after the default takes the rule's name.
                                let name = serde_yaml_ng::from_str::<Value>(text).ok().and_then(|y| y["name"].as_str().map(slug)).unwrap_or_default();
                                let p = path.get_untracked();
                                let default = if hunt { "/new-hunt.yaml" } else { "/new-rule.yaml" };
                                if !name.is_empty() && p.ends_with(default) {
                                    path.set(format!("{}/{name}.yaml", p.trim_end_matches(default)));
                                }
                                ok_toast(t(if hunt { "ai.done_hunt" } else { "ai.done" }));
                            }
                        }
                        break;
                    }
                    Err(e) => {
                        misses += 1;
                        if misses >= 3 {
                            err_toast(e);
                            break;
                        }
                    }
                }
            }
            busy.set(false);
        });
    };
    let run2 = run;
    view! {
        <textarea class="textarea" rows="3" placeholder=move || t(if hunt { "ai.placeholder_hunt" } else { "ai.placeholder" }) prop:value=move || description.get()
            on:input=move |e| description.set(event_target_value(&e))
            on:keydown=move |e: leptos::ev::KeyboardEvent| if e.key() == "Enter" && (e.ctrl_key() || e.meta_key()) { e.prevent_default(); run2(); }></textarea>
        <div class="hstack gap-2 wrap">
            <button class="btn primary" disabled=move || busy.get() || description.get().trim().len() < 10 on:click=move |_| run()>
                {move || if busy.get() { view! { <Spinner/> }.into_any() } else { view! { <Icon name="sparkles" size=16/> }.into_any() }}
                {move || t(match (hunt, generated.get().is_some()) { (false, false) => "ai.generate", (false, true) => "ai.refine", (true, false) => "ai.generate_hunt", (true, true) => "ai.refine_hunt" })}
            </button>
            <span class="supporting secondary fill">{move || if busy.get() { t(if hunt { "ai.running_hunt" } else { "ai.running" }).to_string() } else if generated.get().is_some() { t(if hunt { "ai.refine_hint_hunt" } else { "ai.refine_hint" }).to_string() } else { "Ctrl+Enter".to_string() }}</span>
            {move || progress.get().filter(|p| f(p, "tokens_in") > 0.0).map(|p| view! { <span class="supporting secondary num">{format!("{} / {} tokens", num(f(&p, "tokens_in")), num(f(&p, "tokens_out")))}</span> })}
        </div>
        {move || progress.get().map(|p| {
            let steps = arr(&p, "steps");
            let n = steps.len();
            view! {
                {(!steps.is_empty()).then(|| view! {
                    <details class="supporting secondary" open=busy.get_untracked()>
                        <summary style="cursor: pointer">{format!("{} ({n})", t("ai.steps"))}</summary>
                        <ol class="vstack gap-1 mono" style="margin: var(--spacing-2) 0 0; padding-left: var(--spacing-5)">
                            {steps.into_iter().map(|x| view! { <li class="truncate">{x.as_str().unwrap_or_default().to_string()}</li> }).collect_view()}
                        </ol>
                    </details>
                })}
                {p["explanation"].as_str().map(|e| view! { <Banner variant="info" text=e.to_string()/> })}
                {p["error"].as_str().map(|e| view! { <Banner variant="error" text=e.to_string()/> })}
            }
        })}
    }
}

#[component]
fn Preview(#[prop(into)] summary: Signal<Option<Value>>) -> impl IntoView {
    move || {
        let Some(v) = summary.get() else { return view! { <div class="supporting secondary">{t("edit.no_preview")}</div> }.into_any() };
        let alerts = arr(&v, "alerts").iter().filter_map(|a| a.as_str().map(String::from)).collect::<Vec<_>>();
        let c = v["counters"].clone();
        view! {
            {(!s(&v, "alert_subject").is_empty()).then(|| view! { <crate::ui::Subject text=crate::ui::subject_template(&v) caption=t("rules.subject_template").to_string()/> })}
            <dl class="kv">
                <dt>{t("rules.type")}</dt><dd><span class="token mono">{s(&v, "type")}</span></dd>
                <dt>"Index"</dt><dd class="mono">{s(&v, "index")}</dd>
                <dt>{t("alerts.alerters")}</dt><dd><div class="hstack gap-1 wrap">{alerts.into_iter().map(|a| view! { <span class="token">{a}</span> }).collect_view()}</div></dd>
                <dt>"run_every"</dt><dd>{dur(f(&v, "run_every"))}</dd>
                <dt>"realert"</dt><dd>{dur(f(&v, "realert"))}</dd>
                {v["timeframe"].as_f64().map(|tf| view! { <dt>"timeframe"</dt><dd>{dur(tf)}</dd> })}
                {(!s(&v, "query_key").is_empty()).then(|| view! { <dt>"query_key"</dt><dd class="mono">{s(&v, "query_key")}</dd> })}
                {(!s(&v, "description").is_empty()).then(|| view! { <dt>"description"</dt><dd>{s(&v, "description")}</dd> })}
                {(!s(&v, "priority").is_empty()).then(|| view! { <dt>"priority"</dt><dd>{s(&v, "priority")}</dd> })}
            </dl>
            {(!arr(&v, "mitre").is_empty()).then(|| view! {
                <div class="vstack gap-2">
                    <span class="label">"MITRE ATT&CK"</span>
                    {arr(&v, "mitre").iter().map(|m| view! {
                        <a class="hstack gap-2" href=format!("https://attack.mitre.org/techniques/{}/", s(m, "id").replace('.', "/")) target="_blank" rel="noopener">
                            <span class="token mono">{s(m, "id")}</span><span class="fill truncate">{s(m, "name")}</span>
                            <span class="supporting secondary">{m["tactics"].as_array().map(|t| t.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>().join(", ")).unwrap_or_default()}</span>
                        </a>
                    }).collect_view()}
                </div>
            })}
            {c.is_object().then(|| view! {
                <div class="vstack gap-2">
                    <span class="label">{t("edit.counters")}</span>
                    <dl class="kv">
                        <dt>{t("dash.hits")}</dt><dd class="num">{num(f(&c, "hits"))}</dd>
                        <dt>{t("dash.matches")}</dt><dd class="num">{num(f(&c, "matches"))}</dd>
                        <dt>{t("alert.sent")}</dt><dd class="num">{num(f(&c, "alerts_sent"))}</dd>
                        <dt>{t("alert.silenced")}</dt><dd class="num">{num(f(&c, "alerts_silenced"))}</dd>
                        <dt>{t("edit.cpu")}</dt><dd class="num">{dur(f(&c, "cpu_seconds"))}</dd>
                    </dl>
                </div>
            })}
        }
        .into_any()
    }
}

#[component]
fn TestPanel(path: RwSignal<String>, content: RwSignal<String>, #[prop(optional)] hunt: bool) -> impl IntoView {
    let hours = RwSignal::new(if hunt { "720" } else { "24" }.to_string());
    let result: RwSignal<Option<Result<Value, String>>> = RwSignal::new(None);
    let busy = RwSignal::new(false);
    let run = move |_| {
        busy.set(true);
        result.set(None);
        spawn_local(async move {
            let h: f64 = hours.get_untracked().parse().unwrap_or(24.0);
            let r = api::post("/rule/test", &json!({"path": path.get_untracked(), "content": content.get_untracked(), "hours": h})).await;
            result.set(Some(r));
            busy.set(false);
        });
    };
    // Another rule opened in the same page: its predecessor's result goes.
    Effect::new(move |prev: Option<String>| {
        let p = path.get();
        if prev.is_some_and(|x| x != p) {
            result.set(None);
        }
        p
    });
    view! {
        <div class="hstack gap-2">
            <select class="select fill" on:change=move |e| hours.set(event_target_value(&e))>
                <option value="1" class:hidden=hunt>{move || t("range.1h")}</option>
                <option value="6" class:hidden=hunt>"6 h"</option>
                <option value="24" selected=!hunt>{move || t("range.24h")}</option>
                <option value="72">"3 j / 3 d"</option>
                <option value="168">{move || t("range.7d")}</option>
                <option value="720" selected=hunt>{move || t("range.30d")}</option>
                <option value="2160">{move || t("range.90d")}</option>
            </select>
            <button class="btn primary" disabled=move || busy.get() on:click=run><Icon name="play" size=16/>{move || t("edit.run_test")}</button>
        </div>
        {move || busy.get().then(|| view! { <div class="empty"><Spinner/><span class="supporting">{t("edit.running")}</span></div> })}
        {move || result.get().map(|r| match r {
            Err(e) => view! { <Banner variant="error" text=e/> }.into_any(),
            Ok(v) => test_result(&v).into_any(),
        })}
    }
}

/// What a dry run found (hits, matches, the alerts it would send, a sample of the documents), shared by the rule test and the hunts.
pub fn test_result(v: &Value) -> impl IntoView + use<> {
    let v = v.clone();
                let alerts = arr(&v, "alerts");
                let errors = arr(&v, "errors");
                view! {
                    <div class="grid grid-3">
                        <div class="vstack"><span class="supporting secondary">{t("dash.hits")}</span><span class="h2 num">{v["hits"].as_f64().map(num).unwrap_or_else(|| "—".into())}</span></div>
                        <div class="vstack"><span class="supporting secondary">{t("dash.matches")}</span><span class="h2 num">{v["matches"].as_f64().map(num).unwrap_or_else(|| "—".into())}</span></div>
                        <div class="vstack"><span class="supporting secondary">{t("dash.alerts")}</span><span class="h2 num">{num(alerts.len() as f64)}</span></div>
                    </div>
                    <span class="supporting secondary">{format!("{} → {} · {}", when(&s(&v, "start")), when(&s(&v, "end")), s(&v, "index"))}</span>
                    {v["query_error"].as_str().map(|e| view! { <Banner variant="error" text=e.to_string()/> })}
                    {v["error"].as_str().map(|e| view! { <Banner variant="error" text=e.to_string()/> })}
                    {errors.iter().map(|e| view! { <Banner variant="warning" text=s(e, "message")/> }).collect_view()}
                    {(alerts.is_empty() && v["error"].is_null()).then(|| view! { <Banner variant="info" text=t("edit.no_alert").to_string()/> })}
                    {alerts.into_iter().take(20).map(|a| view! {
                        <details class="card">
                            <summary class="card-head" style="cursor: pointer"><Dot variant="error".to_string()/><span class="label fill truncate">{s(&a, "title")}</span><span class="supporting secondary">{format!("{} match", arr(&a, "matches").len())}</span></summary>
                            <pre class="code-block" style="margin: var(--spacing-3)">{s(&a, "body")}</pre>
                        </details>
                    }).collect_view()}
                    {(!arr(&v, "sample").is_empty()).then(|| view! {
                        <details>
                            <summary class="label" style="cursor: pointer">{t("edit.sample")}</summary>
                            <pre class="code-block mt-2">{serde_json::to_string_pretty(&v["sample"]).unwrap_or_default()}</pre>
                        </details>
                    })}
                }
}

/// What an analyst needs to run a hunt: the hypothesis, the investigation steps, the known false positives, the related
/// detection rules and the references, all from the rule's `omega:` block.
#[component]
fn HuntGuide(summary: Signal<Option<Value>>) -> impl IntoView {
    view! {
        {move || {
            let o = summary.get().map(|v| v["omega"].clone()).filter(|o| o.is_object());
            match o {
                None => view! { <p class="supporting secondary">{t("hunt.no_guide")}</p> }.into_any(),
                Some(o) => {
                    let list = |k: &str| o[k].as_array().map(|a| a.iter().map(|x| x.as_str().map(String::from).unwrap_or_else(|| x.to_string())).collect::<Vec<_>>()).unwrap_or_default();
                    let (steps, related, refs) = (list("investigation"), list("related"), list("references"));
                    view! {
                        <div class="vstack gap-3">
                            <div class="hstack gap-2 wrap">
                                <Badge label=s(&o, "method") variant="teal".to_string()/>
                                {list("source").into_iter().map(|x| view! { <span class="token mono">{x}</span> }).collect_view()}
                            </div>
                            <div class="vstack"><span class="label">{t("hunt.hypothesis")}</span><span class="supporting">{s(&o, "hypothesis")}</span></div>
                            <div class="vstack"><span class="label">{t("hunt.investigation")}</span><ol class="supporting" style="padding-inline-start: var(--spacing-5); list-style: decimal">{steps.into_iter().map(|x| view! { <li>{x}</li> }).collect_view()}</ol></div>
                            <div class="vstack"><span class="label">{t("hunt.false_positives")}</span><span class="supporting">{s(&o, "false_positives")}</span></div>
                            {(!related.is_empty()).then(|| view! { <div class="vstack"><span class="label">{t("hunt.related")}</span><div class="hstack gap-1 wrap">{related.into_iter().map(|x| view! { <span class="token mono">{x}</span> }).collect_view()}</div></div> })}
                            {(!refs.is_empty()).then(|| view! { <div class="vstack"><span class="label">{t("hunt.references")}</span>{refs.into_iter().map(|x| { let h = x.clone(); view! { <span class="supporting truncate mono" title=h>{x}</span> } }).collect_view()}</div> })}
                        </div>
                    }.into_any()
                }
            }
        }}
    }
}

#[component]
pub(crate) fn HistoryPanel(path: RwSignal<String>, content: RwSignal<String>, saved: RwSignal<String>, #[prop(default = "/rule/restore")] restore_url: &'static str, on_restore: impl Fn(String) + Clone + Send + Sync + 'static) -> impl IntoView {
    let versions: RwSignal<Option<Vec<Value>>> = RwSignal::new(None);
    let picked: RwSignal<Option<(String, String)>> = RwSignal::new(None);
    // The tile is always shown: read again when another rule is opened and after each save.
    Effect::new(move |_| {
        saved.track();
        let p = path.get();
        picked.set(None);
        if p.is_empty() {
            return;
        }
        spawn_local(async move {
            let v = api::get(&format!("/rule/history?path={}", enc(&p))).await.map(|v| arr(&v, "versions")).unwrap_or_default();
            if path.try_get_untracked() == Some(p) {
                versions.try_set(Some(v));
            }
        });
    });
    let pick = move |id: String| {
        spawn_local(async move {
            if let Ok(v) = api::get(&format!("/rule/version?path={}&id={}", enc(&path.get_untracked()), enc(&id))).await {
                picked.set(Some((id, s(&v, "content"))));
            }
        })
    };
    let on_restore = StoredValue::new(on_restore);
    let restore = move |id: String| {
        spawn_local(async move {
            match api::post(restore_url, &json!({"path": path.get_untracked(), "id": id})).await {
                Ok(_) => {
                    ok_toast(t("edit.restored"));
                    if let Some((_, c)) = picked.get_untracked() {
                        on_restore.with_value(|f| f(c));
                    }
                    picked.set(None);
                }
                Err(e) => err_toast(e),
            }
        })
    };
    view! {
        {move || match versions.get() {
            None => view! { <Spinner/> }.into_any(),
            Some(v) if v.is_empty() => view! { <div class="supporting secondary">{t("edit.no_history")}</div> }.into_any(),
            Some(v) => v.into_iter().map(|x| {
                let id = s(&x, "id");
                let (id2, id3) = (id.clone(), id.clone());
                view! {
                    <div class="hstack gap-2" class:is-selected=move || picked.get().is_some_and(|p| p.0 == id2)>
                        <Icon name="history" size=16/>
                        <span class="fill"><span class="label">{s(&x, "action")}</span>" · "<span class="secondary supporting" title=when(&s(&x, "time"))>{ago(&s(&x, "time"))}</span></span>
                        <button class="btn ghost sm" on:click=move |_| pick(id3.clone())><Icon name="eye" size=14/>{t("edit.view")}</button>
                    </div>
                }
            }).collect_view().into_any(),
        }}
        {move || picked.get().map(|(id, text)| {
            let id2 = id.clone();
            view! {
                <hr class="divider"/>
                <div class="hstack gap-2"><span class="label fill">{format!("{} → {}", t("edit.version"), t("edit.current"))}</span>
                    <button class="btn sm primary admin-only" on:click=move |_| restore(id2.clone())><Icon name="history" size=14/>{t("edit.restore")}</button>
                </div>
                <Diff old=text new=content/>
            }
        })}
    }
}
