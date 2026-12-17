//! Sigma playground: a Sigma rule converted live into the ElastAlert options and the Query DSL it compiles to,
//! then imported as a rule or opened in the rule editor.

use crate::api;
use crate::editor::Editor;
use crate::i18n::t;
use crate::ui::{Banner, Icon, Spinner, copy, err_toast, ok_toast, s};
use leptos::prelude::*;
use leptos::task::spawn_local;
use leptos_router::hooks::use_navigate;
use serde_json::{Value, json};

const SAMPLE: &str = "title: Suspicious PowerShell download cradle\nid: 3b6ab547-8ec2-4991-b9d2-2b06702a48d7\nstatus: test\ndescription: PowerShell started with a download and execute pattern\nlogsource:\n  product: windows\n  category: process_creation\ndetection:\n  selection:\n    Image|endswith: '\\powershell.exe'\n    CommandLine|contains|all:\n      - 'Net.WebClient'\n      - 'DownloadString'\n  condition: selection\nlevel: high\ntags:\n  - attack.execution\n  - attack.t1059.001\n";

#[component]
pub fn Sigma() -> impl IntoView {
    let text = RwSignal::new(crate::storage_get("argus-sigma").unwrap_or_else(|| SAMPLE.to_string()));
    let pipelines = RwSignal::new(String::new());
    let index = RwSignal::new("logs-*".to_string());
    let out: RwSignal<Option<Value>> = RwSignal::new(None);
    let busy = RwSignal::new(false);
    let view_kind = RwSignal::new("yaml".to_string());
    let navigate = use_navigate();
    Effect::new(move |_| {
        let c = text.get();
        let p = pipelines.get();
        crate::storage_set("argus-sigma", &c);
        set_timeout(move || {
            if text.get_untracked() != c || pipelines.get_untracked() != p { return; }
            busy.set(true);
            spawn_local(async move {
                let pl: Vec<String> = p.split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect();
                let r = api::post("/sigma/convert", &json!({"content": c, "pipelines": pl})).await;
                out.set(Some(r.unwrap_or_else(|e| json!({"ok": false, "error": e}))));
                busy.set(false);
            });
        }, std::time::Duration::from_millis(500));
    });
    let ok = move || out.get().is_some_and(|o| o["ok"] == Value::Bool(true));
    let as_rule = move || {
        let o = out.get_untracked().unwrap_or(Value::Null);
        let title = serde_yaml_ng::from_str::<Value>(&text.get_untracked()).ok().map(|v| s(&v, "title")).filter(|x| !x.is_empty()).unwrap_or_else(|| "Sigma rule".into());
        let mut m = serde_json::Map::new();
        m.insert("name".into(), json!(title));
        if let Some(opts) = o["options"].as_object() {
            for (k, v) in opts {
                if k != "dsl" {
                    m.insert(k.clone(), v.clone());
                }
            }
        }
        m.entry("index").or_insert(json!(index.get_untracked()));
        m.insert("alert".into(), json!(["debug"]));
        serde_yaml_ng::to_string(&Value::Object(m)).unwrap_or_default()
    };
    let open_editor = move |_| {
        crate::draft().set(Some(as_rule()));
        navigate("/rules/new", Default::default());
    };
    let import = move |_| {
        let name = serde_yaml_ng::from_str::<Value>(&text.get_untracked()).ok().map(|v| s(&v, "title")).unwrap_or_default();
        let file: String = name.to_lowercase().chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '-' }).collect::<String>().trim_matches('-').to_string();
        let file = if file.is_empty() { "sigma-rule".into() } else { file };
        spawn_local(async move {
            match api::post("/rules/import", &json!({"files": [{"name": format!("{file}.yml"), "content": text.get_untracked()}], "index": index.get_untracked()})).await {
                Ok(v) => {
                    let r = &v["results"][0];
                    if r["ok"] == Value::Bool(true) { ok_toast(format!("{} {}", t("sigma.imported"), r["paths"][0].as_str().unwrap_or(""))) } else { err_toast(s(r, "error")) }
                }
                Err(e) => err_toast(e),
            }
        })
    };
    view! {
        <div class="page" style="max-width: none">
            <div class="grid" style="grid-template-columns: repeat(auto-fit, minmax(calc(var(--spacing-12) * 10), 1fr)); align-items: start">
                <div class="vstack gap-3">
                    <div class="hstack gap-2 wrap">
                        <h2 class="h4 fill">{move || t("sigma.input")}</h2>
                        <button class="btn ghost sm" on:click=move |_| text.set(SAMPLE.into())>{move || t("sigma.sample")}</button>
                    </div>
                    <Editor value=text label="Sigma".to_string() min_lines=26/>
                    <label class="field">
                        <span class="label">{move || t("sigma.pipelines")}</span>
                        <input class="input" placeholder="ecs_windows, sysmon" prop:value=move || pipelines.get() on:input=move |e| pipelines.set(event_target_value(&e))/>
                        <span class="hint">{move || t("sigma.pipelines_hint")}</span>
                    </label>
                    <label class="field">
                        <span class="label">{move || t("import.sigma_index")}</span>
                        <input class="input" prop:value=move || index.get() on:input=move |e| index.set(event_target_value(&e))/>
                    </label>
                </div>
                <div class="vstack gap-3">
                    <div class="hstack gap-2 wrap">
                        <h2 class="h4 fill">{move || t("sigma.output")}</h2>
                        {move || busy.get().then(|| view! { <Spinner/> })}
                        <crate::ui::Segmented options=vec![("yaml", "sigma.options"), ("dsl", "sigma.dsl")] value=view_kind/>
                    </div>
                    {move || out.get().map(|o| if o["ok"] == Value::Bool(true) {
                        let shown = if view_kind.get() == "dsl" { serde_json::to_string_pretty(&o["options"]["dsl"]).unwrap_or_default() } else { s(&o, "yaml") };
                        let c = shown.clone();
                        view! {
                            <div class="vstack gap-2">
                                <pre class="code-block" style="max-height: 70vh">{shown}</pre>
                                <div class="hstack gap-2 wrap">
                                    <button class="btn outline sm" on:click=move |_| copy(&c)><Icon name="copy" size=16/>{t("copy")}</button>
                                </div>
                            </div>
                        }.into_any()
                    } else {
                        view! { <Banner variant="error" text=s(&o, "error")/> }.into_any()
                    })}
                    <div class="card card-pad vstack gap-3">
                        <span class="label">{move || t("sigma.use")}</span>
                        <span class="supporting secondary">{move || t("sigma.use_text")}</span>
                        <div class="hstack gap-2 wrap">
                            <button class="btn primary" disabled=move || !ok() on:click=open_editor><Icon name="edit" size=16/>{move || t("sigma.to_editor")}</button>
                            <button class="btn outline admin-only" disabled=move || !ok() on:click=import><Icon name="upload" size=16/>{move || t("sigma.import")}</button>
                        </div>
                    </div>
                </div>
            </div>
        </div>
    }
}
