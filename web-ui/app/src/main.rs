//! Argus Alerter web UI front end: Leptos (client-side rendering), built to WebAssembly with Trunk.

mod api;
mod charts;
mod corr_tree;
mod editor;
mod i18n;
mod pages;
mod risk_view;
mod rule_form;
mod ui;

use i18n::{Lang, lang, t};
use leptos::prelude::*;
use leptos::task::spawn_local;
use leptos_router::components::{A, Route, Router, Routes};
use leptos_router::hooks::{use_location, use_navigate};
use leptos_router::path;
use serde_json::Value;
use std::sync::OnceLock;
use ui::{Icon, Toasts};
use wasm_bindgen::JsCast;
use wasm_bindgen::prelude::Closure;

fn main() {
    console_error_panic_hook::set_once();
    // The global signals are created here, outside any reactive owner, so no unmounted view can dispose them.
    let _ = (api::authed(), api::me(), i18n::lang(), mode(), live(), draft(), ui::toasts());
    pages::docs::init();
    leptos::mount::mount_to_body(App);
}

/// Display mode: `system`, `light` or `dark`, kept in localStorage.
pub fn mode() -> RwSignal<String> {
    static S: OnceLock<RwSignal<String>> = OnceLock::new();
    *S.get_or_init(|| RwSignal::new(storage_get("argus-mode").unwrap_or_else(|| "system".into())))
}

pub fn storage_get(k: &str) -> Option<String> {
    window().local_storage().ok().flatten()?.get_item(k).ok().flatten()
}

pub fn storage_set(k: &str, v: &str) {
    if let Some(s) = window().local_storage().ok().flatten() {
        let _ = s.set_item(k, v);
    }
}

/// The live feed of the docs the daemon writes back: whether the stream is open and the alerts not seen yet.
#[derive(Clone, Copy)]
pub struct Live {
    pub connected: RwSignal<bool>,
    /// Alerts still to triage, counted by the server like the default view of the Alerts page.
    pub todo: RwSignal<u64>,
}

pub fn live() -> Live {
    static S: OnceLock<Live> = OnceLock::new();
    *S.get_or_init(|| Live { connected: RwSignal::new(false), todo: RwSignal::new(0) })
}

pub fn refresh_todo() {
    spawn_local(async {
        if let Ok(v) = api::get("/alerts?size=0&from=now-24h&triage=new").await {
            live().todo.set(v["total"].as_u64().unwrap_or(0));
        }
    });
}

/// A new alert is searchable a moment after its live event, and they come in bursts: one count a few seconds later.
fn refresh_todo_soon() {
    thread_local!(static QUEUED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) });
    if !QUEUED.replace(true) {
        set_timeout(|| { QUEUED.set(false); refresh_todo() }, std::time::Duration::from_secs(3));
    }
}

/// A rule text handed to the editor of a new rule (from the Sigma converter or a template).
pub fn draft() -> RwSignal<Option<String>> {
    static S: OnceLock<RwSignal<Option<String>>> = OnceLock::new();
    *S.get_or_init(|| RwSignal::new(None))
}

fn connect_live() {
    let Ok(es) = web_sys::EventSource::new("/api/v1/events") else { return };
    let l = live();
    let on_open = Closure::<dyn FnMut()>::new(move || l.connected.set(true));
    es.set_onopen(Some(on_open.as_ref().unchecked_ref()));
    on_open.forget();
    let on_err = Closure::<dyn FnMut()>::new(move || l.connected.set(false));
    es.set_onerror(Some(on_err.as_ref().unchecked_ref()));
    on_err.forget();
    let on_msg = Closure::<dyn FnMut(web_sys::MessageEvent)>::new(move |e: web_sys::MessageEvent| {
        let Some(text) = e.data().as_string() else { return };
        let Ok(v) = serde_json::from_str::<Value>(&text) else { return };
        if v["kind"] == "alert" {
            // No toast: the count on the Alerts nav item says it.
            refresh_todo_soon();
        }
        if v["kind"] == "error" {
            ui::err_toast(v["doc"]["message"].as_str().unwrap_or("error").chars().take(160).collect::<String>());
        }
    });
    es.set_onmessage(Some(on_msg.as_ref().unchecked_ref()));
    on_msg.forget();
}

#[component]
fn App() -> impl IntoView {
    // The language and the display mode are applied to <html>.
    Effect::new(move |_| {
        let root = document().document_element().expect("html");
        let m = mode().get();
        if m == "system" {
            let _ = root.remove_attribute("data-mode");
        } else {
            let _ = root.set_attribute("data-mode", &m);
        }
        let _ = root.set_attribute("lang", if lang().get() == Lang::Fr { "fr" } else { "en" });
    });
    // In the Android app, the native tab bar is the navigation: the page hides its own drawer.
    if window().navigator().user_agent().unwrap_or_default().contains("ArgusAndroid") {
        let _ = document().document_element().expect("html").set_attribute("data-app", "android");
    }
    spawn_local(async {
        match api::ui("session", None).await {
            Ok(v) => api::set_session(&v),
            Err(_) => api::authed().set(Some(false)),
        }
    });
    let started = RwSignal::new(false);
    Effect::new(move |_| {
        if api::authed().get() == Some(true) && !started.get_untracked() {
            started.set(true);
            connect_live();
        }
    });
    view! {
        <Router>
            {move || match api::authed().get() {
                None => view! { <div class="login"><ui::Spinner/></div> }.into_any(),
                Some(false) => view! { <pages::login::Login/> }.into_any(),
                Some(true) if api::me().with(|m| m.must_change) => view! { <pages::account::ForcedPassword/> }.into_any(),
                Some(true) => view! { <Shell/> }.into_any(),
            }}
            <Toasts/>
        </Router>
    }
}

struct NavItem {
    href: &'static str,
    icon: &'static str,
    label: &'static str,
    /// Shown to admins only (the server refuses the page to a viewer anyway).
    admin: bool,
}

const NAV: [(&str, &[NavItem]); 4] = [
    ("nav.monitor", &[
        NavItem { href: "/", icon: "dashboard", label: "nav.dashboard", admin: false },
        NavItem { href: "/alerts", icon: "bell", label: "nav.alerts", admin: false },
        NavItem { href: "/cases", icon: "folder", label: "nav.cases", admin: false },
        NavItem { href: "/silences", icon: "bell-off", label: "nav.silences", admin: false },
        NavItem { href: "/llm", icon: "sparkles", label: "nav.llm", admin: false },
    ]),
    ("nav.detect", &[
        NavItem { href: "/rules", icon: "rules", label: "nav.rules", admin: false },
        NavItem { href: "/playbooks", icon: "book", label: "nav.playbooks", admin: false },
        NavItem { href: "/hunting", icon: "crosshair", label: "nav.hunting", admin: false },
        NavItem { href: "/attack", icon: "target", label: "nav.attack", admin: false },
        NavItem { href: "/sigma", icon: "code", label: "nav.sigma", admin: false },
    ]),
    ("nav.operate", &[
        NavItem { href: "/health", icon: "activity", label: "nav.health", admin: false },
        NavItem { href: "/config", icon: "settings", label: "nav.config", admin: true },
        NavItem { href: "/users", icon: "users", label: "nav.users", admin: true },
    ]),
    ("nav.help", &[
        NavItem { href: "/docs", icon: "help", label: "nav.docs", admin: false },
    ]),
];

/// Title key and subtitle key of the page at `path`.
fn page_title(path: &str) -> (&'static str, &'static str) {
    match path {
        "/" => ("nav.dashboard", "sub.dashboard"),
        "/alerts/exception" => ("exc.title", "exc.sub"),
        p if p.starts_with("/alerts") => ("nav.alerts", "sub.alerts"),
        "/cases/view" => ("case.one", "sub.case"),
        p if p.starts_with("/cases") => ("nav.cases", "sub.cases"),
        p if p.starts_with("/silences") => ("nav.silences", "sub.silences"),
        p if p.starts_with("/llm") => ("nav.llm", "sub.llm"),
        "/rules/edit" => ("rules.edit", "sub.edit"),
        "/rules/new" => ("rules.new", "sub.new"),
        p if p.starts_with("/rules") => ("nav.rules", "sub.rules"),
        "/playbooks/view" => ("pbs.one", "sub.playbook"),
        "/playbooks/edit" => ("pbs.edit", "sub.playbook_edit"),
        "/playbooks/new" => ("pbs.new", "sub.playbook_edit"),
        p if p.starts_with("/playbooks") => ("nav.playbooks", "sub.playbooks"),
        p if p.starts_with("/hunting") => ("nav.hunting", "sub.hunting"),
        p if p.starts_with("/attack") => ("nav.attack", "sub.attack"),
        p if p.starts_with("/sigma") => ("nav.sigma", "sub.sigma"),
        p if p.starts_with("/health") => ("nav.health", "sub.health"),
        p if p.starts_with("/config") => ("nav.config", "sub.config"),
        p if p.starts_with("/users") => ("nav.users", "sub.users"),
        p if p.starts_with("/docs") => ("nav.docs", "sub.docs"),
        _ => ("notfound", "notfound"),
    }
}

#[component]
fn Shell() -> impl IntoView {
    let collapsed = RwSignal::new(storage_get("argus-nav") == Some("collapsed".into()));
    let palette = RwSignal::new(false);
    let location = use_location();
    let path = move || location.pathname.get();
    // Ctrl/Cmd + K opens the command palette.
    let handle = window_event_listener(leptos::ev::keydown, move |e| {
        if (e.ctrl_key() || e.meta_key()) && e.key().eq_ignore_ascii_case("k") {
            e.prevent_default();
            palette.update(|p| *p = !*p);
        }
    });
    on_cleanup(move || handle.remove());
    let l = live();
    // Also on each page change and every minute: triage done elsewhere (phone, other tab) has no live event.
    Effect::new(move |_| {
        path();
        refresh_todo();
    });
    let timer = set_interval_with_handle(refresh_todo, std::time::Duration::from_secs(60)).ok();
    on_cleanup(move || if let Some(t) = timer { t.clear() });
    let account = RwSignal::new(false);
    // Small screens: the side nav is a drawer, closed again by any navigation.
    let menu = RwSignal::new(false);
    Effect::new(move |_| {
        path();
        menu.set(false);
    });
    let logout = move |_| {
        spawn_local(async {
            let _ = api::ui("logout", Some(&serde_json::json!({}))).await;
            api::authed().set(Some(false));
        })
    };
    view! {
        <div class="shell" class:is-collapsed=move || collapsed.get()>
            <nav class="sidenav" class:is-open=move || menu.get() aria-label=move || t("nav.main")>
                <div class="brand">
                    <img class="brand-logo" src="/argus.svg" alt=""/>
                    <div class="brand-text vstack">
                        <span class="brand-name">"Argus"</span>
                        <span class="brand-sub">{move || t("brand.sub")}</span>
                    </div>
                </div>
                {NAV
                    .iter()
                    .map(|(section, items)| {
                        view! {
                            <div class="nav-section">{move || t(section)}</div>
                            {items
                                .iter()
                                .map(|it| {
                                    let badge = (it.href == "/alerts").then(|| view! {
                                        <Show when=move || { l.todo.get() > 0 }>
                                            <span class="count badge error">{move || l.todo.get()}</span>
                                        </Show>
                                    });
                                    view! {
                                        <A href=it.href exact={it.href == "/"} attr:class=if it.admin { "nav-item admin-only" } else { "nav-item" } attr:title=move || t(it.label)>
                                            <Icon name=it.icon/>
                                            <span class="nav-label">{move || t(it.label)}</span>
                                            {badge}
                                        </A>
                                    }
                                })
                                .collect_view()}
                        }
                    })
                    .collect_view()}
                <div class="nav-spacer"></div>
                <button class="nav-item btn ghost nav-collapse" style="justify-content: flex-start" on:click=move |_| {
                    collapsed.update(|c| *c = !*c);
                    storage_set("argus-nav", if collapsed.get_untracked() { "collapsed" } else { "open" });
                }>
                    <Icon name=if collapsed.get_untracked() { "chevron-right" } else { "chevron-left" }/>
                    <span class="nav-label">{move || t("nav.collapse")}</span>
                </button>
            </nav>
            <div class="nav-backdrop" class:is-open=move || menu.get() on:click=move |_| menu.set(false)></div>
            <div class="main">
                <header class="topbar">
                    <button class="btn ghost icon nav-toggle" aria-label=move || t("nav.open") on:click=move |_| menu.update(|m| *m = !*m)>
                        <Icon name="menu"/>
                    </button>
                    <div class="topbar-title">
                        <h1 class="h2 truncate">{move || t(page_title(&path()).0)}</h1>
                        <span class="supporting secondary truncate">{move || t(page_title(&path()).1)}</span>
                    </div>
                    <div class="topbar-actions">
                        <span class="hstack gap-2 supporting secondary" title=move || t("live.title")>
                            <ui::Dot variant=Signal::derive(move || if l.connected.get() { "success".to_string() } else { "error".to_string() }) pulsing=false/>
                            <span class="nav-label">{move || if l.connected.get() { t("live.on") } else { t("live.off") }}</span>
                        </span>
                        <button class="btn outline sm" on:click=move |_| palette.set(true)>
                            <Icon name="search" size=16/>
                            <span class="palette-label">{move || t("palette.open")}</span>
                            <span class="kbd">"Ctrl K"</span>
                        </button>
                        <button class="btn ghost icon topbar-pref" title=move || t("lang.switch") on:click=move |_| i18n::toggle()>
                            <span class="label supporting">{move || if lang().get() == Lang::Fr { "FR" } else { "EN" }}</span>
                        </button>
                        <button class="btn ghost icon topbar-pref" title=move || t("mode.switch") on:click=move |_| {
                            let next = match mode().get_untracked().as_str() { "system" => "dark", "dark" => "light", _ => "system" };
                            mode().set(next.into());
                            storage_set("argus-mode", next);
                        }>
                            {move || match mode().get().as_str() {
                                "dark" => view! { <Icon name="moon"/> }.into_any(),
                                "light" => view! { <Icon name="sun"/> }.into_any(),
                                _ => view! { <Icon name="pulse"/> }.into_any(),
                            }}
                        </button>
                        <button class="btn ghost sm account" title=move || t("account.title") on:click=move |_| account.set(true)>
                            <Icon name="user" size=16/>
                            <span class="nav-label">{move || api::me().get().user}</span>
                            {move || (!api::is_admin()).then(|| view! { <span class="badge info">{t("role.viewer")}</span> })}
                        </button>
                        <button class="btn ghost icon topbar-pref" title=move || t("logout") on:click=logout><Icon name="logout"/></button>
                    </div>
                </header>
                <main class="content">
                    <Routes fallback=|| view! { <ui::Empty icon="search" title=Signal::derive(|| t("notfound").to_string())/> }>
                        <Route path=path!("/") view=pages::dashboard::Dashboard/>
                        <Route path=path!("/alerts") view=pages::alerts::Alerts/>
                        <Route path=path!("/alerts/view") view=pages::alert_view::AlertPage/>
                        <Route path=path!("/alerts/exception") view=pages::exception::ExceptionPage/>
                        <Route path=path!("/cases") view=pages::cases::Cases/>
                        <Route path=path!("/cases/view") view=pages::cases::CaseView/>
                        <Route path=path!("/rules") view=|| view! { <pages::rules::Rules/> }/>
                        <Route path=path!("/rules/packs") view=|| view! { <pages::rules::Rules packs=true/> }/>
                        <Route path=path!("/rules/edit") view=|| view! { <pages::rule_edit::RuleEdit/> }/>
                        <Route path=path!("/rules/new") view=|| view! { <pages::rule_edit::RuleEdit/> }/>
                        <Route path=path!("/playbooks") view=pages::playbooks::Playbooks/>
                        <Route path=path!("/playbooks/view") view=pages::playbooks::PlaybookPage/>
                        <Route path=path!("/playbooks/edit") view=pages::playbook_edit::PlaybookEdit/>
                        <Route path=path!("/playbooks/new") view=pages::playbook_edit::PlaybookEdit/>
                        <Route path=path!("/hunting") view=pages::hunting::Hunting/>
                        <Route path=path!("/hunting/campaigns") view=pages::hunting::Campaigns/>
                        <Route path=path!("/hunting/planning") view=pages::hunting::Planning/>
                        <Route path=path!("/hunting/campaign") view=pages::hunting::CampaignView/>
                        <Route path=path!("/hunting/edit") view=|| view! { <pages::rule_edit::RuleEdit hunt=true/> }/>
                        <Route path=path!("/hunting/new") view=|| view! { <pages::rule_edit::RuleEdit hunt=true/> }/>
                        <Route path=path!("/silences") view=pages::silences::Silences/>
                        <Route path=path!("/health") view=pages::health::Health/>
                        <Route path=path!("/llm") view=pages::llm::LlmPage/>
                        <Route path=path!("/config") view=|| admin_only(pages::config::ConfigPage)/>
                        <Route path=path!("/users") view=|| admin_only(pages::account::Users)/>
                        <Route path=path!("/attack") view=pages::attack::Attack/>
                        <Route path=path!("/sigma") view=pages::sigma::Sigma/>
                        <Route path=path!("/docs") view=pages::docs::Docs/>
                        <Route path=path!("/docs/*any") view=pages::docs::Docs/>
                    </Routes>
                </main>
            </div>
        </div>
        <Palette open=palette/>
        <pages::account::AccountDialog open=account/>
    }
}

/// A page for admins; a viewer gets a short explanation instead.
fn admin_only<V: IntoView + 'static>(page: impl Fn() -> V + Send + Sync + 'static) -> impl IntoView {
    move || {
        if api::is_admin() {
            page().into_any()
        } else {
            view! { <ui::Empty icon="shield" title=Signal::derive(|| t("role.admin_only").to_string()) text=Signal::derive(|| t("role.admin_only_text").to_string())/> }.into_any()
        }
    }
}

/// Ctrl+K: go to a page or a rule, or run an action.
#[component]
fn Palette(open: RwSignal<bool>) -> impl IntoView {
    let query = RwSignal::new(String::new());
    let sel = RwSignal::new(0usize);
    let rules: RwSignal<Vec<(String, String)>> = RwSignal::new(vec![]);
    let navigate = use_navigate();
    Effect::new(move |_| {
        if open.get() {
            query.set(String::new());
            sel.set(0);
            pages::docs::ensure_index();
            spawn_local(async move {
                if let Ok(v) = api::get("/rules").await {
                    rules.set(ui::arr(&v, "rules").iter().map(|r| (ui::s(r, "name"), ui::s(r, "path"))).collect());
                }
            });
            set_timeout(|| {
                if let Some(el) = document().get_element_by_id("palette-input").and_then(|e| e.dyn_into::<web_sys::HtmlElement>().ok()) {
                    let _ = el.focus();
                }
            }, std::time::Duration::from_millis(30));
        }
    });
    // (icon, label, target): a target starting with ! is an action.
    let items = Memo::new(move |_| {
        let q = query.get().to_lowercase();
        let admin = api::is_admin();
        let mut out: Vec<(&'static str, String, String)> = NAV.iter().flat_map(|(_, it)| it.iter().filter(|i| admin || !i.admin).map(|i| (i.icon, t(i.label).to_string(), i.href.to_string()))).collect();
        if admin {
            out.push(("plus", t("rules.new").into(), "/rules/new".into()));
            out.push(("refresh", t("rules.reload").into(), "!reload".into()));
        }
        out.push(("moon", t("mode.switch").into(), "!mode".into()));
        out.push(("globe", t("lang.switch").into(), "!lang".into()));
        out.extend(rules.get().into_iter().map(|(n, p)| ("file", n, format!("/rules/edit?path={}", api::enc(&p)))));
        out.retain(|(_, l, _)| q.is_empty() || l.to_lowercase().contains(&q));
        out.truncate(12);
        if q.len() >= 2
            && let Some(idx) = pages::docs::index().get()
        {
            out.extend(pages::docs::search(&idx, &q, 6).into_iter().map(|h| ("help", format!("{}: {}", t("docs.in_docs"), h.title), h.url())));
        }
        out
    });
    let run = move |target: String| {
        open.set(false);
        match target.as_str() {
            "!reload" => spawn_local(async {
                match api::post("/reload", &serde_json::json!({})).await {
                    Ok(_) => ui::ok_toast(t("rules.reloaded")),
                    Err(e) => ui::err_toast(e),
                }
            }),
            "!mode" => {
                let next = if mode().get_untracked() == "dark" { "light" } else { "dark" };
                mode().set(next.into());
                storage_set("argus-mode", next);
            }
            "!lang" => i18n::toggle(),
            p => navigate(p, Default::default()),
        }
    };
    let run2 = run.clone();
    view! {
        <Show when=move || open.get()>
            <div class="scrim" on:click=move |_| open.set(false)>
                <div class="palette" role="dialog" aria-modal="true" on:click=|e| e.stop_propagation()>
                    <input id="palette-input" placeholder=move || t("palette.placeholder") prop:value=move || query.get()
                        on:input=move |e| { query.set(event_target_value(&e)); sel.set(0); }
                        on:keydown={
                            let run = run2.clone();
                            move |e| match e.key().as_str() {
                                "ArrowDown" => { e.prevent_default(); sel.update(|s| *s = (*s + 1).min(items.get_untracked().len().saturating_sub(1))); }
                                "ArrowUp" => { e.prevent_default(); sel.update(|s| *s = s.saturating_sub(1)); }
                                "Enter" => { if let Some(it) = items.get_untracked().get(sel.get_untracked()) { run(it.2.clone()); } }
                                "Escape" => open.set(false),
                                _ => {}
                            }
                        }/>
                    <ul role="listbox">
                        {
                            let run = run.clone();
                            move || items.get().into_iter().enumerate().map(|(i, (icon, label, target))| {
                                let run = run.clone();
                                view! {
                                    <li role="option" aria-selected=move || (sel.get() == i).to_string() on:mouseenter=move |_| sel.set(i) on:click=move |_| run(target.clone())>
                                        <Icon name=icon/><span class="fill truncate">{label}</span>
                                    </li>
                                }
                            }).collect_view()
                        }
                    </ul>
                </div>
            </div>
        </Show>
    }
}
