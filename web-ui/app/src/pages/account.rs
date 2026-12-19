//! Accounts: change one's own password (forced after a temporary one), and the user list for admins.

use crate::api;
use crate::i18n::{self, Lang, lang, t};
use crate::ui::{Banner, Badge, Dialog, Empty, Icon, Segmented, err_toast, ok_toast, s, state_view};
use leptos::prelude::*;
use leptos::task::spawn_local;
use serde_json::{Value, json};

const MIN_PASSWORD: usize = 10;

/// Current password, new password twice. `on_done` runs once the server took the new one.
#[component]
fn PasswordForm(#[prop(into)] submit_label: Signal<String>, on_done: impl Fn() + Send + Sync + Copy + 'static) -> impl IntoView {
    let current = RwSignal::new(String::new());
    let new = RwSignal::new(String::new());
    let again = RwSignal::new(String::new());
    let error = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let problem = move || {
        let n = new.get();
        if n.is_empty() {
            None
        } else if n.chars().count() < MIN_PASSWORD {
            Some(t("account.too_short"))
        } else if !again.get().is_empty() && again.get() != n {
            Some(t("account.mismatch"))
        } else if n == current.get() {
            Some(t("account.same"))
        } else {
            None
        }
    };
    let ready = move || !current.get().is_empty() && new.get().chars().count() >= MIN_PASSWORD && again.get() == new.get() && new.get() != current.get();
    let submit = move |e: leptos::ev::SubmitEvent| {
        e.prevent_default();
        if !ready() {
            return;
        }
        busy.set(true);
        error.set(None);
        spawn_local(async move {
            match api::ui("password", Some(&json!({"current": current.get_untracked(), "new": new.get_untracked()}))).await {
                Ok(v) => {
                    for s in [current, new, again] {
                        s.set(String::new());
                    }
                    api::set_session(&v);
                    ok_toast(t("account.changed"));
                    on_done();
                }
                Err(e) => error.set(Some(e)),
            }
            busy.set(false);
        });
    };
    view! {
        <form class="vstack gap-4" on:submit=submit>
            <input type="text" name="username" autocomplete="username" hidden prop:value=move || api::me().get().user/>
            <label class="field">
                <span class="label">{move || t("account.current")}</span>
                <input class="input" type="password" autocomplete="current-password" required prop:value=move || current.get() on:input=move |e| current.set(event_target_value(&e))/>
            </label>
            <label class="field">
                <span class="label">{move || t("account.new")}</span>
                <input class="input" type="password" autocomplete="new-password" required minlength=MIN_PASSWORD prop:value=move || new.get() on:input=move |e| new.set(event_target_value(&e))/>
                <span class="hint">{move || t("account.rule")}</span>
            </label>
            <label class="field">
                <span class="label">{move || t("account.again")}</span>
                <input class="input" type="password" autocomplete="new-password" required prop:value=move || again.get() on:input=move |e| again.set(event_target_value(&e))/>
            </label>
            {move || problem().map(|p| view! { <span class="supporting" style="color: var(--color-text-error)">{p}</span> })}
            {move || error.get().map(|e| view! { <Banner variant="error" text=e/> })}
            <button class="btn primary" type="submit" disabled=move || !ready() || busy.get()>{move || submit_label.get()}</button>
        </form>
    }
}

/// After a sign-in with a temporary password: choose a new one before anything else.
#[component]
pub fn ForcedPassword() -> impl IntoView {
    let logout = move |_| {
        spawn_local(async {
            let _ = api::ui("logout", Some(&json!({}))).await;
            api::authed().set(Some(false));
        })
    };
    view! {
        <div class="login">
            <div class="card login-card">
                <div class="hstack gap-3">
                    <img class="brand-logo lg" src="/argus.svg" alt=""/>
                    <div class="vstack fill">
                        <span class="brand-name">"Argus"</span>
                        <span class="supporting secondary">{move || api::me().get().user}</span>
                    </div>
                    <button type="button" class="btn ghost sm" on:click=move |_| i18n::toggle()>{move || if lang().get() == Lang::Fr { "EN" } else { "FR" }}</button>
                </div>
                <div class="vstack gap-1">
                    <h1 class="h2">{move || t("account.forced_title")}</h1>
                    <p class="secondary supporting">{move || t("account.forced_text")}</p>
                </div>
                <PasswordForm submit_label=Signal::derive(|| t("account.change").to_string()) on_done=|| {}/>
                <button class="btn ghost sm" on:click=logout>{move || t("logout")}</button>
            </div>
        </div>
    }
}

/// The topbar account button: who is signed in, with which role, and a password change.
#[component]
pub fn AccountDialog(open: RwSignal<bool>) -> impl IntoView {
    // Language and theme: in the top bar on a large screen, here on a phone (where the top bar has no room for them).
    let lang_v = RwSignal::new(if lang().get_untracked() == Lang::Fr { "fr".to_string() } else { "en".to_string() });
    Effect::new(move |_| {
        let want = if lang_v.get() == "fr" { Lang::Fr } else { Lang::En };
        if lang().get_untracked() != want {
            i18n::toggle();
        }
    });
    Effect::new(move |_| {
        lang_v.set(if lang().get() == Lang::Fr { "fr".into() } else { "en".into() });
    });
    let mode = crate::mode();
    Effect::new(move |prev: Option<()>| {
        let m = mode.get();
        if prev.is_some() {
            crate::storage_set("argus-mode", &m);
        }
    });
    let logout = move |_| {
        spawn_local(async {
            let _ = api::ui("logout", Some(&json!({}))).await;
            api::authed().set(Some(false));
        })
    };
    view! {
        <Dialog title=Signal::derive(|| t("account.title").to_string()) open=open>
            <div class="vstack gap-4">
                <dl class="kv">
                    <dt>{move || t("users.name")}</dt><dd class="mono">{move || api::me().get().user}</dd>
                    <dt>{move || t("users.role")}</dt><dd>{move || role_badge(&api::me().get().role)}</dd>
                </dl>
                <div class="account-prefs vstack gap-3">
                    <h3 class="h4">{move || t("account.prefs")}</h3>
                    <div class="pref-row">
                        <span class="label">{move || t("account.lang")}</span>
                        <Segmented options=vec![("fr", "lang.fr"), ("en", "lang.en")] value=lang_v/>
                    </div>
                    <div class="pref-row">
                        <span class="label">{move || t("account.theme")}</span>
                        <Segmented options=vec![("system", "mode.system"), ("light", "mode.light"), ("dark", "mode.dark")] value=mode/>
                    </div>
                    <button class="btn outline account-logout" on:click=logout><Icon name="logout" size=16/>{move || t("logout")}</button>
                </div>
                <h3 class="h4">{move || t("account.change")}</h3>
                <PasswordForm submit_label=Signal::derive(|| t("account.change").to_string()) on_done=move || open.set(false)/>
            </div>
        </Dialog>
    }
}

fn role_badge(role: &str) -> impl IntoView + use<> {
    let (key, variant) = if role == "admin" { ("role.admin", "purple") } else { ("role.viewer", "info") };
    view! { <Badge label=t(key).to_string() variant=variant.to_string()/> }
}

fn date(secs: f64) -> String {
    if secs <= 0.0 { "—".into() } else { crate::ui::when(&js_sys::Date::new(&(secs * 1000.0).into()).to_iso_string().as_string().unwrap_or_default()) }
}

/// Admins: service accounts, a permanent read-only API key each for a script or another system.
#[component]
fn ServiceAccounts() -> impl IntoView {
    let list = api::Loader::new();
    let fetch = move || {
        spawn_local(async move { list.data.set(Some(api::ui("services", None).await)) });
    };
    fetch();
    let add_open = RwSignal::new(false);
    let name = RwSignal::new(String::new());
    let error = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    // (name, key) of the key just made, shown once.
    let shown: RwSignal<Option<(String, String)>> = RwSignal::new(None);
    let shown_open = RwSignal::new(false);
    let rotate: RwSignal<Option<String>> = RwSignal::new(None);
    let rotate_open = RwSignal::new(false);
    let remove: RwSignal<Option<String>> = RwSignal::new(None);
    let remove_open = RwSignal::new(false);
    Effect::new(move |_| {
        if add_open.get() {
            name.set(String::new());
            error.set(None);
        }
    });
    let create = move || {
        busy.set(true);
        error.set(None);
        spawn_local(async move {
            let n = name.get_untracked().trim().to_string();
            match api::ui("services", Some(&json!({"name": n}))).await {
                Ok(v) => {
                    shown.set(Some((n, s(&v, "key"))));
                    add_open.set(false);
                    shown_open.set(true);
                    fetch();
                }
                Err(e) => error.set(Some(e)),
            }
            busy.set(false);
        });
    };
    let do_rotate = move || {
        let Some(n) = rotate.get_untracked() else { return };
        spawn_local(async move {
            match api::ui_send("PUT", &format!("services/{}", api::enc(&n)), &json!({})).await {
                Ok(v) => {
                    shown.set(Some((n, s(&v, "key"))));
                    shown_open.set(true);
                    fetch();
                }
                Err(e) => err_toast(e),
            }
            rotate_open.set(false);
        });
    };
    let do_remove = move || {
        let Some(n) = remove.get_untracked() else { return };
        spawn_local(async move {
            match api::ui_send("DELETE", &format!("services/{}", api::enc(&n)), &json!({})).await {
                Ok(_) => ok_toast(t("svc.deleted")),
                Err(e) => err_toast(e),
            }
            remove_open.set(false);
            fetch();
        });
    };
    view! {
        <div class="card">
            <div class="card-head">
                <div class="vstack fill">
                    <h2 class="h4">{move || t("svc.title")}</h2>
                    <span class="supporting secondary">{move || t("svc.help")}</span>
                </div>
                <button class="btn primary" on:click=move |_| add_open.set(true)><Icon name="plus" size=16/>{move || t("svc.add")}</button>
            </div>
            {move || state_view(&list)}
            {move || {
                let items: Vec<Value> = list.ok().map(|v| crate::ui::arr(&v, "services")).unwrap_or_default();
                if list.ok().is_some() && items.is_empty() {
                    return view! { <Empty icon="shield" title=Signal::derive(|| t("svc.none").to_string())/> }.into_any();
                }
                view! {
                    <div class="table-wrap">
                        <table class="table">
                            <thead><tr>
                                <th>{t("users.name")}</th>
                                <th>{t("svc.key")}</th>
                                <th>{t("users.created")}</th>
                                <th>{t("svc.created_by")}</th>
                                <th>{t("svc.last_used")}</th>
                                <th></th>
                            </tr></thead>
                            <tbody>
                                {items.into_iter().map(|x| {
                                    let n = s(&x, "name");
                                    let (n1, n2) = (n.clone(), n.clone());
                                    view! {
                                        <tr>
                                            <td><span class="hstack gap-2"><Icon name="shield" size=16/><span class="label mono">{n}</span></span></td>
                                            <td class="mono secondary">{format!("{}…", s(&x, "prefix"))}</td>
                                            <td class="secondary">{date(x["created"].as_f64().unwrap_or(0.0))}</td>
                                            <td class="secondary">{s(&x, "created_by")}</td>
                                            <td class="secondary">{match x["last_used"].as_f64() { Some(u) => date(u), None => t("svc.never").to_string() }}</td>
                                            <td style="text-align: end">
                                                <span class="hstack gap-1" style="justify-content: flex-end">
                                                    <button class="btn ghost sm" title=t("svc.rotate") on:click=move |_| { rotate.set(Some(n1.clone())); rotate_open.set(true); }><Icon name="refresh" size=14/>{t("svc.rotate")}</button>
                                                    <button class="btn ghost icon sm" title=t("delete") aria-label=t("delete") on:click=move |_| { remove.set(Some(n2.clone())); remove_open.set(true); }><Icon name="trash" size=16/></button>
                                                </span>
                                            </td>
                                        </tr>
                                    }
                                }).collect_view()}
                            </tbody>
                        </table>
                    </div>
                }.into_any()
            }}
        </div>
        <Dialog title=Signal::derive(|| t("svc.add").to_string()) open=add_open
            footer=move || view! {
                <button class="btn ghost" on:click=move |_| add_open.set(false)>{t("cancel")}</button>
                <button class="btn primary" disabled=move || busy.get() || name.get().trim().is_empty() on:click=move |_| create()><Icon name="plus" size=16/>{t("svc.add")}</button>
            }>
            <div class="vstack gap-4">
                <label class="field">
                    <span class="label">{t("users.name")}</span>
                    <input class="input" autocomplete="off" autocapitalize="none" spellcheck="false" prop:value=move || name.get() on:input=move |e| name.set(event_target_value(&e))/>
                    <span class="hint">{t("users.name_hint")}</span>
                </label>
                {move || error.get().map(|e| view! { <Banner variant="error" text=e/> })}
            </div>
        </Dialog>
        <Dialog title=Signal::derive(move || shown.with(|k| k.as_ref().map(|(n, _)| format!("{} · {n}", t("svc.key"))).unwrap_or_default())) open=shown_open
            footer=move || view! { <button class="btn primary" on:click=move |_| shown_open.set(false)>{t("close")}</button> }>
            {move || shown.get().map(|(_, key)| {
                let k = key.clone();
                let origin = window().location().origin().unwrap_or_default();
                let example = format!("curl -H \"Authorization: Bearer {key}\" {origin}/api/v1/alerts?size=10");
                let ex = example.clone();
                view! {
                    <div class="vstack gap-3">
                        <p>{t("svc.key_text")}</p>
                        <div class="hstack gap-2">
                            <code class="mono fill temp-password" style="overflow-wrap: anywhere">{key}</code>
                            <button class="btn outline sm" on:click=move |_| crate::ui::copy(&k)><Icon name="copy" size=16/>{t("copy")}</button>
                        </div>
                        <span class="label">{t("svc.example")}</span>
                        <pre class="code-block">{example}</pre>
                        <button class="btn outline sm" style="align-self: flex-start" on:click=move |_| crate::ui::copy(&ex)><Icon name="copy" size=16/>{t("copy")}</button>
                    </div>
                }
            })}
        </Dialog>
        <Dialog title=Signal::derive(move || format!("{} {} ?", t("svc.rotate"), rotate.get().unwrap_or_default())) open=rotate_open
            footer=move || view! {
                <button class="btn ghost" on:click=move |_| rotate_open.set(false)>{t("cancel")}</button>
                <button class="btn primary" on:click=move |_| do_rotate()><Icon name="refresh" size=16/>{t("svc.rotate")}</button>
            }>
            <p>{move || t("svc.rotate_text")}</p>
        </Dialog>
        <Dialog title=Signal::derive(move || format!("{} {} ?", t("users.delete_title"), remove.get().unwrap_or_default())) open=remove_open
            footer=move || view! {
                <button class="btn ghost" on:click=move |_| remove_open.set(false)>{t("cancel")}</button>
                <button class="btn danger" on:click=move |_| do_remove()><Icon name="trash" size=16/>{t("delete")}</button>
            }>
            <p>{move || t("svc.delete_text")}</p>
        </Dialog>
    }
}

/// Admins: the accounts, their role and sessions; add, change the role, reset the password, delete.
#[component]
pub fn Users() -> impl IntoView {
    let list = api::Loader::new();
    let fetch = move || {
        list.loading.set(true);
        spawn_local(async move {
            list.data.set(Some(api::ui("users", None).await));
            list.loading.set(false);
        });
    };
    fetch();
    let add_open = RwSignal::new(false);
    let reset: RwSignal<Option<(String, String)>> = RwSignal::new(None);
    let reset_open = RwSignal::new(false);
    let remove: RwSignal<Option<String>> = RwSignal::new(None);
    let remove_open = RwSignal::new(false);

    let set_role = move |name: String, role: String| {
        spawn_local(async move {
            match api::ui_send("PUT", &format!("users/{}", api::enc(&name)), &json!({"role": role})).await {
                Ok(_) => ok_toast(t("users.saved")),
                Err(e) => err_toast(e),
            }
            fetch();
        })
    };
    let do_remove = move || {
        let Some(name) = remove.get_untracked() else { return };
        spawn_local(async move {
            match api::ui_send("DELETE", &format!("users/{}", api::enc(&name)), &json!({})).await {
                Ok(_) => ok_toast(t("users.deleted")),
                Err(e) => err_toast(e),
            }
            remove_open.set(false);
            fetch();
        })
    };
    let do_reset = move || {
        let Some((name, _)) = reset.get_untracked() else { return };
        let pw = crate::ui::random_password(16);
        let p2 = pw.clone();
        spawn_local(async move {
            match api::ui_send("PUT", &format!("users/{}", api::enc(&name)), &json!({"password": p2})).await {
                Ok(_) => reset.set(Some((name, pw))),
                Err(e) => {
                    err_toast(e);
                    reset_open.set(false);
                }
            }
            fetch();
        })
    };
    let me = move || api::me().get().user;

    view! {
        <div class="page">
            <div class="card">
                <div class="card-head">
                    <div class="vstack fill">
                        <h2 class="h4">{move || t("nav.users")}</h2>
                        <span class="supporting secondary">{move || t("users.help")}</span>
                    </div>
                    <button class="btn ghost icon" title=move || t("refresh") on:click=move |_| fetch()><Icon name="refresh"/></button>
                    <button class="btn primary" on:click=move |_| add_open.set(true)><Icon name="plus" size=16/>{move || t("users.add")}</button>
                </div>
                {move || state_view(&list)}
                {move || {
                    let users: Vec<Value> = list.ok().map(|v| crate::ui::arr(&v, "users")).unwrap_or_default();
                    if list.ok().is_some() && users.is_empty() {
                        return view! { <Empty icon="users" title=Signal::derive(|| t("users.none").to_string())/> }.into_any();
                    }
                    view! {
                        <div class="table-wrap">
                            <table class="table">
                                <thead><tr>
                                    <th>{t("users.name")}</th>
                                    <th>{t("users.role")}</th>
                                    <th>{t("users.status")}</th>
                                    <th>{t("users.sessions")}</th>
                                    <th>{t("users.created")}</th>
                                    <th>{t("users.password_changed")}</th>
                                    <th></th>
                                </tr></thead>
                                <tbody>
                                    {users.into_iter().map(|u| {
                                        let name = s(&u, "name");
                                        let role = s(&u, "role");
                                        let is_me = name == me();
                                        let (n1, n2, n3) = (name.clone(), name.clone(), name.clone());
                                        view! {
                                            <tr>
                                                <td><span class="hstack gap-2"><Icon name="user" size=16/><span class="label mono">{name.clone()}</span>{is_me.then(|| view! { <Badge label=t("users.you").to_string() variant="teal".to_string()/> })}</span></td>
                                                <td>
                                                    <select class="select sm" aria-label=t("users.role") disabled=is_me on:change=move |e| set_role(n1.clone(), event_target_value(&e))>
                                                        <option value="admin" selected=role == "admin">{t("role.admin")}</option>
                                                        <option value="viewer" selected=role == "viewer">{t("role.viewer")}</option>
                                                    </select>
                                                </td>
                                                <td>{if u["must_change"] == Value::Bool(true) { view! { <Badge label=t("users.temporary").to_string() variant="warning".to_string()/> }.into_any() } else { view! { <span class="secondary">{t("users.active")}</span> }.into_any() }}</td>
                                                <td class="num">{u["sessions"].as_u64().unwrap_or(0)}</td>
                                                <td class="secondary">{date(u["created"].as_f64().unwrap_or(0.0))}</td>
                                                <td class="secondary">{date(u["password_changed"].as_f64().unwrap_or(0.0))}</td>
                                                <td style="text-align: end">
                                                    <span class="hstack gap-1" style="justify-content: flex-end">
                                                        <button class="btn ghost sm" disabled=is_me title=t("users.reset") on:click=move |_| { reset.set(Some((n2.clone(), String::new()))); reset_open.set(true); }><Icon name="history" size=14/>{t("users.reset")}</button>
                                                        <button class="btn ghost icon sm" disabled=is_me title=t("delete") aria-label=t("delete") on:click=move |_| { remove.set(Some(n3.clone())); remove_open.set(true); }><Icon name="trash" size=16/></button>
                                                    </span>
                                                </td>
                                            </tr>
                                        }
                                    }).collect_view()}
                                </tbody>
                            </table>
                        </div>
                    }.into_any()
                }}
            </div>
            <ServiceAccounts/>
            <div class="card pad-4">
                <div class="vstack gap-2">
                    <h3 class="h4">{move || t("users.roles")}</h3>
                    <div class="hstack gap-2">{role_badge("admin")}<span class="supporting">{move || t("users.admin_text")}</span></div>
                    <div class="hstack gap-2">{role_badge("viewer")}<span class="supporting">{move || t("users.viewer_text")}</span></div>
                </div>
            </div>
        </div>
        <AddUser open=add_open on_done=fetch/>
        <Dialog title=Signal::derive(move || reset.with(|r| r.as_ref().map(|(n, _)| format!("{} · {n}", t("users.reset"))).unwrap_or_default())) open=reset_open
            footer=move || view! {
                {move || if reset.with(|r| r.as_ref().is_some_and(|(_, p)| p.is_empty())) {
                    view! {
                        <button class="btn ghost" on:click=move |_| reset_open.set(false)>{t("cancel")}</button>
                        <button class="btn primary" on:click=move |_| do_reset()>{t("users.reset")}</button>
                    }.into_any()
                } else {
                    view! { <button class="btn primary" on:click=move |_| reset_open.set(false)>{t("close")}</button> }.into_any()
                }}
            }>
            {move || match reset.get() {
                Some((_, pw)) if pw.is_empty() => view! { <p>{t("users.reset_text")}</p> }.into_any(),
                Some((_, pw)) => view! { <TemporaryPassword password=pw/> }.into_any(),
                None => ().into_any(),
            }}
        </Dialog>
        <Dialog title=Signal::derive(move || format!("{} {} ?", t("users.delete_title"), remove.get().unwrap_or_default())) open=remove_open
            footer=move || view! {
                <button class="btn ghost" on:click=move |_| remove_open.set(false)>{t("cancel")}</button>
                <button class="btn danger" on:click=move |_| do_remove()><Icon name="trash" size=16/>{t("delete")}</button>
            }>
            <p>{move || t("users.delete_text")}</p>
        </Dialog>
    }
}

/// A password shown once, to hand over to the user.
#[component]
fn TemporaryPassword(password: String) -> impl IntoView {
    let p = password.clone();
    view! {
        <div class="vstack gap-3">
            <p>{t("users.temp_text")}</p>
            <div class="hstack gap-2">
                <code class="mono fill temp-password">{password}</code>
                <button class="btn outline sm" on:click=move |_| crate::ui::copy(&p)><Icon name="copy" size=16/>{t("copy")}</button>
            </div>
        </div>
    }
}

#[component]
fn AddUser(open: RwSignal<bool>, on_done: impl Fn() + Send + Sync + Copy + 'static) -> impl IntoView {
    let name = RwSignal::new(String::new());
    let role = RwSignal::new("viewer".to_string());
    let created: RwSignal<Option<String>> = RwSignal::new(None);
    let error = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    Effect::new(move |_| {
        if open.get() {
            name.set(String::new());
            role.set("viewer".into());
            created.set(None);
            error.set(None);
        }
    });
    let submit = move || {
        let pw = crate::ui::random_password(16);
        busy.set(true);
        error.set(None);
        let p2 = pw.clone();
        spawn_local(async move {
            match api::ui("users", Some(&json!({"name": name.get_untracked().trim(), "role": role.get_untracked(), "password": p2}))).await {
                Ok(_) => {
                    created.set(Some(pw));
                    on_done();
                }
                Err(e) => error.set(Some(e)),
            }
            busy.set(false);
        });
    };
    view! {
        <Dialog title=Signal::derive(|| t("users.add").to_string()) open=open
            footer=move || view! {
                {move || if created.get().is_none() {
                    view! {
                        <button class="btn ghost" on:click=move |_| open.set(false)>{t("cancel")}</button>
                        <button class="btn primary" disabled=move || busy.get() || name.get().trim().is_empty() on:click=move |_| submit()><Icon name="plus" size=16/>{t("users.add")}</button>
                    }.into_any()
                } else {
                    view! { <button class="btn primary" on:click=move |_| open.set(false)>{t("close")}</button> }.into_any()
                }}
            }>
            {move || match created.get() {
                Some(pw) => view! { <TemporaryPassword password=pw/> }.into_any(),
                None => view! {
                    <div class="vstack gap-4">
                        <label class="field">
                            <span class="label">{t("users.name")}</span>
                            <input class="input" autocomplete="off" autocapitalize="none" spellcheck="false" prop:value=move || name.get() on:input=move |e| name.set(event_target_value(&e))/>
                            <span class="hint">{t("users.name_hint")}</span>
                        </label>
                        <div class="field">
                            <span class="label">{t("users.role")}</span>
                            <Segmented options=vec![("viewer", "role.viewer"), ("admin", "role.admin")] value=role/>
                            <span class="hint">{move || t(if role.get() == "admin" { "users.admin_text" } else { "users.viewer_text" })}</span>
                        </div>
                        {move || error.get().map(|e| view! { <Banner variant="error" text=e/> })}
                    </div>
                }.into_any(),
            }}
        </Dialog>
    }
}
