use crate::api;
use crate::i18n::{self, Lang, lang, t};
use crate::ui::Banner;
use leptos::prelude::*;
use leptos::task::spawn_local;
use serde_json::json;

#[component]
pub fn Login() -> impl IntoView {
    let username = RwSignal::new(String::new());
    let password = RwSignal::new(String::new());
    let error = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let submit = move |e: leptos::ev::SubmitEvent| {
        e.prevent_default();
        if username.get_untracked().trim().is_empty() || password.get_untracked().is_empty() {
            return;
        }
        busy.set(true);
        error.set(None);
        spawn_local(async move {
            match api::ui("login", Some(&json!({"username": username.get_untracked().trim(), "password": password.get_untracked()}))).await {
                Ok(v) => {
                    password.set(String::new());
                    api::set_session(&v)
                }
                Err(e) => error.set(Some(e)),
            }
            busy.set(false);
        });
    };
    view! {
        <div class="login">
            <form class="card login-card" on:submit=submit>
                <div class="hstack gap-3">
                    <img class="brand-logo lg" src="/logo.svg" alt=""/>
                    <div class="vstack fill">
                        <span class="brand-name">"elastalert"<span class="brand-3">"3"</span></span>
                        <span class="supporting secondary">{move || t("login.subtitle")}</span>
                    </div>
                    <button type="button" class="btn ghost sm" on:click=move |_| i18n::toggle()>{move || if lang().get() == Lang::Fr { "EN" } else { "FR" }}</button>
                </div>
                <div class="vstack gap-1">
                    <h1 class="h2">{move || t("login.title")}</h1>
                    <p class="secondary supporting">{move || t("login.help")}</p>
                </div>
                <label class="field">
                    <span class="label">{move || t("login.username")}</span>
                    <input class="input" type="text" name="username" autocomplete="username" autocapitalize="none" spellcheck="false" required autofocus
                        prop:value=move || username.get() on:input=move |e| username.set(event_target_value(&e))/>
                </label>
                <label class="field">
                    <span class="label">{move || t("login.password")}</span>
                    <input class="input" type="password" name="password" autocomplete="current-password" required
                        prop:value=move || password.get() on:input=move |e| password.set(event_target_value(&e))/>
                </label>
                {move || error.get().map(|e| view! { <Banner variant="error" text=e/> })}
                <button class="btn primary w-full" type="submit" disabled=move || busy.get()>
                    {move || if busy.get() { t("login.checking") } else { t("login.submit") }}
                </button>
            </form>
        </div>
    }
}
