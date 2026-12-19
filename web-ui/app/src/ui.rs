//! The Astryx components the pages use (Button, Badge, Card, StatusDot, EmptyState, Dialog, Switch, ...), rebuilt
//! on the Astryx token stylesheet, plus icons, toasts and formatting helpers.

use crate::i18n::{Lang, lang, t};
use leptos::prelude::*;
use serde_json::Value;
use std::sync::OnceLock;

// ---------- icons ----------

/// Stroke icons on a 24 grid, drawn for this UI.
fn icon_path(name: &str) -> &'static str {
    match name {
        "dashboard" => "M4 4h7v7H4zM13 4h7v4h-7zM13 10h7v10h-7zM4 13h7v7H4z",
        "mail" => "M3 6h18v12H3zM3 7l9 6 9-6",
        "bell" => "M6 16V11a6 6 0 0 1 12 0v5l2 2H4zM10 20a2 2 0 0 0 4 0",
        "sparkles" => "M11 4l2 5 5 2-5 2-2 5-2-5-5-2 5-2zM19 3v4M17 5h4M19 17v4M17 19h4",
        "bell-off" => "M6 16V11a6 6 0 0 1 9.5-4.9M18 11v5l2 2H8M10 20a2 2 0 0 0 4 0M3 3l18 18",
        "rules" => "M7 3h7l5 5v13H7zM14 3v5h5M10 13h6M10 17h6",
        "activity" => "M3 12h4l3-8 4 16 3-8h4",
        "settings" => "M4 6h10M18 6h2M4 12h4M12 12h8M4 18h12M20 18h0M14 4v4M8 10v4M16 16v4",
        "clipboard" => "M9 4h6a1 1 0 0 1 1 1v1H8V5a1 1 0 0 1 1-1zM8 6H6a1 1 0 0 0-1 1v13a1 1 0 0 0 1 1h12a1 1 0 0 0 1-1V7a1 1 0 0 0-1-1h-2M9 13l2 2 4-4",
        "target" => "M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18zM12 16a4 4 0 1 0 0-8 4 4 0 0 0 0 8zM12 12h0",
        "code" => "M8 7l-5 5 5 5M16 7l5 5-5 5M14 4l-4 16",
        "search" => "M11 18a7 7 0 1 0 0-14 7 7 0 0 0 0 14zM20 20l-4-4",
        "crosshair" => "M12 18a6 6 0 1 0 0-12 6 6 0 0 0 0 12zM12 2v6M12 16v6M2 12h6M16 12h6M12 12h0",
        "calendar" => "M4 6h16v14H4zM4 10h16M8 3v4M16 3v4",
        "repeat" => "M17 2l4 4-4 4M3 11V9a3 3 0 0 1 3-3h15M7 22l-4-4 4-4M21 13v2a3 3 0 0 1-3 3H3",
        "pause" => "M8 5v14M16 5v14",
        "plus" => "M12 5v14M5 12h14",
        "upload" => "M12 16V4M7 9l5-5 5 5M4 16v4h16v-4",
        "download" => "M12 4v12M7 11l5 5 5-5M4 16v4h16v-4",
        "play" => "M7 4l13 8-13 8z",
        "trash" => "M4 7h16M9 7V4h6v3M6 7l1 13h10l1-13",
        "edit" => "M4 20h4L19 9l-4-4L4 16zM13 7l4 4",
        "history" => "M3 12a9 9 0 1 0 3-6.7M3 4v5h5M12 7v5l3 3",
        "check" => "M5 12l5 5 9-10",
        "x" => "M6 6l12 12M18 6L6 18",
        "menu" => "M4 6h16M4 12h16M4 18h16",
        "refresh" => "M20 11a8 8 0 0 0-14.9-3M4 4v4h4M4 13a8 8 0 0 0 14.9 3M20 20v-4h-4",
        "sun" => "M12 17a5 5 0 1 0 0-10 5 5 0 0 0 0 10zM12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4",
        "moon" => "M20 14.5A8 8 0 1 1 9.5 4a6.5 6.5 0 0 0 10.5 10.5z",
        "globe" => "M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18zM3 12h18M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18",
        "logout" => "M15 4h4v16h-4M10 8l-4 4 4 4M6 12h10",
        "alert" => "M12 3l10 18H2zM12 10v4M12 17v.5",
        "zap" => "M13 2L4 14h7l-1 8 9-12h-7z",
        "clock" => "M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18zM12 7v5l3 2",
        "copy" => "M8 8h12v12H8zM4 16V4h12",
        "send" => "M4 12l16-8-6 16-3-7z",
        "eye" => "M2 12s4-7 10-7 10 7 10 7-4 7-10 7S2 12 2 12zM12 15a3 3 0 1 0 0-6 3 3 0 0 0 0 6z",
        "database" => "M4 6c0-1.7 3.6-3 8-3s8 1.3 8 3-3.6 3-8 3-8-1.3-8-3zM4 6v12c0 1.7 3.6 3 8 3s8-1.3 8-3V6M4 12c0 1.7 3.6 3 8 3s8-1.3 8-3",
        "layers" => "M12 3l9 5-9 5-9-5zM3 13l9 5 9-5",
        "chevron-left" => "M15 6l-6 6 6 6",
        "chevron-right" => "M9 6l6 6-6 6",
        "command" => "M9 9h6v6H9zM9 9V6a3 3 0 1 0-3 3zM15 9V6a3 3 0 1 1 3 3zM9 15v3a3 3 0 1 1-3-3zM15 15v3a3 3 0 1 0 3-3z",
        "pulse" => "M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18zM12 12h0",
        "file" => "M7 3h7l5 5v13H7zM14 3v5h5",
        "info" => "M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18zM12 11v5M12 8v.5",
        "user" => "M12 12a4 4 0 1 0 0-8 4 4 0 0 0 0 8zM4 21a8 8 0 0 1 16 0",
        "users" => "M9 11a4 4 0 1 0 0-8 4 4 0 0 0 0 8zM2 21a7 7 0 0 1 14 0M16 3.5a4 4 0 0 1 0 7M18 14a6 6 0 0 1 4 7",
        "folder" => "M3 6h6l2 2h10v11H3z",
        "external" => "M14 4h6v6M20 4l-9 9M18 14v5a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1V7a1 1 0 0 1 1-1h5",
        "filter" => "M4 5h16l-6 7v6l-4 2v-8z",
        "chevron-up" => "M6 15l6-6 6 6",
        "chevron-down" => "M6 9l6 6 6-6",
        "book" => "M4 5a2 2 0 0 1 2-2h14v15H6a2 2 0 0 0-2 2zM4 20a2 2 0 0 0 2 1h14v-3M9 7h7",
        "help" => "M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18zM9.1 9a3 3 0 0 1 5.8 1c0 2-3 3-3 3M12 17h.01",
        "shield" => "M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z",
        _ => "M12 12h0",
    }
}

#[component]
pub fn Icon(name: &'static str, #[prop(default = 18)] size: u32) -> impl IntoView {
    view! {
        <svg width=size height=size viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
            <path d=icon_path(name)/>
        </svg>
    }
}

// ---------- small components ----------

/// Badge: `variant` is neutral, info, success, warning, error, purple, teal or orange.
#[component]
pub fn Badge(#[prop(into)] label: Signal<String>, #[prop(optional, into)] variant: Signal<String>) -> impl IntoView {
    view! { <span class=move || format!("badge {}", variant.get())>{move || label.get()}</span> }
}

#[component]
pub fn Dot(#[prop(into)] variant: Signal<String>, #[prop(optional)] pulsing: bool) -> impl IntoView {
    view! { <span class=move || format!("dot {} {}", variant.get(), if pulsing { "is-pulsing" } else { "" })></span> }
}

#[component]
pub fn Spinner() -> impl IntoView {
    view! { <div class="spinner" role="status" aria-label="loading"></div> }
}

#[component]
pub fn Empty(icon: &'static str, #[prop(into)] title: Signal<String>, #[prop(optional, into)] text: Signal<String>, #[prop(optional)] children: Option<Children>) -> impl IntoView {
    view! {
        <div class="empty">
            <div class="empty-icon"><Icon name=icon size=22/></div>
            <div class="h4" style="color: var(--color-text-primary)">{move || title.get()}</div>
            <div class="supporting">{move || text.get()}</div>
            {children.map(|c| c())}
        </div>
    }
}

#[component]
pub fn Banner(#[prop(into)] variant: String, #[prop(into)] text: Signal<String>) -> impl IntoView {
    let icon = match variant.as_str() {
        "error" | "warning" => "alert",
        "success" => "check",
        _ => "info",
    };
    view! { <div class=format!("banner {variant}") role="status"><Icon name=icon/><div class="fill" style="white-space: pre-wrap; overflow-wrap: anywhere">{move || text.get()}</div></div> }
}

/// What a loader shows while loading or after an error.
pub fn state_view(l: &crate::api::Loader) -> Option<AnyView> {
    match l.data.get() {
        None => Some(view! { <div class="empty"><Spinner/></div> }.into_any()),
        Some(Err(e)) => Some(view! { <Banner variant="error" text=e/> }.into_any()),
        Some(Ok(_)) => None,
    }
}

#[component]
pub fn Switch(#[prop(into)] checked: Signal<bool>, on_change: impl Fn(bool) + 'static, #[prop(optional, into)] label: String, #[prop(optional, into)] disabled: Signal<bool>) -> impl IntoView {
    let title = label.clone();
    view! {
        <label class="switch" title=title on:click=|e| e.stop_propagation()>
            <input type="checkbox" aria-label=label prop:checked=move || checked.get() disabled=move || disabled.get() on:change=move |e| on_change(event_target_checked(&e))/>
            <span class="track"></span>
            <span class="thumb"></span>
        </label>
    }
}

/// Segmented control over `(value, label key)` options.
#[component]
pub fn Segmented(options: Vec<(&'static str, &'static str)>, value: RwSignal<String>) -> impl IntoView {
    view! {
        <div class="segmented" role="group">
            {options
                .into_iter()
                .map(|(v, label)| {
                    view! { <button type="button" aria-pressed=move || (value.get() == v).to_string() on:click=move |_| value.set(v.to_string())>{move || t(label)}</button> }
                })
                .collect_view()}
        </div>
    }
}

/// Dialog with a title, a body and a footer; closes on the scrim and on Escape.
#[component]
pub fn Dialog(#[prop(into)] title: Signal<String>, open: RwSignal<bool>, #[prop(optional)] wide: bool, children: ChildrenFn, #[prop(optional, into)] footer: Option<ViewFn>) -> impl IntoView {
    let children = StoredValue::new(children);
    let footer = StoredValue::new(footer);
    view! {
        <Show when=move || open.get()>
            <div class="scrim" on:click=move |_| open.set(false) on:keydown=move |e| if e.key() == "Escape" { open.set(false) }>
                <div class=if wide { "dialog wide" } else { "dialog" } role="dialog" aria-modal="true" on:click=|e| e.stop_propagation()>
                    <div class="dialog-head">
                        <div class="h3 fill">{move || title.get()}</div>
                        <button class="btn ghost icon sm" aria-label=move || t("close") on:click=move |_| open.set(false)><Icon name="x"/></button>
                    </div>
                    <div class="dialog-body">{children.with_value(|c| c())}</div>
                    {move || footer.with_value(|f| f.as_ref().map(|f| view! { <div class="dialog-foot">{f.run()}</div> }))}
                </div>
            </div>
        </Show>
    }
}

// ---------- toasts ----------

#[derive(Clone)]
pub struct Toast {
    id: u64,
    error: bool,
    text: String,
}

pub fn toasts() -> RwSignal<Vec<Toast>> {
    static S: OnceLock<RwSignal<Vec<Toast>>> = OnceLock::new();
    *S.get_or_init(|| RwSignal::new(vec![]))
}

pub fn toast(text: impl Into<String>, error: bool) {
    static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let id = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    toasts().update(|v| {
        v.push(Toast { id, error, text: text.into() });
        if v.len() > 4 {
            v.remove(0);
        }
    });
    set_timeout(move || toasts().update(|v| v.retain(|t| t.id != id)), std::time::Duration::from_millis(if error { 8000 } else { 4000 }));
}

pub fn ok_toast(text: impl Into<String>) {
    toast(text, false)
}

pub fn err_toast(text: impl Into<String>) {
    toast(text, true)
}

#[component]
pub fn Toasts() -> impl IntoView {
    view! {
        <div class="toasts" aria-live="polite">
            <For each=move || toasts().get() key=|t| t.id let:t>
                <div class=if t.error { "toast error" } else { "toast" }>
                    <Icon name=if t.error { "alert" } else { "check" }/>
                    <div class="fill">{t.text.clone()}</div>
                </div>
            </For>
        </div>
    }
}

// ---------- formatting ----------

pub fn now_ms() -> f64 {
    js_sys::Date::now()
}

pub fn parse_ms(iso: &str) -> Option<f64> {
    let v = js_sys::Date::parse(iso);
    (!v.is_nan()).then_some(v)
}

/// "3 min ago" / "il y a 3 min".
pub fn ago_ms(ms: f64) -> String {
    let s = ((now_ms() - ms) / 1000.0).round();
    let fr = lang().get() == Lang::Fr;
    let (n, unit) = if s.abs() < 45.0 {
        return if fr { "à l'instant".into() } else { "just now".into() };
    } else if s.abs() < 3600.0 {
        ((s / 60.0).round(), "min")
    } else if s.abs() < 86_400.0 {
        ((s / 3600.0).round(), "h")
    } else {
        ((s / 86_400.0).round(), if fr { "j" } else { "d" })
    };
    if n < 0.0 {
        return if fr { format!("dans {} {unit}", -n) } else { format!("in {} {unit}", -n) };
    }
    if fr { format!("il y a {n} {unit}") } else { format!("{n} {unit} ago") }
}

pub fn ago(iso: &str) -> String {
    parse_ms(iso).map(ago_ms).unwrap_or_else(|| "—".into())
}

/// Local date and time.
pub fn when(iso: &str) -> String {
    let Some(ms) = parse_ms(iso) else { return iso.to_string() };
    let d = js_sys::Date::new(&wasm_bindgen::JsValue::from_f64(ms));
    let locale = if lang().get() == Lang::Fr { "fr-FR" } else { "en-GB" };
    d.to_locale_string(locale, &wasm_bindgen::JsValue::UNDEFINED).as_string().unwrap_or_default()
}

/// Short axis label for an epoch-millis bucket.
pub fn axis_label(ms: f64, with_day: bool) -> String {
    let d = js_sys::Date::new(&wasm_bindgen::JsValue::from_f64(ms));
    if with_day { format!("{:02}/{:02}", d.get_date(), d.get_month() + 1) } else { format!("{:02}:{:02}", d.get_hours(), d.get_minutes()) }
}

/// 12 345 / 12,345; 1.2 M above a million.
pub fn num(n: f64) -> String {
    if n.abs() >= 1e6 {
        return format!("{:.1} M", n / 1e6);
    }
    let s = format!("{}", n.round() as i64);
    let sep = if lang().get() == Lang::Fr { '\u{202f}' } else { ',' };
    let (sign, digits) = s.strip_prefix('-').map_or(("", s.as_str()), |d| ("-", d));
    let mut out = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i) % 3 == 0 {
            out.push(sep);
        }
        out.push(c);
    }
    format!("{sign}{out}")
}

/// 90 -> "1 min 30 s".
pub fn dur(secs: f64) -> String {
    if !secs.is_finite() {
        return "—".into();
    }
    if secs == 0.0 {
        return "0 s".into();
    }
    if secs < 1.0 {
        return format!("{} ms", (secs * 1000.0).round());
    }
    if secs < 60.0 {
        return format!("{:.1} s", secs);
    }
    let s = secs.round() as u64;
    let (d, h, m, r) = (s / 86_400, s % 86_400 / 3600, s % 3600 / 60, s % 60);
    let j = if lang().get() == Lang::Fr { "j" } else { "d" };
    match (d, h, m) {
        (0, 0, _) if r == 0 => format!("{m} min"),
        (0, 0, _) => format!("{m} min {r} s"),
        (0, _, 0) => format!("{h} h"),
        (0, _, _) => format!("{h} h {m} min"),
        _ if h == 0 => format!("{d} {j}"),
        _ => format!("{d} {j} {h} h"),
    }
}

/// A rule's `alert_subject` with each `{}` / `{N}` shown as the name of its `alert_subject_args` field: `‹source.ip›`.
pub fn subject_template(r: &Value) -> String {
    let text = s(r, "alert_subject");
    let args: Vec<String> = r["alert_subject_args"].as_array().map(|a| a.iter().map(|x| x.as_str().map(String::from).unwrap_or_else(|| x.to_string())).collect()).unwrap_or_default();
    let (mut out, mut next, mut rest) = (String::new(), 0usize, text.as_str());
    while let Some(i) = rest.find('{') {
        out.push_str(&rest[..i]);
        rest = &rest[i..];
        if rest.starts_with("{{") {
            out.push('{');
            rest = &rest[2..];
            continue;
        }
        let Some(j) = rest.find('}') else { break };
        let spec = &rest[1..j];
        let key = spec.split([':', '!']).next().unwrap_or("");
        let idx = if key.is_empty() { next += 1; Some(next - 1) } else { key.parse::<usize>().ok() };
        out.push_str(&format!("‹{}›", idx.and_then(|i| args.get(i).cloned()).unwrap_or_else(|| key.to_string())));
        rest = &rest[j + 1..];
    }
    out.push_str(&rest.replace("}}", "}"));
    out
}

/// The alert's subject, highlighted: what the alerters sent as the e-mail subject / message title.
#[component]
pub fn Subject(#[prop(into)] text: String, #[prop(optional)] caption: Option<String>) -> impl IntoView {
    view! {
        <div class="subject" role="note">
            <span class="subject-caption"><Icon name="mail" size=14/>{caption.unwrap_or_else(|| crate::i18n::t("alerts.subject").to_string())}</span>
            <span class="subject-text">{text}</span>
        </div>
    }
}

pub fn s(v: &Value, k: &str) -> String {
    match &v[k] {
        Value::String(x) => x.clone(),
        Value::Null => String::new(),
        x => x.to_string(),
    }
}

pub fn f(v: &Value, k: &str) -> f64 {
    v[k].as_f64().unwrap_or(0.0)
}

pub fn arr(v: &Value, k: &str) -> Vec<Value> {
    v[k].as_array().cloned().unwrap_or_default()
}

/// The categorical chart colors, in order.
pub const PALETTE: [&str; 10] = ["blue", "orange", "purple", "green", "pink", "cyan", "red", "teal", "brown", "indigo"];

pub fn color(i: usize) -> String {
    format!("var(--color-data-categorical-{})", PALETTE[i % PALETTE.len()])
}

/// Saves text as a download.
pub fn download(name: &str, mime: &str, text: &str) {
    let parts = js_sys::Array::of1(&wasm_bindgen::JsValue::from_str(text));
    let opts = web_sys::BlobPropertyBag::new();
    opts.set_type(mime);
    let Ok(blob) = web_sys::Blob::new_with_str_sequence_and_options(&parts, &opts) else { return };
    let Ok(url) = web_sys::Url::create_object_url_with_blob(&blob) else { return };
    let doc = document();
    if let Ok(a) = doc.create_element("a") {
        let _ = a.set_attribute("href", &url);
        let _ = a.set_attribute("download", name);
        if let Some(a) = wasm_bindgen::JsCast::dyn_ref::<web_sys::HtmlElement>(&a) {
            a.click();
        }
    }
    let _ = web_sys::Url::revoke_object_url(&url);
}

/// A random password of `n` letters and digits from the browser's CSPRNG (no look-alikes).
pub fn random_password(n: usize) -> String {
    const SET: &[u8] = b"abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    let crypto = window().crypto().expect("crypto");
    let mut out = String::with_capacity(n);
    while out.len() < n {
        let mut buf = [0u8; 32];
        let _ = crypto.get_random_values_with_u8_array(&mut buf);
        // Rejection sampling: no bias towards the first letters.
        out.extend(buf.iter().filter(|b| (**b as usize) < SET.len() * (256 / SET.len())).map(|b| SET[*b as usize % SET.len()] as char));
    }
    out.truncate(n);
    out
}

pub fn copy(text: &str) {
    let _ = window().navigator().clipboard().write_text(text);
    ok_toast(t("copied"));
}

/// Rule state as a dot variant.
pub fn state_variant(state: &str) -> &'static str {
    match state {
        "running" => "success",
        "invalid" | "parked" => "error",
        "disabled" => "",
        _ => "warning",
    }
}
