//! Documentation reader. The Sphinx documentation is exported by `docs/export_webui.py` into `docs-data/` (one JSON
//! per page, `nav.json`, `search.json`), copied next to the app by Trunk and rendered here in the app's own theme:
//! page tree, full-text search, "on this page" outline that follows the scroll, previous / next, copy buttons.

use crate::i18n::{Lang, lang, t};
use crate::ui::{Banner, Icon, Spinner, copy};
use gloo_net::http::Request;
use leptos::prelude::*;
use leptos::task::spawn_local;
use leptos_router::components::A;
use leptos_router::hooks::{use_location, use_navigate};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use std::sync::{Arc, OnceLock};
use wasm_bindgen::JsCast;

const GROUPS: [&str; 5] = ["start", "rules", "interfaces", "reference", "recipes"];

#[derive(Deserialize, Clone)]
struct Toc {
    id: String,
    t: String,
    l: u8,
}

#[derive(Deserialize, Clone)]
struct NavPage {
    name: String,
    title: String,
    group: String,
    #[serde(default)]
    desc: String,
}

#[derive(Deserialize, Clone)]
struct Link {
    name: String,
    title: String,
}

#[derive(Deserialize, Clone)]
struct Page {
    name: String,
    html: String,
    toc: Vec<Toc>,
    prev: Option<Link>,
    next: Option<Link>,
}

/// One heading of the documentation and the text under it.
#[derive(Deserialize)]
pub struct Entry {
    p: String,
    a: String,
    t: String,
    x: String,
    pt: String,
}

#[derive(Clone, PartialEq, Debug)]
pub struct Hit {
    pub page: String,
    pub anchor: String,
    pub title: String,
    pub page_title: String,
    pub excerpt: String,
}

impl Hit {
    pub fn url(&self) -> String {
        url(&self.page, &self.anchor)
    }
}

/// The app URL of a documentation page (and heading).
pub fn url(page: &str, anchor: &str) -> String {
    let base = if page == "index" { "/docs".to_string() } else { format!("/docs/{page}") };
    if anchor.is_empty() { base } else { format!("{base}#{anchor}") }
}

type Nav = Option<Result<Vec<NavPage>, String>>;

fn nav() -> RwSignal<Nav> {
    static S: OnceLock<RwSignal<Nav>> = OnceLock::new();
    *S.get_or_init(|| RwSignal::new(None))
}

/// The search index, once loaded.
pub fn index() -> RwSignal<Option<Arc<Vec<Entry>>>> {
    static S: OnceLock<RwSignal<Option<Arc<Vec<Entry>>>>> = OnceLock::new();
    *S.get_or_init(|| RwSignal::new(None))
}

/// Creates the global signals outside any reactive owner (see `main`).
pub fn init() {
    let _ = (nav(), index());
}

async fn fetch<T: DeserializeOwned>(name: &str) -> Result<T, String> {
    let r = Request::get(&format!("/docs-data/{name}.json")).send().await.map_err(|e| e.to_string())?;
    let text = r.text().await.map_err(|e| e.to_string())?;
    // A missing file is answered with the app itself (HTML), which is not JSON.
    serde_json::from_str(&text).map_err(|_| "docs.missing".to_string())
}

fn load_nav() {
    if nav().with_untracked(Option::is_none) {
        spawn_local(async { nav().set(Some(fetch("nav").await)) });
    }
}

/// Loads the search index once (about 400 kB).
pub fn ensure_index() {
    thread_local!(static LOADING: std::cell::Cell<bool> = const { std::cell::Cell::new(false) });
    if index().with_untracked(Option::is_none) && !LOADING.replace(true) {
        spawn_local(async {
            match fetch::<Vec<Entry>>("search").await {
                Ok(v) => index().set(Some(Arc::new(v))),
                Err(_) => LOADING.set(false),
            }
        });
    }
}

fn error_text(e: String) -> String {
    if e == "docs.missing" { t("docs.missing").to_string() } else { e }
}

/// Entries that hold every word of `q`, best first: a word in the title weighs more than one in the text.
pub fn search(entries: &[Entry], q: &str, limit: usize) -> Vec<Hit> {
    let terms: Vec<String> = q.to_ascii_lowercase().split_whitespace().map(String::from).collect();
    if terms.is_empty() {
        return vec![];
    }
    let mut found: Vec<(usize, usize)> = vec![];
    for (i, e) in entries.iter().enumerate() {
        let (title, text, page) = (e.t.to_ascii_lowercase(), e.x.to_ascii_lowercase(), e.pt.to_ascii_lowercase());
        let mut score = 0;
        let mut all = true;
        for w in &terms {
            let in_text = text.matches(w.as_str()).count().min(5);
            let s = if title == *w { 60 } else if title.contains(w.as_str()) { 30 } else { 0 } + if page.contains(w.as_str()) { 3 } else { 0 } + in_text;
            all &= s > 0;
            score += s;
        }
        if all {
            found.push((score, i));
        }
    }
    found.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
    found
        .into_iter()
        .take(limit)
        .map(|(_, i)| {
            let e = &entries[i];
            Hit { page: e.p.clone(), anchor: e.a.clone(), title: e.t.clone(), page_title: e.pt.clone(), excerpt: excerpt(&e.x, &terms) }
        })
        .collect()
}

/// About 200 characters of `text` around the first word of `terms` that it holds.
fn excerpt(text: &str, terms: &[String]) -> String {
    let lower = text.to_ascii_lowercase();
    let pos = terms.iter().filter_map(|w| lower.find(w.as_str())).min().unwrap_or(0);
    let start = text.floor_char_boundary(pos.saturating_sub(50));
    let end = text.ceil_char_boundary((pos + 150).min(text.len()));
    format!("{}{}{}", if start > 0 { "…" } else { "" }, &text[start..end], if end < text.len() { "…" } else { "" })
}

/// `text` cut into (piece, is a match of one of `terms`).
fn mark(text: &str, terms: &[String]) -> Vec<(String, bool)> {
    let lower = text.to_ascii_lowercase();
    let mut out = vec![];
    let mut i = 0;
    while i < text.len() {
        let next = terms.iter().filter(|w| !w.is_empty()).filter_map(|w| lower[i..].find(w.as_str()).map(|p| (i + p, i + p + w.len()))).min();
        match next {
            Some((a, b)) => {
                if a > i {
                    out.push((text[i..a].to_string(), false));
                }
                out.push((text[a..b].to_string(), true));
                i = b;
            }
            None => {
                out.push((text[i..].to_string(), false));
                break;
            }
        }
    }
    out
}

fn words(q: &str) -> Vec<String> {
    q.to_ascii_lowercase().split_whitespace().map(String::from).collect()
}

fn marked(text: String, q: String) -> impl IntoView {
    let terms = words(&q);
    mark(&text, &terms).into_iter().map(|(s, m)| if m { view! { <mark>{s}</mark> }.into_any() } else { s.into_any() }).collect_view()
}

#[component]
pub fn Docs() -> impl IntoView {
    let location = use_location();
    let navigate = use_navigate();
    let go = Callback::new(move |u: String| navigate(&u, Default::default()));
    let name = Memo::new(move |_| {
        let p = location.pathname.get();
        let n = p.trim_start_matches("/docs").trim_matches('/');
        if n.is_empty() { "index".to_string() } else { n.to_string() }
    });
    load_nav();
    let page: RwSignal<Option<Result<Page, String>>> = RwSignal::new(None);
    Effect::new(move |_| {
        let n = name.get();
        page.set(None);
        spawn_local(async move {
            let r = fetch::<Page>(&n.replace('/', "_")).await;
            if name.try_get_untracked().as_ref() == Some(&n) {
                page.try_set(Some(r));
            }
        });
    });
    let scroller = NodeRef::<leptos::html::Div>::new();
    let active = RwSignal::new(String::new());
    // The last heading of the outline that the reader has scrolled past.
    let update_active = move || {
        let Some(sc) = scroller.get_untracked() else { return };
        let top = sc.get_bounding_client_rect().top();
        let mut cur = String::new();
        page.with_untracked(|p| {
            if let Some(Ok(p)) = p {
                for t in &p.toc {
                    match document().get_element_by_id(&t.id) {
                        Some(e) if e.get_bounding_client_rect().top() - top <= 100.0 => cur = t.id.clone(),
                        Some(_) => break,
                        None => {}
                    }
                }
            }
        });
        if active.get_untracked() != cur {
            active.set(cur);
        }
    };
    // Once the page is in: go to the heading of the URL, else to the top.
    Effect::new(move |_| {
        if !matches!(page.get(), Some(Ok(_))) {
            return;
        }
        let hash = location.hash.get();
        set_timeout(
            move || {
                let id = hash.trim_start_matches('#');
                match (!id.is_empty()).then(|| document().get_element_by_id(id)).flatten() {
                    Some(e) => e.scroll_into_view(),
                    None => {
                        if let Some(s) = scroller.get_untracked() {
                            s.set_scroll_top(0);
                        }
                    }
                }
                update_active();
            },
            std::time::Duration::ZERO,
        );
    });
    // The page tree is a drawer on small screens.
    let menu = RwSignal::new(false);
    Effect::new(move |_| {
        name.track();
        menu.set(false);
    });
    let query = RwSignal::new(String::new());
    let sel = RwSignal::new(0usize);
    let hits = Memo::new(move |_| {
        let q = query.get();
        if q.trim().len() < 2 {
            return vec![];
        }
        index().get().map(|i| search(&i, &q, 30)).unwrap_or_default()
    });
    let searching = move || query.get().trim().len() >= 2;
    // "/" focuses the search, like on most documentation sites.
    let handle = window_event_listener(leptos::ev::keydown, move |e| {
        let typing = e.target().and_then(|t| t.dyn_into::<web_sys::Element>().ok()).is_some_and(|el| matches!(el.tag_name().as_str(), "INPUT" | "TEXTAREA") || el.closest(".cm-editor, [contenteditable]").ok().flatten().is_some());
        if e.key() == "/" && !typing && !e.ctrl_key() && !e.meta_key() {
            e.prevent_default();
            menu.set(true);
            if let Some(el) = document().get_element_by_id("docs-search").and_then(|e| e.dyn_into::<web_sys::HtmlElement>().ok()) {
                let _ = el.focus();
            }
        }
    });
    on_cleanup(move || handle.remove());
    let open_hit = move |h: Hit| {
        query.set(String::new());
        go.run(h.url());
    };
    let on_key = move |e: web_sys::KeyboardEvent| match e.key().as_str() {
        "ArrowDown" => {
            e.prevent_default();
            sel.update(|s| *s = (*s + 1).min(hits.get_untracked().len().saturating_sub(1)));
        }
        "ArrowUp" => {
            e.prevent_default();
            sel.update(|s| *s = s.saturating_sub(1));
        }
        "Enter" => {
            if let Some(h) = hits.get_untracked().get(sel.get_untracked()) {
                open_hit(h.clone());
            }
        }
        "Escape" => query.set(String::new()),
        _ => {}
    };
    // Links of the documentation go through the router; a copy button copies its code block.
    let on_click = move |e: web_sys::MouseEvent| {
        let Some(el) = e.target().and_then(|t| t.dyn_into::<web_sys::Element>().ok()) else { return };
        if let Ok(Some(b)) = el.closest("button.doc-copy") {
            if let Some(pre) = b.parent_element().and_then(|p| p.query_selector("pre").ok().flatten()) {
                copy(&pre.text_content().unwrap_or_default());
            }
        } else if let Ok(Some(a)) = el.closest("a[data-doc]")
            && !(e.ctrl_key() || e.meta_key() || e.shift_key())
            && let Some(h) = a.get_attribute("href")
        {
            e.prevent_default();
            go.run(h);
        }
    };
    let tree = move || {
        match nav().get() {
            None => view! { <div class="empty"><Spinner/></div> }.into_any(),
            Some(Err(e)) => view! { <Banner variant="error" text=error_text(e)/> }.into_any(),
            Some(Ok(pages)) => GROUPS
                .iter()
                .map(|g| {
                    let items: Vec<NavPage> = pages.iter().filter(|p| p.group == *g).cloned().collect();
                    (!items.is_empty()).then(|| {
                        view! {
                            <div class="docs-group">{move || t(&format!("docs.g.{g}"))}</div>
                            {items.into_iter().map(|p| view! { <A href=url(&p.name, "") exact=true attr:class="docs-link">{p.title}</A> }).collect_view()}
                        }
                    })
                })
                .collect_view()
                .into_any(),
        }
    };
    let results = move || {
        let q = query.get();
        let list = hits.get();
        if list.is_empty() {
            let text = if index().with(Option::is_some) { t("docs.none") } else { "" };
            return view! { <div class="supporting secondary docs-none">{text}</div> }.into_any();
        }
        list.into_iter()
            .enumerate()
            .map(|(i, h)| {
                let (title, page_title, ex) = (h.title.clone(), h.page_title.clone(), h.excerpt.clone());
                let q = q.clone();
                let q2 = q.clone();
                let href = h.url();
                view! {
                    <a class="docs-hit" href=href aria-selected=move || (sel.get() == i).to_string()
                        on:mouseenter=move |_| sel.set(i)
                        on:click=move |e| { e.prevent_default(); open_hit(h.clone()); }>
                        <span class="docs-hit-title">{marked(title, q)}</span>
                        <span class="docs-hit-page">{page_title}</span>
                        <span class="docs-hit-text">{marked(ex, q2)}</span>
                    </a>
                }
            })
            .collect_view()
            .into_any()
    };
    let cards = move || {
        let Some(Ok(pages)) = nav().get() else { return ().into_any() };
        GROUPS
            .iter()
            .map(|g| {
                let items: Vec<NavPage> = pages.iter().filter(|p| p.group == *g && p.name != "index").cloned().collect();
                (!items.is_empty()).then(|| {
                    view! {
                        <h2 class="docs-cards-title">{move || t(&format!("docs.g.{g}"))}</h2>
                        <div class="grid grid-3 docs-cards">
                            {items
                                .into_iter()
                                .map(|p| view! {
                                    <A href=url(&p.name, "") attr:class="card card-pad is-interactive docs-card">
                                        <span class="label">{p.title}</span>
                                        <span class="supporting secondary">{p.desc}</span>
                                    </A>
                                })
                                .collect_view()}
                        </div>
                    }
                })
            })
            .collect_view()
            .into_any()
    };
    let body = move || match page.get() {
        None => view! { <div class="empty"><Spinner/></div> }.into_any(),
        Some(Err(e)) => view! { <Banner variant="error" text=error_text(e)/> }.into_any(),
        Some(Ok(p)) => {
            let home = p.name == "index";
            let pager = |l: Option<Link>, prev: bool| {
                l.map(|l| {
                    view! {
                        <A href=url(&l.name, "") attr:class=if prev { "docs-pager-link" } else { "docs-pager-link is-next" }>
                            <span class="supporting secondary">{move || if prev { t("prev") } else { t("next") }}</span>
                            <span class="docs-pager-title">{l.title}</span>
                        </A>
                    }
                })
            };
            view! {
                <article class="docs-body" on:click=on_click inner_html=p.html></article>
                {home.then(cards)}
                <div class="docs-pager">{pager(p.prev, true)}{pager(p.next, false)}</div>
            }
            .into_any()
        }
    };
    let outline = move || match page.get() {
        Some(Ok(p)) if !p.toc.is_empty() => {
            let name = p.name.clone();
            view! {
                <div class="docs-toc-title">{move || t("docs.on_page")}</div>
                {p
                    .toc
                    .into_iter()
                    .map(|h| {
                        let (id, href) = (h.id.clone(), url(&name, &h.id));
                        let h2 = href.clone();
                        view! {
                            <a class=format!("docs-toc-link l{}", h.l) href=href aria-current=move || (active.get() == id).then_some("true")
                                on:click=move |e| { e.prevent_default(); go.run(h2.clone()); }>{h.t}</a>
                        }
                    })
                    .collect_view()}
            }
            .into_any()
        }
        _ => ().into_any(),
    };
    view! {
        <div class="docs">
            <aside class="docs-nav" class:is-open=move || menu.get()>
                <div class="input-icon">
                    <Icon name="search" size=16/>
                    <input id="docs-search" class="input" type="search" autocomplete="off" placeholder=move || t("docs.search")
                        prop:value=move || query.get()
                        on:focus=move |_| ensure_index()
                        on:input=move |e| { ensure_index(); query.set(event_target_value(&e)); sel.set(0); }
                        on:keydown=on_key/>
                </div>
                <div class="docs-tree">{move || if searching() { results().into_any() } else { tree().into_any() }}</div>
                {move || (lang().get() == Lang::Fr).then(|| view! { <p class="supporting secondary docs-note">{t("docs.english")}</p> })}
            </aside>
            <div class="docs-main" node_ref=scroller on:scroll=move |_| update_active()>
                <button class="btn outline sm docs-menu" on:click=move |_| menu.update(|m| *m = !*m)>
                    <Icon name="menu" size=16/>{move || t("docs.pages")}
                </button>
                {body}
            </div>
            <aside class="docs-toc">{outline}</aside>
        </div>
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn e(p: &str, a: &str, t: &str, x: &str) -> Entry {
        Entry { p: p.into(), a: a.into(), t: t.into(), x: x.into(), pt: p.into() }
    }

    #[test]
    fn title_beats_text_and_every_word_is_needed() {
        let idx = vec![e("ruletypes", "x", "Frequency", "number of events in a timeframe"), e("alerts", "y", "Email", "send the frequency by email"), e("flags", "z", "Flags", "nothing")];
        let h = search(&idx, "frequency", 10);
        assert_eq!(h.iter().map(|h| h.anchor.as_str()).collect::<Vec<_>>(), ["x", "y"]);
        assert_eq!(search(&idx, "frequency email", 10).len(), 1);
        assert!(search(&idx, "absent", 10).is_empty());
    }

    #[test]
    fn excerpt_and_marks() {
        let text = "é".repeat(80) + " realert keeps silent " + &"é".repeat(80);
        let ex = excerpt(&text, &["realert".into()]);
        assert!(ex.starts_with('…') && ex.ends_with('…') && ex.contains("realert"));
        let m = mark("Realert and realert", &["realert".into()]);
        assert_eq!(m, [("Realert".into(), true), (" and ".into(), false), ("realert".into(), true)]);
    }

    #[test]
    fn urls() {
        assert_eq!(url("index", ""), "/docs");
        assert_eq!(url("recipes/faq", "q"), "/docs/recipes/faq#q");
    }
}
