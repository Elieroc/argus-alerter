//! YAML code editor: a transparent textarea over a highlighted copy of its text, with line numbers, Tab
//! indentation and the line of the last error marked in the gutter.

use leptos::prelude::*;
use wasm_bindgen::JsCast;

fn esc(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

fn scalar(v: &str) -> String {
    let t = v.trim();
    let class = if t.starts_with('"') || t.starts_with('\'') {
        "ys"
    } else if t.parse::<f64>().is_ok() {
        "yn"
    } else if matches!(t, "true" | "false" | "null" | "~" | "yes" | "no" | "True" | "False") {
        "yb"
    } else if t.starts_with('{') || t.starts_with('[') || t.starts_with('|') || t.starts_with('>') || t.starts_with('&') || t.starts_with('*') {
        "yp"
    } else {
        "ys"
    };
    if t.is_empty() { esc(v) } else { format!("<span class=\"{class}\">{}</span>", esc(v)) }
}

/// Where a `#` comment starts, outside quotes.
fn comment_at(line: &str) -> Option<usize> {
    let (mut sq, mut dq) = (false, false);
    let b = line.as_bytes();
    for (i, c) in line.char_indices() {
        match c {
            '\'' if !dq => sq = !sq,
            '"' if !sq => dq = !dq,
            '#' if !sq && !dq && (i == 0 || b[i - 1] == b' ' || b[i - 1] == b'\t') => return Some(i),
            _ => {}
        }
    }
    None
}

/// The line as HTML with highlight spans.
pub fn highlight_line(line: &str) -> String {
    let (code, comment) = match comment_at(line) {
        Some(i) => (&line[..i], Some(&line[i..])),
        None => (line, None),
    };
    let indent = code.len() - code.trim_start().len();
    let mut out = esc(&code[..indent]);
    let mut rest = &code[indent..];
    if let Some(r) = rest.strip_prefix("- ") {
        out.push_str("<span class=\"yp\">- </span>");
        rest = r;
    } else if rest == "-" {
        out.push_str("<span class=\"yp\">-</span>");
        rest = "";
    }
    if rest.trim() == "---" {
        out.push_str(&format!("<span class=\"yp\">{}</span>", esc(rest)));
    } else if let Some(i) = rest.find(": ").or_else(|| rest.strip_suffix(':').map(|r| r.len())).filter(|i| !rest[..*i].contains(['"', '\'', '{', '['])) {
        out.push_str(&format!("<span class=\"yk\">{}</span><span class=\"yp\">:</span>", esc(&rest[..i])));
        out.push_str(&scalar(&rest[(i + 1).min(rest.len())..]));
    } else {
        out.push_str(&scalar(rest));
    }
    if let Some(c) = comment {
        out.push_str(&format!("<span class=\"yc\">{}</span>", esc(c)));
    }
    out
}

pub fn highlight(text: &str) -> String {
    let mut out: Vec<String> = text.split('\n').map(highlight_line).collect();
    // The last line keeps its height when it is empty.
    out.push(" ".into());
    out.join("\n")
}

#[component]
pub fn Editor(value: RwSignal<String>, #[prop(optional, into)] error_line: Signal<Option<u64>>, #[prop(optional)] readonly: bool, #[prop(default = 24)] min_lines: usize, #[prop(optional, into)] label: String) -> impl IntoView {
    let gutter = move || {
        let n = value.with(|v| v.split('\n').count()).max(min_lines);
        let err = error_line.get();
        (1..=n)
            .map(|i| {
                let cls = if err == Some(i as u64) { "is-error" } else { "" };
                view! { <div class=cls>{i}</div> }
            })
            .collect_view()
    };
    let on_key = move |e: web_sys::KeyboardEvent| {
        if e.key() != "Tab" || readonly {
            return;
        }
        e.prevent_default();
        let Some(ta) = e.target().and_then(|t| t.dyn_into::<web_sys::HtmlTextAreaElement>().ok()) else { return };
        let (start, end) = (ta.selection_start().ok().flatten().unwrap_or(0) as usize, ta.selection_end().ok().flatten().unwrap_or(0) as usize);
        let text = ta.value();
        let chars: Vec<char> = text.chars().collect();
        let (start, end) = (start.min(chars.len()), end.min(chars.len()));
        let new: String = chars[..start].iter().collect::<String>() + "  " + &chars[end..].iter().collect::<String>();
        ta.set_value(&new);
        let _ = ta.set_selection_range(start as u32 + 2, start as u32 + 2);
        value.set(new);
    };
    view! {
        <div class="editor" style=format!("min-height: calc({min_lines} * 1.7em + var(--spacing-6))")>
            <div class="editor-gutter" aria-hidden="true">{gutter}</div>
            <div class="editor-area">
                <pre aria-hidden="true" inner_html=move || highlight(&value.get())></pre>
                <textarea spellcheck="false" autocapitalize="off" autocomplete="off" aria-label=label readonly=readonly
                    prop:value=move || value.get()
                    on:input=move |e| value.set(event_target_value(&e))
                    on:keydown=on_key></textarea>
            </div>
        </div>
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn highlights_keys_values_and_comments() {
        assert_eq!(highlight_line("name: x # c"), "<span class=\"yk\">name</span><span class=\"yp\">:</span><span class=\"ys\"> x </span><span class=\"yc\"># c</span>");
        assert!(highlight_line("  - term: {a: 1}").contains("<span class=\"yp\">- </span><span class=\"yk\">term</span>"));
        assert!(highlight_line("num_events: 5").contains("class=\"yn\""));
        assert!(highlight_line("x: \"a # b\"").contains("a # b") && !highlight_line("x: \"a # b\"").contains("yc"));
        assert_eq!(highlight_line("a<b"), "<span class=\"ys\">a&lt;b</span>");
    }
}
