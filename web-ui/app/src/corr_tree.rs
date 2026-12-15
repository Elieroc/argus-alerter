//! Correlation rules drawn as a tree: `correlation_query` parsed like the daemon does (`src/correlation.rs`:
//! one operator per level, mixing needs parentheses, `XOR` never flattened), operators as pills and the
//! `correlation_leaves` as cards, the steps of a `THEN` joined by arrows.

use crate::i18n::t;
use leptos::prelude::*;
use serde_yaml_ng::Value as Y;

#[derive(Debug, PartialEq)]
pub enum Node {
    Leaf(String),
    Not(Box<Node>),
    Count(u64, Vec<String>),
    Op(&'static str, Vec<Node>),
}

#[derive(Debug, PartialEq)]
enum Tok {
    Open,
    Close,
    Not,
    Count(u64),
    Op(&'static str),
    Name(String),
}

pub fn is_name_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_' || c == '-'
}

fn tokens(src: &str) -> Result<Vec<Tok>, String> {
    let mut out = Vec::new();
    let mut rest = src;
    while let Some(c) = rest.chars().next() {
        if c.is_whitespace() {
            rest = &rest[c.len_utf8()..];
        } else if c == '(' || c == ')' {
            out.push(if c == '(' { Tok::Open } else { Tok::Close });
            rest = &rest[1..];
        } else if is_name_char(c) {
            let end = rest.find(|c| !is_name_char(c)).unwrap_or(rest.len());
            let word = &rest[..end];
            rest = &rest[end..];
            let after = rest.trim_start();
            if word.eq_ignore_ascii_case("count") && after.starts_with('{') {
                let close = after.find('}').ok_or("COUNT{ is missing its '}'")?;
                let n = after[1..close].trim().parse::<u64>().ok().filter(|n| *n > 0).ok_or("COUNT{n} needs a positive integer")?;
                out.push(Tok::Count(n));
                rest = &after[close + 1..];
                continue;
            }
            out.push(match word.to_ascii_uppercase().as_str() {
                "AND" => Tok::Op("AND"),
                "OR" => Tok::Op("OR"),
                "XOR" => Tok::Op("XOR"),
                "THEN" => Tok::Op("THEN"),
                "NOT" => Tok::Not,
                _ => Tok::Name(word.to_string()),
            });
        } else {
            return Err(format!("unexpected character {c:?}"));
        }
    }
    Ok(out)
}

struct Parser {
    toks: Vec<Tok>,
    pos: usize,
}

impl Parser {
    fn next(&mut self) -> Option<&Tok> {
        self.pos += 1;
        self.toks.get(self.pos - 1)
    }

    fn seq(&mut self) -> Result<Node, String> {
        let mut items = vec![self.unary()?];
        let mut op: Option<&'static str> = None;
        while let Some(&Tok::Op(o)) = self.toks.get(self.pos) {
            if let Some(p) = op
                && p != o
            {
                return Err(format!("{p} and {o} cannot be mixed without parentheses"));
            }
            op = Some(o);
            self.pos += 1;
            items.push(self.unary()?);
        }
        Ok(match op {
            None => items.pop().expect("one operand"),
            Some(o) => {
                let mut flat = Vec::new();
                for e in items {
                    match e {
                        Node::Op(p, sub) if p == o && o != "XOR" => flat.extend(sub),
                        e => flat.push(e),
                    }
                }
                Node::Op(o, flat)
            }
        })
    }

    fn unary(&mut self) -> Result<Node, String> {
        match self.next() {
            Some(Tok::Not) => Ok(Node::Not(Box::new(self.unary()?))),
            Some(Tok::Open) => {
                let e = self.seq()?;
                match self.next() {
                    Some(Tok::Close) => Ok(e),
                    _ => Err("missing ')'".into()),
                }
            }
            Some(&Tok::Count(n)) => {
                if !matches!(self.next(), Some(Tok::Open)) {
                    return Err(format!("COUNT{{{n}}} must be followed by '(' and leaves joined by OR"));
                }
                let names = match self.seq()? {
                    Node::Leaf(l) => vec![l],
                    Node::Op("OR", items) if items.iter().all(|x| matches!(x, Node::Leaf(_))) => items.into_iter().filter_map(|x| if let Node::Leaf(l) = x { Some(l) } else { None }).collect(),
                    _ => return Err(format!("COUNT{{{n}}}(...) takes leaf names joined by OR")),
                };
                match self.next() {
                    Some(Tok::Close) => Ok(Node::Count(n, names)),
                    _ => Err("missing ')'".into()),
                }
            }
            Some(Tok::Name(n)) => Ok(Node::Leaf(n.clone())),
            Some(Tok::Close) => Err("unexpected ')'".into()),
            Some(Tok::Op(o)) => Err(format!("{o} needs a leaf or '(' on each side")),
            None => Err("unexpected end of the query".into()),
        }
    }
}

pub fn parse(src: &str) -> Result<Node, String> {
    let mut p = Parser { toks: tokens(src)?, pos: 0 };
    let e = p.seq()?;
    if p.pos < p.toks.len() {
        return Err(if p.toks[p.pos] == Tok::Close { "unexpected ')'".into() } else { "missing AND, OR or THEN between two operands".into() });
    }
    Ok(e)
}

/// `old` renamed `new` in a query, whole names only.
pub fn rename(query: &str, old: &str, new: &str) -> String {
    let mut out = String::new();
    let mut rest = query;
    while let Some(c) = rest.chars().next() {
        if is_name_char(c) {
            let end = rest.find(|c| !is_name_char(c)).unwrap_or(rest.len());
            out.push_str(if &rest[..end] == old { new } else { &rest[..end] });
            rest = &rest[end..];
        } else {
            out.push(c);
            rest = &rest[c.len_utf8()..];
        }
    }
    out
}

// ---------- layout ----------

const LW: f64 = 210.0;
const LH: f64 = 74.0;
const OW: f64 = 92.0;
const OH: f64 = 34.0;
const GAP: f64 = 48.0;
const ROW: f64 = 132.0;
const PAD: f64 = 16.0;

enum Shape {
    Op { cx: f64, y: f64, label: String, class: &'static str, tip: &'static str },
    Leaf { x: f64, y: f64, name: String, neg: bool, count: Option<u64> },
    Edge { x1: f64, y1: f64, x2: f64, y2: f64, neg: bool, step: Option<usize> },
    Arrow { x1: f64, x2: f64, y: f64 },
}

fn width(n: &Node) -> f64 {
    match n {
        Node::Leaf(_) => LW,
        Node::Not(c) => width(c).max(OW),
        Node::Count(_, l) => (l.len() as f64 * (LW + GAP) - GAP).max(OW),
        Node::Op(_, items) => (items.iter().map(width).sum::<f64>() + GAP * (items.len() as f64 - 1.0)).max(OW),
    }
}

fn op_class(op: &str) -> (&'static str, &'static str) {
    match op {
        "AND" => ("and", "corr.and"),
        "OR" => ("or", "corr.or"),
        "XOR" => ("xor", "corr.xor"),
        "THEN" => ("then", "corr.then"),
        _ => ("", ""),
    }
}

/// Places `n` with its left edge at `x`; returns the centre and half width of its top node.
fn place(n: &Node, x: f64, depth: usize, neg: bool, out: &mut Vec<Shape>, max_depth: &mut usize) -> (f64, f64) {
    *max_depth = (*max_depth).max(depth);
    let y = PAD + depth as f64 * ROW;
    let w = width(n);
    let leaf = |name: &str, lx: f64, count: Option<u64>, out: &mut Vec<Shape>| out.push(Shape::Leaf { x: lx, y, name: name.to_string(), neg, count });
    match n {
        Node::Leaf(name) => {
            leaf(name, x, None, out);
            (x + LW / 2.0, LW / 2.0)
        }
        _ => {
            let (label, class, tip, kids): (String, &'static str, &'static str, Vec<&Node>) = match n {
                Node::Not(c) => ("NOT".into(), "not", "corr.not", vec![c]),
                Node::Count(k, _) => (format!("COUNT ≥ {k}"), "count", "corr.count", vec![]),
                Node::Op(o, items) => {
                    let (c, tip) = op_class(o);
                    (o.to_string(), c, tip, items.iter().collect())
                }
                Node::Leaf(_) => unreachable!(),
            };
            let cx = x + w / 2.0;
            let child_neg = neg || matches!(n, Node::Not(_));
            let mut tops = Vec::new();
            if let Node::Count(k, names) = n {
                let total = names.len() as f64 * (LW + GAP) - GAP;
                let mut lx = x + (w - total) / 2.0;
                for name in names {
                    *max_depth = (*max_depth).max(depth + 1);
                    out.push(Shape::Leaf { x: lx, y: y + ROW, name: name.clone(), neg, count: Some(*k) });
                    tops.push((lx + LW / 2.0, LW / 2.0));
                    lx += LW + GAP;
                }
            } else {
                let total = kids.iter().map(|k| width(k)).sum::<f64>() + GAP * (kids.len() as f64 - 1.0);
                let mut kx = x + (w - total) / 2.0;
                for k in &kids {
                    tops.push(place(k, kx, depth + 1, child_neg, out, max_depth));
                    kx += width(k) + GAP;
                }
            }
            let then = class == "then";
            for (i, (ccx, _)) in tops.iter().enumerate() {
                out.push(Shape::Edge { x1: cx, y1: y + OH, x2: *ccx, y2: y + ROW, neg: child_neg, step: then.then_some(i + 1) });
            }
            if then {
                for w2 in tops.windows(2) {
                    let ((a, ha), (b, hb)) = (w2[0], w2[1]);
                    let half = |h: f64| if h >= LW / 2.0 { LH / 2.0 } else { OH / 2.0 };
                    out.push(Shape::Arrow { x1: a + ha + 4.0, x2: b - hb - 4.0, y: y + ROW + half(ha).min(half(hb)) });
                }
            }
            let half = op_w(&label) / 2.0;
            out.push(Shape::Op { cx, y, label, class, tip });
            (cx, half)
        }
    }
}

fn op_w(label: &str) -> f64 {
    (label.chars().count() as f64 * 8.5 + 28.0).max(72.0)
}

fn clip(s: &str, n: usize) -> String {
    if s.chars().count() > n { format!("{}…", s.chars().take(n - 1).collect::<String>()) } else { s.to_string() }
}

/// One line describing a leaf's filter: the Lucene query, the EQL / ES|QL query, or the first filter as JSON.
pub fn filter_summary(leaf: &Y) -> String {
    let f = &leaf["filter"];
    if let Some(q) = f["eql"].as_str().or_else(|| f["esql"].as_str()) {
        return q.to_string();
    }
    let list = f.as_sequence().cloned().unwrap_or_default();
    let parts: Vec<String> = list
        .iter()
        .map(|x| {
            if let Some(q) = x["query"]["query_string"]["query"].as_str() {
                return q.to_string();
            }
            // `{term: {field: value}}` and its kin read as `field: value`.
            let one = |y: &Y| y.as_mapping().filter(|m| m.len() == 1).and_then(|m| m.iter().next()).map(|(k, v)| (k.as_str().unwrap_or_default().to_string(), v.clone()));
            match one(x) {
                Some((kind, body)) if matches!(kind.as_str(), "term" | "terms" | "match" | "match_phrase" | "wildcard" | "prefix" | "range" | "exists") => match one(&body) {
                    Some((field, v)) if kind == "exists" || field == "field" => format!("{} exists", crate::rule_form::show(&v)),
                    Some((field, Y::Sequence(l))) => format!("{field}: [{}]", l.iter().map(crate::rule_form::show).collect::<Vec<_>>().join(", ")),
                    Some((field, v)) if kind == "range" => format!("{field} {}", serde_json::to_string(&v).unwrap_or_default()),
                    Some((field, v)) => format!("{field}: {}", crate::rule_form::show(&v).replace('\n', " ")),
                    None => serde_json::to_string(x).unwrap_or_default(),
                },
                _ => serde_json::to_string(x).unwrap_or_default(),
            }
        })
        .collect();
    parts.join(" ∧ ")
}

#[component]
pub fn CorrTree(#[prop(into)] doc: Signal<Option<Y>>) -> impl IntoView {
    move || {
        let Some(d) = doc.get() else { return view! { <div class="supporting secondary">{t("form.yaml_invalid")}</div> }.into_any() };
        let q = d["correlation_query"].as_str().unwrap_or_default().to_string();
        if q.trim().is_empty() {
            return view! { <div class="supporting secondary">{t("corr.no_query")}</div> }.into_any();
        }
        let leaves = d["correlation_leaves"].clone();
        let tree = match parse(&q) {
            Ok(t) => t,
            Err(e) => return view! { <crate::ui::Banner variant="error" text=format!("correlation_query: {e}")/> }.into_any(),
        };
        // A top-level NOT is split off by the daemon: draw it like any other.
        let mut shapes = Vec::new();
        let mut depth = 0;
        place(&tree, PAD, 0, false, &mut shapes, &mut depth);
        let w = width(&tree) + 2.0 * PAD;
        let h = depth as f64 * ROW + LH + 2.0 * PAD;
        let pivot = match &d["query_key"] {
            Y::Sequence(s) => s.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>().join(", "),
            v => v.as_str().unwrap_or_default().to_string(),
        };
        let tf = crate::rule_form::timedelta_text(&d["timeframe"]);
        let (edges, rest): (Vec<_>, Vec<_>) = shapes.into_iter().partition(|s| matches!(s, Shape::Edge { .. } | Shape::Arrow { .. }));
        let draw = |s: Shape| -> AnyView {
            match s {
                Shape::Edge { x1, y1, x2, y2, neg, step } => {
                    let my = (y1 + y2) / 2.0;
                    let d = format!("M{x1},{y1} C{x1},{my} {x2},{my} {x2},{y2}");
                    let badge = step.map(|n| {
                        let (bx, by) = (x1 + (x2 - x1) * 0.62, y1 + (y2 - y1) * 0.62);
                        view! { <g class="ct-step"><circle cx=bx cy=by r="10"/><text x=bx y=by>{n}</text></g> }
                    });
                    view! { <path class=if neg { "ct-edge neg" } else { "ct-edge" } d=d/>{badge} }.into_any()
                }
                Shape::Arrow { x1, x2, y } => view! { <path class="ct-seq" d=format!("M{x1},{y} L{x2},{y}") marker-end="url(#ct-arrow)"/> }.into_any(),
                Shape::Op { cx, y, label, class, tip } => {
                    let ow = op_w(&label);
                    view! {
                        <g class=format!("ct-op {class}")>
                            <title>{t(tip)}</title>
                            <rect x=cx - ow / 2.0 y=y width=ow height=OH rx=OH / 2.0/>
                            <text x=cx y=y + OH / 2.0>{label}</text>
                        </g>
                    }
                    .into_any()
                }
                Shape::Leaf { x, y, name, neg, count } => {
                    let leaf = leaves.get(name.as_str()).cloned();
                    let missing = leaf.is_none();
                    let leaf = leaf.unwrap_or(Y::Null);
                    let summary = filter_summary(&leaf);
                    let n = leaf["num_events"].as_u64().unwrap_or(1);
                    let mut meta = Vec::new();
                    if count.is_none() && n > 1 {
                        meta.push(format!("≥ {n} {}", t("corr.events")));
                    }
                    if let Some(i) = leaf["index"].as_str() {
                        meta.push(i.to_string());
                    }
                    if let Some(k) = leaf["query_key"].as_str() {
                        meta.push(format!("⚷ {k}"));
                    }
                    let line2 = if missing { t("corr.missing").to_string() } else { clip(&summary, 30) };
                    let class = format!("ct-leaf{}{}", if neg { " neg" } else { "" }, if missing { " missing" } else { "" });
                    let band = leaves.as_mapping().and_then(|m| m.keys().position(|k| k.as_str() == Some(name.as_str()))).filter(|_| !neg).map(|i| format!("fill: {}", crate::ui::color(i))).unwrap_or_default();
                    let tip = format!("{name}\n{summary}");
                    view! {
                        <g class=class>
                            <title>{tip}</title>
                            <rect x=x y=y width=LW height=LH rx="10"/>
                            <rect class="ct-band" style=band x=x y=y width="6" height=LH rx="3"/>
                            <text class="ct-name" x=x + 16.0 y=y + 20.0>{clip(&name, 24)}</text>
                            <text class="ct-filter" x=x + 16.0 y=y + 41.0>{line2}</text>
                            <text class="ct-meta" x=x + 16.0 y=y + 60.0>{clip(&meta.join(" · "), 32)}</text>
                        </g>
                    }
                    .into_any()
                }
            }
        };
        view! {
            <div class="hstack gap-2 wrap supporting">
                {(!pivot.is_empty()).then(|| view! { <span class="token mono">{format!("{} {pivot}", t("corr.pivot"))}</span> })}
                {(!tf.is_empty()).then(|| view! { <span class="token">{format!("{} {tf}", t("corr.window"))}</span> })}
                <span class="fill"></span>
                <span class="ct-legend and">"AND"</span><span class="ct-legend or">"OR"</span><span class="ct-legend xor">"XOR"</span>
                <span class="ct-legend then">"THEN"</span><span class="ct-legend not">"NOT"</span><span class="ct-legend count">"COUNT"</span>
            </div>
            <div class="ct-scroll">
                <svg class="ct" width=w height=h viewBox=format!("0 0 {w} {h}") role="img" aria-label=format!("correlation_query: {q}")>
                    <defs>
                        <marker id="ct-arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
                            <path d="M0,0 L10,5 L0,10 z"/>
                        </marker>
                    </defs>
                    {edges.into_iter().map(draw).collect_view()}
                    {rest.into_iter().map(draw).collect_view()}
                </svg>
            </div>
            <code class="supporting secondary">{q}</code>
        }
        .into_any()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_like_the_daemon() {
        use Node::*;
        let l = |s: &str| Leaf(s.into());
        assert_eq!(parse("a THEN b THEN c").unwrap(), Op("THEN", vec![l("a"), l("b"), l("c")]));
        assert_eq!(parse("(a AND b) AND c").unwrap(), Op("AND", vec![l("a"), l("b"), l("c")]));
        assert_eq!(parse("(a XOR b) XOR c").unwrap(), Op("XOR", vec![Op("XOR", vec![l("a"), l("b")]), l("c")]));
        assert_eq!(parse("a THEN NOT b THEN c").unwrap(), Op("THEN", vec![l("a"), Not(Box::new(l("b"))), l("c")]));
        assert_eq!(parse("COUNT{3}(a OR b) AND c").unwrap(), Op("AND", vec![Count(3, vec!["a".into(), "b".into()]), l("c")]));
        assert_eq!(parse("count AND b").unwrap(), Op("AND", vec![l("count"), l("b")]));
        assert!(parse("a AND b OR c").unwrap_err().contains("mixed"));
        assert!(parse("a b").is_err());
        assert!(parse("(a AND b").is_err());
        assert!(parse("COUNT{0}(a)").is_err());
        assert_eq!(rename("a THEN ab AND (a)", "a", "x"), "x THEN ab AND (x)");
    }
}
