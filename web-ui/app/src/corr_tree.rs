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

const LW: f64 = 260.0;
const LH: f64 = 74.0;
const OH: f64 = 34.0;
const PAD: f64 = 16.0;
/// Above this width the tree is laid out left to right, leaves stacked, so that it grows down the page.
const MAX_WIDTH: f64 = 980.0;

/// The width the card can give the tree: the window less the navigation and the card's padding.
fn max_width() -> f64 {
    window().inner_width().ok().and_then(|w| w.as_f64()).map(|w| w - 320.0).unwrap_or(MAX_WIDTH).max(MAX_WIDTH)
}

#[derive(Clone, Copy)]
struct Rect {
    x: f64,
    y: f64,
    w: f64,
    h: f64,
}

enum Shape {
    Op { r: Rect, label: String, class: &'static str, tip: &'static str },
    Leaf { r: Rect, name: String, neg: bool, count: Option<u64> },
    Edge { x1: f64, y1: f64, x2: f64, y2: f64, down: bool, neg: bool, step: Option<usize> },
    Arrow { x1: f64, y1: f64, x2: f64, y2: f64 },
}

/// `down`: root on top, children below; else root on the left, children to the right. Breadth is the axis
/// along which siblings are placed.
struct Layout {
    down: bool,
    /// Left to right: the distance between two levels, spread to fill the width.
    col: f64,
    shapes: Vec<Shape>,
    w: f64,
    h: f64,
}

fn op_label(n: &Node) -> (String, &'static str, &'static str) {
    match n {
        Node::Not(_) => ("NOT".into(), "not", "corr.not"),
        Node::Count(k, _) => (format!("COUNT ≥ {k}"), "count", "corr.count"),
        Node::Op(o, _) => match *o {
            "AND" => ("AND".into(), "and", "corr.and"),
            "OR" => ("OR".into(), "or", "corr.or"),
            "XOR" => ("XOR".into(), "xor", "corr.xor"),
            _ => ("THEN".into(), "then", "corr.then"),
        },
        Node::Leaf(_) => (String::new(), "", ""),
    }
}

impl Layout {
    fn leaf_b(&self) -> f64 {
        if self.down { LW } else { LH }
    }
    fn op_b(&self, label: &str) -> f64 {
        if self.down { op_w(label) } else { OH }
    }
    fn gap(&self) -> f64 {
        if self.down { 48.0 } else { 30.0 }
    }

    /// Size of `n` along the breadth axis.
    fn breadth(&self, n: &Node) -> f64 {
        let own = self.op_b(&op_label(n).0);
        match n {
            Node::Leaf(_) => self.leaf_b(),
            Node::Not(c) => self.breadth(c).max(own),
            Node::Count(_, l) => (l.len() as f64 * (self.leaf_b() + self.gap()) - self.gap()).max(own),
            Node::Op(_, items) => (items.iter().map(|i| self.breadth(i)).sum::<f64>() + self.gap() * (items.len() as f64 - 1.0)).max(own),
        }
    }

    /// A box of `w` x `h` centred on `c` along the breadth axis, at `depth`.
    fn rect(&mut self, c: f64, depth: usize, w: f64, h: f64) -> Rect {
        let r = if self.down { Rect { x: c - w / 2.0, y: PAD + depth as f64 * 132.0, w, h } } else { Rect { x: PAD + depth as f64 * self.col, y: c - h / 2.0, w, h } };
        self.w = self.w.max(r.x + r.w + PAD);
        self.h = self.h.max(r.y + r.h + PAD);
        r
    }

    fn leaf(&mut self, name: &str, c: f64, depth: usize, neg: bool, count: Option<u64>) -> Rect {
        let r = self.rect(c, depth, LW, LH);
        self.shapes.push(Shape::Leaf { r, name: name.to_string(), neg, count });
        r
    }

    /// Places `n` with its breadth starting at `start`; returns the box of its top node.
    fn place(&mut self, n: &Node, start: f64, depth: usize, neg: bool) -> Rect {
        let b = self.breadth(n);
        let c = start + b / 2.0;
        if let Node::Leaf(name) = n {
            return self.leaf(name, c, depth, neg, None);
        }
        let (label, class, tip) = op_label(n);
        let r = self.rect(c, depth, op_w(&label), OH);
        let child_neg = neg || matches!(n, Node::Not(_));
        let gap = self.gap();
        let mut kids = Vec::new();
        match n {
            Node::Count(k, names) => {
                let total = names.len() as f64 * (self.leaf_b() + gap) - gap;
                let mut s = start + (b - total) / 2.0;
                for name in names {
                    kids.push(self.leaf(name, s + self.leaf_b() / 2.0, depth + 1, neg, Some(*k)));
                    s += self.leaf_b() + gap;
                }
            }
            Node::Not(x) => kids.push(self.place(x, start + (b - self.breadth(x)) / 2.0, depth + 1, child_neg)),
            Node::Op(_, items) => {
                let total = items.iter().map(|i| self.breadth(i)).sum::<f64>() + gap * (items.len() as f64 - 1.0);
                let mut s = start + (b - total) / 2.0;
                for i in items {
                    kids.push(self.place(i, s, depth + 1, child_neg));
                    s += self.breadth(i) + gap;
                }
            }
            Node::Leaf(_) => unreachable!(),
        }
        let then = class == "then";
        let down = self.down;
        for (i, k) in kids.iter().enumerate() {
            let (x1, y1, x2, y2) = if down { (r.x + r.w / 2.0, r.y + r.h, k.x + k.w / 2.0, k.y) } else { (r.x + r.w, r.y + r.h / 2.0, k.x, k.y + k.h / 2.0) };
            self.shapes.push(Shape::Edge { x1, y1, x2, y2, down, neg: child_neg, step: then.then_some(i + 1) });
        }
        if then {
            for p in kids.windows(2) {
                let (a, z) = (p[0], p[1]);
                let arrow = if down {
                    let y = a.y + a.h.min(z.h) / 2.0;
                    Shape::Arrow { x1: a.x + a.w + 4.0, y1: y, x2: z.x - 4.0, y2: y }
                } else {
                    let x = a.x + a.w.min(z.w) / 2.0;
                    Shape::Arrow { x1: x, y1: a.y + a.h + 3.0, x2: x, y2: z.y - 3.0 }
                };
                self.shapes.push(arrow);
            }
        }
        self.shapes.push(Shape::Op { r, label, class, tip });
        r
    }
}

fn depth(n: &Node) -> usize {
    match n {
        Node::Leaf(_) => 0,
        Node::Count(..) => 1,
        Node::Not(c) => 1 + depth(c),
        Node::Op(_, items) => 1 + items.iter().map(depth).max().unwrap_or(0),
    }
}

fn layout(tree: &Node, max: f64) -> Layout {
    let mut l = Layout { down: true, col: 190.0, shapes: vec![], w: 0.0, h: 0.0 };
    if l.breadth(tree) + 2.0 * PAD > max {
        l.down = false;
        let d = depth(tree).max(1) as f64;
        l.col = ((max - 2.0 * PAD - LW) / d).clamp(190.0, 420.0);
    }
    l.place(tree, PAD, 0, false);
    l
}

fn op_w(label: &str) -> f64 {
    (label.chars().count() as f64 * 8.5 + 28.0).max(72.0)
}

fn clip(s: &str, n: usize) -> String {
    if s.chars().count() > n { format!("{}…", s.chars().take(n - 1).collect::<String>()) } else { s.to_string() }
}

/// One line describing a leaf's filter: the EQL / ES|QL query, or the Query DSL written the Lucene way.
pub fn filter_summary(leaf: &Y) -> String {
    let f = &leaf["filter"];
    f["eql"].as_str().or_else(|| f["esql"].as_str()).map(String::from).unwrap_or_else(|| dsl(f))
}

fn one(y: &Y) -> Option<(&str, &Y)> {
    y.as_mapping().filter(|m| m.len() == 1).and_then(|m| m.iter().next()).and_then(|(k, v)| Some((k.as_str()?, v)))
}

fn join(items: &[Y], op: &str) -> String {
    let parts: Vec<String> = items.iter().map(dsl).filter(|p| !p.is_empty()).collect();
    if parts.len() > 1 && op == " OR " { format!("({})", parts.join(op)) } else { parts.join(op) }
}

/// Query DSL as a Lucene-like line: `{term: {a: b}}` is `a: b`, `bool.should` an `OR`, `must_not` a `NOT`.
fn dsl(y: &Y) -> String {
    let show = crate::rule_form::show;
    if let Y::Sequence(items) = y {
        return join(items, " AND ");
    }
    let Some((kind, body)) = one(y) else { return serde_json::to_string(y).unwrap_or_default() };
    let field = one(body);
    match (kind, field) {
        ("query", _) | ("constant_score", _) => dsl(body.get("filter").unwrap_or(body)),
        ("query_string", _) => show(&body["query"]),
        ("bool", _) => {
            let list = |k: &str| match &body[k] {
                Y::Sequence(s) => s.clone(),
                Y::Null => vec![],
                v => vec![v.clone()],
            };
            let mut parts = vec![join(&list("must"), " AND "), join(&list("filter"), " AND "), join(&list("should"), " OR ")];
            parts.extend(list("must_not").iter().map(|x| format!("NOT {}", dsl(x))));
            parts.retain(|p| !p.is_empty());
            parts.join(" AND ")
        }
        ("exists", _) => format!("_exists_:{}", show(&body["field"])),
        ("terms", Some((f, Y::Sequence(v)))) => format!("{f}: ({})", v.iter().map(show).collect::<Vec<_>>().join(" OR ")),
        ("range", Some((f, r))) => {
            let b = |k: &str| show(&r[k]);
            let (lo, hi) = (if r["gte"].is_null() { b("gt") } else { b("gte") }, if r["lte"].is_null() { b("lt") } else { b("lte") });
            format!("{f}: [{} TO {}]", if lo.is_empty() { "*".into() } else { lo }, if hi.is_empty() { "*".into() } else { hi })
        }
        ("term" | "match" | "match_phrase" | "wildcard" | "prefix" | "regexp", Some((f, v))) => {
            let v = if v.is_mapping() { ["value", "query", "wildcard"].iter().map(|k| &v[*k]).find(|x| !x.is_null()).cloned().unwrap_or(Y::Null) } else { v.clone() };
            let v = show(&v);
            match kind {
                "prefix" => format!("{f}: {v}*"),
                "regexp" => format!("{f}: /{v}/"),
                "match_phrase" => format!("{f}: \"{v}\""),
                _ => format!("{f}: {v}"),
            }
        }
        _ => serde_json::to_string(y).unwrap_or_default(),
    }
}

#[component]
pub fn CorrTree(#[prop(into)] doc: Signal<Option<Y>>) -> impl IntoView {
    // Holding the button down and moving pans the tree: (pointer x, y, scroll left, top) at the press.
    let scroller = NodeRef::<leptos::html::Div>::new();
    let drag = StoredValue::new(None::<(i32, i32, i32, i32)>);
    let end = move || {
        drag.set_value(None);
        if let Some(el) = scroller.get_untracked() {
            let _ = el.class_list().remove_1("is-dragging");
        }
    };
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
        let Layout { shapes, w, h, .. } = layout(&tree, max_width());
        let pivot = match &d["query_key"] {
            Y::Sequence(s) => s.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>().join(", "),
            v => v.as_str().unwrap_or_default().to_string(),
        };
        let tf = crate::rule_form::timedelta_text(&d["timeframe"]);
        let (edges, rest): (Vec<_>, Vec<_>) = shapes.into_iter().partition(|s| matches!(s, Shape::Edge { .. } | Shape::Arrow { .. }));
        let draw = |s: Shape| -> AnyView {
            match s {
                Shape::Edge { x1, y1, x2, y2, down, neg, step } => {
                    let (mx, my) = ((x1 + x2) / 2.0, (y1 + y2) / 2.0);
                    let d = if down { format!("M{x1},{y1} C{x1},{my} {x2},{my} {x2},{y2}") } else { format!("M{x1},{y1} C{mx},{y1} {mx},{y2} {x2},{y2}") };
                    let badge = step.map(|n| {
                        let (bx, by) = (x1 + (x2 - x1) * 0.62, y1 + (y2 - y1) * 0.62);
                        view! { <g class="ct-step"><circle cx=bx cy=by r="10"/><text x=bx y=by>{n}</text></g> }
                    });
                    view! { <path class=if neg { "ct-edge neg" } else { "ct-edge" } d=d/>{badge} }.into_any()
                }
                Shape::Arrow { x1, y1, x2, y2 } => view! { <path class="ct-seq" d=format!("M{x1},{y1} L{x2},{y2}") marker-end="url(#ct-arrow)"/> }.into_any(),
                Shape::Op { r, label, class, tip } => {
                    view! {
                        <g class=format!("ct-op {class}")>
                            <title>{t(tip)}</title>
                            <rect x=r.x y=r.y width=r.w height=r.h rx=OH / 2.0/>
                            <text x=r.x + r.w / 2.0 y=r.y + OH / 2.0>{label}</text>
                        </g>
                    }
                    .into_any()
                }
                Shape::Leaf { r: Rect { x, y, .. }, name, neg, count } => {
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
                    let line2 = if missing { t("corr.missing").to_string() } else { clip(&summary, 33) };
                    let class = format!("ct-leaf{}{}", if neg { " neg" } else { "" }, if missing { " missing" } else { "" });
                    let band = leaves.as_mapping().and_then(|m| m.keys().position(|k| k.as_str() == Some(name.as_str()))).filter(|_| !neg).map(|i| format!("fill: {}", crate::ui::color(i))).unwrap_or_default();
                    let tip = format!("{name}\n{summary}");
                    view! {
                        <g class=class>
                            <title>{tip}</title>
                            <rect x=x y=y width=LW height=LH rx="10"/>
                            <rect class="ct-band" style=band x=x y=y width="6" height=LH rx="3"/>
                            // A nested svg clips any text longer than the card.
                            <svg x=x + 14.0 y=y width=LW - 24.0 height=LH>
                                <text class="ct-name" x="2" y="20">{clip(&name, 28)}</text>
                                <text class="ct-filter" x="2" y="41">{line2}</text>
                                <text class="ct-meta" x="2" y="60">{clip(&meta.join(" · "), 38)}</text>
                            </svg>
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
            <div class="ct-scroll" node_ref=scroller title=t("corr.drag")
                on:pointerdown=move |e: leptos::ev::PointerEvent| {
                    let Some(el) = scroller.get_untracked() else { return };
                    if e.button() != 0 {
                        return;
                    }
                    drag.set_value(Some((e.client_x(), e.client_y(), el.scroll_left(), el.scroll_top())));
                    let _ = el.set_pointer_capture(e.pointer_id());
                    let _ = el.class_list().add_1("is-dragging");
                }
                on:pointermove=move |e: leptos::ev::PointerEvent| {
                    if let (Some((x, y, l, t)), Some(el)) = (drag.get_value(), scroller.get_untracked()) {
                        el.set_scroll_left(l - (e.client_x() - x));
                        el.set_scroll_top(t - (e.client_y() - y));
                    }
                }
                on:pointerup=move |_| end()
                on:pointercancel=move |_| end()>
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

    #[test]
    fn dsl_reads_like_lucene() {
        let y = |s: &str| serde_yaml_ng::from_str::<Y>(s).unwrap();
        assert_eq!(dsl(&y("[{term: {a: b}}, {terms: {c: [1, 2]}}]")), "a: b AND c: (1 OR 2)");
        assert_eq!(dsl(&y("[{bool: {should: [{wildcard: {u: {value: '*x*'}}}, {match_phrase: {m: 'p q'}}], must_not: [{exists: {field: e}}]}}]")), "(u: *x* OR m: \"p q\") AND NOT _exists_:e");
        assert_eq!(dsl(&y("[{range: {n: {gte: 5}}}]")), "n: [5 TO *]");
        assert_eq!(dsl(&y("[{query: {query_string: {query: 'a:1'}}}]")), "a:1");
    }

    #[test]
    fn wide_trees_grow_down_the_page() {
        assert!(layout(&parse("a THEN b").unwrap(), MAX_WIDTH).down);
        let wide = layout(&parse("(a AND b AND c) OR (d AND e AND f)").unwrap(), MAX_WIDTH);
        assert!(!wide.down && wide.w <= MAX_WIDTH + 0.5);
    }
}
