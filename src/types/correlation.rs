//! `correlation_query` of a `correlation` rule: the boolean expression over the rule's leaves, and its progress for one chain.

use super::*;
use anyhow::{Context, bail};

#[derive(Clone, Copy, Debug, PartialEq)]
enum Op {
    And,
    Or,
    Xor,
    Then,
}

impl Op {
    fn name(self) -> &'static str {
        match self {
            Op::And => "AND",
            Op::Or => "OR",
            Op::Xor => "XOR",
            Op::Then => "THEN",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum Expr {
    /// Index into the rule's leaves.
    Leaf(usize),
    /// `COUNT{n}(a OR b ...)`: `n` events in total over these leaves (indices into the rule's leaves).
    Count(u64, Vec<usize>),
    Not(Box<Expr>),
    And(Vec<Expr>),
    Or(Vec<Expr>),
    /// Exactly one operand completes by the end of the window; only at the top of the query.
    Xor(Vec<Expr>),
    Then(Vec<Expr>),
}

/// A `correlation_query`, split for evaluation: what must happen, and what must not happen within the window.
#[derive(Clone, Debug)]
pub struct Query {
    pub positive: Expr,
    /// Operands of the top-level `NOT`s.
    pub negated: Vec<Expr>,
    /// `... THEN NOT x`: the negated part counts only after `positive` completed (otherwise from the start of the chain).
    pub after: bool,
    /// The query with upper-case keywords, and each negated operand the same way, for alert text.
    pub text: String,
    pub negated_text: Vec<String>,
    /// For a top-level `XOR`, its operands as text (empty otherwise).
    pub xor: Vec<String>,
}

impl Query {
    /// The match is known only when the window ends: something must not happen, or only one operand of a `XOR` may.
    pub fn waits(&self) -> bool {
        !self.negated.is_empty() || !self.xor.is_empty()
    }
}

pub const KEYWORDS: [&str; 5] = ["AND", "OR", "XOR", "THEN", "NOT"];

#[derive(Debug, PartialEq)]
enum Tok {
    Open,
    Close,
    Not,
    /// `COUNT{n}`; the `(` follows as a token of its own.
    Count(u64),
    Op(Op),
    Name(String),
}

fn tokens(src: &str) -> Result<Vec<Tok>> {
    let mut out = Vec::new();
    let mut chars = src.char_indices().peekable();
    while let Some(&(i, c)) = chars.peek() {
        match c {
            '(' | ')' => {
                out.push(if c == '(' { Tok::Open } else { Tok::Close });
                chars.next();
            }
            c if c.is_whitespace() => {
                chars.next();
            }
            c if is_name_char(c) => {
                let mut end = i;
                while let Some(&(j, c)) = chars.peek().filter(|(_, c)| is_name_char(*c)) {
                    end = j + c.len_utf8();
                    chars.next();
                }
                let word = &src[i..end];
                // `COUNT{n}` is a keyword only with its braces: a leaf may still be named `count`.
                let rest = src[end..].trim_start();
                if word.eq_ignore_ascii_case("count") && rest.starts_with('{') {
                    let close = rest.find('}').context("COUNT{ is missing its '}'")?;
                    let n = rest[1..close].trim().parse::<u64>().ok().filter(|n| *n > 0).with_context(|| format!("COUNT{} needs a positive integer", &rest[..=close]))?;
                    let target = src.len() - rest.len() + close + 1;
                    while chars.peek().is_some_and(|&(j, _)| j < target) {
                        chars.next();
                    }
                    out.push(Tok::Count(n));
                    continue;
                }
                out.push(match word.to_ascii_uppercase().as_str() {
                    "AND" => Tok::Op(Op::And),
                    "OR" => Tok::Op(Op::Or),
                    "XOR" => Tok::Op(Op::Xor),
                    "THEN" => Tok::Op(Op::Then),
                    "NOT" => Tok::Not,
                    _ => Tok::Name(word.to_string()),
                });
            }
            _ => bail!("unexpected character {c:?}"),
        }
    }
    Ok(out)
}

pub fn is_name_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_' || c == '-'
}

struct Parser<'a> {
    toks: Vec<Tok>,
    pos: usize,
    leaves: &'a [String],
}

impl Parser<'_> {
    fn next(&mut self) -> Option<&Tok> {
        self.pos += 1;
        self.toks.get(self.pos - 1)
    }

    /// Operands joined by one operator: mixing operators needs parentheses.
    fn seq(&mut self) -> Result<Expr> {
        let mut items = vec![self.unary()?];
        let mut op: Option<Op> = None;
        while let Some(&Tok::Op(o)) = self.toks.get(self.pos) {
            if let Some(p) = op
                && p != o
            {
                bail!("{} and {} cannot be mixed without parentheses", p.name(), o.name());
            }
            op = Some(o);
            self.pos += 1;
            items.push(self.unary()?);
        }
        Ok(match op {
            None => items.pop().expect("one operand"),
            Some(o) => join(o, items),
        })
    }

    fn unary(&mut self) -> Result<Expr> {
        let leaves = self.leaves;
        match self.next() {
            Some(Tok::Not) => Ok(Expr::Not(Box::new(self.unary()?))),
            Some(Tok::Open) => {
                let e = self.seq()?;
                match self.next() {
                    Some(Tok::Close) => Ok(e),
                    _ => bail!("missing ')'"),
                }
            }
            Some(&Tok::Count(n)) => {
                if !matches!(self.next(), Some(Tok::Open)) {
                    bail!("COUNT{{{n}}} must be followed by '(' and leaves joined by OR");
                }
                let ids = match self.seq()? {
                    Expr::Leaf(i) => vec![i],
                    Expr::Or(items) if items.iter().all(|x| matches!(x, Expr::Leaf(_))) => items.iter().map(|x| if let Expr::Leaf(i) = x { *i } else { unreachable!("checked above") }).collect(),
                    _ => bail!("COUNT{{{n}}}(...) takes leaf names joined by OR"),
                };
                match self.next() {
                    Some(Tok::Close) => Ok(Expr::Count(n, ids)),
                    _ => bail!("missing ')'"),
                }
            }
            Some(Tok::Name(n)) => match leaves.iter().position(|l| l == n) {
                Some(i) => Ok(Expr::Leaf(i)),
                None => bail!("unknown leaf {n} (leaves: {})", leaves.join(", ")),
            },
            Some(Tok::Close) => bail!("unexpected ')'"),
            Some(Tok::Op(o)) => bail!("{} needs a leaf or '(' on each side", o.name()),
            None => bail!("unexpected end of the query"),
        }
    }
}

/// `(a AND b) AND c` is `a AND b AND c`.
fn join(op: Op, items: Vec<Expr>) -> Expr {
    let mut flat = Vec::new();
    for e in items {
        match (op, e) {
            // `XOR` is not associative (`a XOR b XOR c` is exactly one of three), so it is never flattened.
            (Op::And, Expr::And(sub)) | (Op::Or, Expr::Or(sub)) | (Op::Then, Expr::Then(sub)) => flat.extend(sub),
            (_, e) => flat.push(e),
        }
    }
    match op {
        Op::And => Expr::And(flat),
        Op::Or => Expr::Or(flat),
        Op::Xor => Expr::Xor(flat),
        Op::Then => Expr::Then(flat),
    }
}

fn render(e: &Expr, leaves: &[String]) -> String {
    let wrap = |e: &Expr| match e {
        Expr::And(_) | Expr::Or(_) | Expr::Xor(_) | Expr::Then(_) => format!("({})", render(e, leaves)),
        _ => render(e, leaves),
    };
    let list = |items: &[Expr], sep: &str| items.iter().map(wrap).collect::<Vec<_>>().join(sep);
    match e {
        Expr::Leaf(i) => leaves[*i].clone(),
        Expr::Count(n, ids) => format!("COUNT{{{n}}}({})", ids.iter().map(|i| leaves[*i].as_str()).collect::<Vec<_>>().join(" OR ")),
        Expr::Not(x) => format!("NOT {}", wrap(x)),
        Expr::And(items) => list(items, " AND "),
        Expr::Or(items) => list(items, " OR "),
        Expr::Xor(items) => list(items, " XOR "),
        Expr::Then(items) => list(items, " THEN "),
    }
}

fn has_not(e: &Expr) -> bool {
    match e {
        Expr::Leaf(_) | Expr::Count(..) => false,
        Expr::Not(_) => true,
        Expr::And(items) | Expr::Or(items) | Expr::Xor(items) | Expr::Then(items) => items.iter().any(has_not),
    }
}

fn has_xor(e: &Expr) -> bool {
    match e {
        Expr::Leaf(_) | Expr::Count(..) => false,
        Expr::Not(x) => has_xor(x),
        Expr::Xor(_) => true,
        Expr::And(items) | Expr::Or(items) | Expr::Then(items) => items.iter().any(has_xor),
    }
}

fn mark_used(e: &Expr, used: &mut [bool]) {
    match e {
        Expr::Leaf(i) => used[*i] = true,
        Expr::Count(_, ids) => ids.iter().for_each(|i| used[*i] = true),
        Expr::Not(x) => mark_used(x, used),
        Expr::And(items) | Expr::Or(items) | Expr::Xor(items) | Expr::Then(items) => items.iter().for_each(|x| mark_used(x, used)),
    }
}

fn one_or(items: Vec<Expr>, many: fn(Vec<Expr>) -> Expr) -> Expr {
    if items.len() == 1 { items.into_iter().next().expect("one item") } else { many(items) }
}

const XOR_PLACE: &str = "XOR can only be used at the top of correlation_query, over leaves, COUNT or groups without XOR or NOT, alone or as `(a XOR b) AND NOT c`";

const NOT_PLACE: &str = "NOT can only be used at the top of correlation_query, as `x AND NOT y`, `x THEN NOT y` or between two steps of a top-level THEN (`x THEN NOT y THEN z`)";

/// Parses `src` over the leaf names. Every leaf must be used; `NOT` only at the top, next to something that happens.
pub fn parse(src: &str, leaves: &[String]) -> Result<Query> {
    let mut p = Parser { toks: tokens(src)?, pos: 0, leaves };
    if p.toks.is_empty() {
        bail!("correlation_query is empty");
    }
    let e = p.seq()?;
    match p.toks.get(p.pos) {
        None => {}
        Some(Tok::Close) => bail!("unexpected ')'"),
        Some(_) => bail!("missing AND, OR or THEN between two operands"),
    }
    let mut used = vec![false; leaves.len()];
    mark_used(&e, &mut used);
    if let Some(i) = used.iter().position(|u| !u) {
        bail!("leaf {} is not used in correlation_query", leaves[i]);
    }
    let text = render(&e, leaves);
    let (positive, negated, after) = match e {
        Expr::Not(_) => bail!("{NOT_PLACE}"),
        Expr::And(items) => {
            let (neg, pos): (Vec<Expr>, Vec<Expr>) = items.into_iter().partition(|x| matches!(x, Expr::Not(_)));
            if pos.is_empty() {
                bail!("{NOT_PLACE}");
            }
            let neg = neg.into_iter().map(|x| if let Expr::Not(inner) = x { *inner } else { unreachable!("partitioned") }).collect();
            (one_or(pos, Expr::And), neg, false)
        }
        Expr::Then(mut items) if matches!(items.last(), Some(Expr::Not(_))) => {
            let Some(Expr::Not(inner)) = items.pop() else { unreachable!("checked above") };
            (one_or(items, Expr::Then), vec![*inner], true)
        }
        e => (e, vec![], false),
    };
    // In a top-level `THEN`, a `NOT` between two steps guards the gap before the next step.
    let clean = match &positive {
        Expr::Then(items) => {
            matches!(items.first(), Some(x) if !matches!(x, Expr::Not(_)))
                && matches!(items.last(), Some(x) if !matches!(x, Expr::Not(_)))
                && items.iter().all(|x| match x {
                    Expr::Not(inner) => !has_not(inner),
                    x => !has_not(x),
                })
        }
        e => !has_not(e),
    };
    if !clean || negated.iter().any(has_not) {
        bail!("{NOT_PLACE}");
    }
    let xor = match &positive {
        Expr::Xor(items) => {
            if after || items.iter().any(has_xor) {
                bail!("{XOR_PLACE}");
            }
            let operand = |x: &Expr| if matches!(x, Expr::Leaf(_) | Expr::Count(..)) { render(x, leaves) } else { format!("({})", render(x, leaves)) };
            items.iter().map(operand).collect()
        }
        p if has_xor(p) => bail!("{XOR_PLACE}"),
        _ => vec![],
    };
    if negated.iter().any(has_xor) {
        bail!("{XOR_PLACE}");
    }
    if matches!(positive, Expr::Leaf(_)) && negated.is_empty() {
        bail!("correlation_query needs at least two leaves joined by AND, OR or THEN");
    }
    let negated_text = negated.iter().map(|x| render(x, leaves)).collect();
    Ok(Query { positive, negated, after, text, negated_text, xor })
}

/// Marks the leaves that a fresh `Progress` of `e` takes: the ones that can start a chain.
pub fn first_leaves(e: &Expr, out: &mut [bool]) {
    match e {
        Expr::Leaf(i) => out[*i] = true,
        Expr::Count(_, ids) => ids.iter().for_each(|i| out[*i] = true),
        Expr::And(items) | Expr::Or(items) | Expr::Xor(items) => items.iter().for_each(|x| first_leaves(x, out)),
        Expr::Then(items) => first_leaves(&items[0], out),
        Expr::Not(_) => unreachable!("NOT is split off at load"),
    }
}

/// Progress of one chain through an expression without `NOT`.
#[derive(Clone, Debug)]
pub struct Progress {
    pub done: bool,
    /// A `NOT` step of a `THEN` happened before the next step completed, or two operands of a `XOR` completed: the chain is dead.
    pub violated: bool,
    /// Leaf: events taken. `THEN`: the operand being waited for.
    n: u64,
    /// For a `NOT` step of a `THEN`, the progress of its operand.
    children: Vec<Progress>,
}

impl Progress {
    /// Whether operand `i` of a `XOR` has completed.
    pub fn operand_done(&self, i: usize) -> bool {
        self.children[i].done
    }

    pub fn new(e: &Expr) -> Self {
        let children = match e {
            Expr::Then(items) => items.iter().map(|x| if let Expr::Not(inner) = x { Progress::new(inner) } else { Progress::new(x) }).collect(),
            Expr::And(items) | Expr::Or(items) | Expr::Xor(items) => items.iter().map(Progress::new).collect(),
            Expr::Leaf(_) | Expr::Count(..) | Expr::Not(_) => vec![],
        };
        Progress { done: false, violated: false, n: 0, children }
    }

    /// Hands one document, matching the leaves `tags`, to the expression; true when a leaf took it, and `took[leaf]`
    /// set for each leaf that did. `need` is `num_events` per leaf (ignored inside `COUNT`). After a `THEN` operand completes, the next one only
    /// counts the documents that follow, so a document matching both sides counts once.
    pub fn feed(&mut self, e: &Expr, tags: &[usize], need: &[u64], took: &mut [bool]) -> bool {
        // A `XOR` keeps counting after its first operand completed: a second one ends the chain.
        if self.done && !matches!(e, Expr::Xor(_)) {
            return false;
        }
        match e {
            Expr::Xor(items) => {
                if self.violated {
                    return false;
                }
                let mut any = false;
                for (p, x) in self.children.iter_mut().zip(items) {
                    any |= p.feed(x, tags, need, took);
                }
                let done = self.children.iter().filter(|p| p.done).count();
                self.done = done >= 1;
                self.violated = done >= 2;
                any
            }
            Expr::Leaf(i) => {
                if !tags.contains(i) {
                    return false;
                }
                self.n += 1;
                self.done = self.n >= need[*i];
                took[*i] = true;
                true
            }
            Expr::Count(n, ids) => {
                // One document counts once, whatever number of the group's leaves it matches.
                let mut any = false;
                for i in ids.iter().filter(|i| tags.contains(i)) {
                    took[*i] = true;
                    any = true;
                }
                if any {
                    self.n += 1;
                    self.done = self.n >= *n;
                }
                any
            }
            Expr::And(items) | Expr::Or(items) => {
                let mut any = false;
                for (p, x) in self.children.iter_mut().zip(items) {
                    any |= p.feed(x, tags, need, took);
                }
                self.done = if matches!(e, Expr::And(_)) { self.children.iter().all(|p| p.done) } else { self.children.iter().any(|p| p.done) };
                any
            }
            Expr::Then(items) => {
                let mut i = self.n as usize;
                // `NOT` steps guard the gap from the previous step to the next one; the first and last step are never `NOT`.
                // An event matching a guard and the next step kills the chain.
                while let Expr::Not(x) = &items[i] {
                    let guard = &mut self.children[i];
                    guard.feed(x, tags, need, &mut vec![false; took.len()]);
                    self.violated |= guard.done;
                    i += 1;
                }
                if self.violated {
                    return false;
                }
                let any = self.children[i].feed(&items[i], tags, need, took);
                if self.children[i].done {
                    self.n = i as u64 + 1;
                    self.done = self.n as usize == items.len();
                }
                any
            }
            Expr::Not(_) => unreachable!("NOT is split off at load"),
        }
    }
}

/// Progress of one pivot value through the `correlation_query` of a `correlation` rule.
struct Chain {
    /// Time of the first event; the window `timeframe` is measured from here.
    first_ts: Ts,
    positive: Progress,
    negated: Vec<Progress>,
    /// With a `NOT` in the query: the event that completed the positive part, waiting for the end of the window.
    completed: Option<Event>,
    leaves: Vec<LeafRec>,
}

#[derive(Clone, Default)]
struct LeafRec {
    count: u64,
    first: Ts,
    last: Ts,
    /// The newest event of the leaf.
    doc: Option<Doc>,
}

/// `correlation`: the leaves happen on the same `query_key` value within `timeframe` of the first one, as the
/// `correlation_query` combines them. One match per completed chain; with a `NOT`, at the end of the window.
pub struct Correlation {
    names: Vec<String>,
    need: Vec<u64>,
    /// Leaves that can start a chain; other events of a pivot without one are skipped before anything is allocated.
    starts: Vec<bool>,
    query: Query,
    chains: FxHashMap<String, Chain>,
    /// Matches completing at or before this time were alerted by a previous run; replaying them only rebuilds state.
    pub(super) suppress_until: Option<Ts>,
}

impl Correlation {
    pub(super) fn new(rule: &Rule) -> Self {
        let spec = rule.correlation.as_ref().expect("correlation rules always have leaves");
        let mut starts = vec![false; spec.leaves.len()];
        first_leaves(&spec.query.positive, &mut starts);
        Correlation {
            names: spec.leaves.iter().map(|l| l.name.clone()).collect(),
            need: spec.leaves.iter().map(|l| l.num_events).collect(),
            starts,
            query: spec.query.clone(),
            chains: FxHashMap::default(),
            suppress_until: None,
        }
    }

    pub(super) fn add_events(&mut self, rule: &Rule, events: Vec<(Vec<usize>, Event)>, matches: &mut Vec<Doc>) {
        for (tags, ev) in events {
            self.add_event(rule, &tags, ev, matches);
        }
    }

    fn add_event(&mut self, rule: &Rule, tags: &[usize], ev: Event, matches: &mut Vec<Doc>) {
        let key = group_key(rule, &ev.doc);
        if self.chains.get(&key).is_some_and(|c| ev.ts - c.first_ts > tf(rule)) {
            let chain = self.chains.remove(&key).expect("checked above");
            self.expired(rule, &key, chain, matches);
        }
        let q = &self.query;
        let fresh = !self.chains.contains_key(&key);
        if fresh && !tags.iter().any(|t| self.starts[*t]) {
            return;
        }
        let chain = self.chains.entry(key.clone()).or_insert_with(|| Chain {
            first_ts: ev.ts,
            positive: Progress::new(&q.positive),
            negated: q.negated.iter().map(Progress::new).collect(),
            completed: None,
            leaves: vec![LeafRec::default(); self.names.len()],
        });
        let was_done = chain.positive.done;
        let mut took = vec![false; self.names.len()];
        let fed = chain.positive.feed(&q.positive, tags, &self.need, &mut took);
        if chain.positive.violated {
            // A `NOT` between two steps happened before the next step.
            self.chains.remove(&key);
            return;
        }
        if fed {
            for (rec, _) in chain.leaves.iter_mut().zip(&took).filter(|(_, t)| **t) {
                if rec.count == 0 {
                    rec.first = ev.ts;
                }
                rec.count += 1;
                rec.last = ev.ts;
                rec.doc = Some(ev.doc.clone());
            }
        } else if fresh {
            // Only an event of the positive part starts a chain.
            self.chains.remove(&key);
            return;
        }
        // `THEN NOT x`: x counts only after the positive part, and not with the event that completed it.
        if !q.after || was_done {
            let mut violated = false;
            for (p, x) in chain.negated.iter_mut().zip(&q.negated) {
                p.feed(x, tags, &self.need, &mut took);
                violated |= p.done;
            }
            if violated {
                self.chains.remove(&key);
                return;
            }
        }
        if chain.positive.done && !was_done {
            if !q.waits() {
                let chain = self.chains.remove(&key).expect("present");
                self.emit(rule, &key, &chain, ev, None, matches);
            } else {
                chain.completed = Some(ev);
            }
        }
    }

    /// A chain whose window ended: with a `NOT` in the query and the positive part complete, that is the match.
    fn expired(&mut self, rule: &Rule, key: &str, mut chain: Chain, matches: &mut Vec<Doc>) {
        if let Some(ev) = chain.completed.take() {
            self.emit(rule, key, &chain, ev, Some(chain.first_ts + tf(rule)), matches);
        }
    }

    /// `event` completed the positive part; `window_end` is set when the match is the end of the window (a `NOT` held).
    fn emit(&self, rule: &Rule, key: &str, chain: &Chain, event: Event, window_end: Option<Ts>, matches: &mut Vec<Doc>) {
        let completed = window_end.unwrap_or(event.ts);
        if self.suppress_until.is_some_and(|t| completed <= t) {
            return;
        }
        let mut leaves = Map::new();
        for (name, rec) in self.names.iter().zip(&chain.leaves) {
            if rec.count == 0 {
                leaves.insert(name.clone(), Value::Null);
                continue;
            }
            let mut o = rec.doc.clone().unwrap_or_default();
            o.insert("count".into(), json!(rec.count));
            o.insert("first".into(), json!(to_iso(rec.first)));
            o.insert("last".into(), json!(to_iso(rec.last)));
            leaves.insert(name.clone(), Value::Object(o));
        }
        // What did not happen: the operands of a `XOR` other than the one that did, and the negated parts.
        let absent: Vec<&str> =
            self.query.xor.iter().enumerate().filter(|(i, _)| !chain.positive.operand_done(*i)).map(|(_, t)| t.as_str()).chain(self.query.negated_text.iter().map(String::as_str)).collect();
        let info = json!({
            "key": key_value(key),
            "query": self.query.text,
            "first": to_iso(chain.first_ts),
            "last": to_iso(completed),
            "absent": if window_end.is_some() { json!(absent) } else { Value::Null },
            "leaves": leaves,
        });
        let mut m = into_match(rule, event);
        m.insert("correlation".into(), info);
        matches.push(m);
    }

    /// Drops chains whose window has ended; with a `NOT` in the query, the complete ones become matches.
    pub(super) fn garbage_collect(&mut self, rule: &Rule, ts: Ts, matches: &mut Vec<Doc>) {
        let mut due: Vec<(Ts, String)> = self.chains.iter().filter(|(_, c)| ts - c.first_ts > tf(rule)).map(|(k, c)| (c.first_ts, k.clone())).collect();
        due.sort();
        for (_, key) in due {
            if let Some(chain) = self.chains.remove(&key) {
                self.expired(rule, &key, chain, matches);
            }
        }
    }

    pub(super) fn match_str(&self, rule: &Rule, m: &Doc, ts_fmt: Option<&str>) -> String {
        let Some(info) = m.get("correlation") else { return String::new() };
        let when = |k: &str| info.get(k).and_then(Value::as_str).and_then(crate::time::parse_iso).map(|t| pretty(t, rule.use_local_time, ts_fmt));
        let (Some(first), Some(last)) = (when("first"), when("last")) else { return String::new() };
        let key = info.get("key").map_or_else(|| "None".into(), py_str);
        let query = &self.query.text;
        match info.get("absent").and_then(Value::as_array) {
            Some(absent) => {
                let absent: Vec<&str> = absent.iter().filter_map(Value::as_str).collect();
                format!("Correlated events for {key} ({query}) started at {first} and no {} within {}\n\n", absent.join(" or "), pretty_duration(tf(rule)))
            }
            None => format!("Correlated events for {key} ({query}) between {first} and {last}\n\n"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(n: &[&str]) -> Vec<String> {
        n.iter().map(|s| s.to_string()).collect()
    }

    fn q(src: &str) -> Result<Query> {
        parse(src, &names(&["a", "b", "c", "d"]))
    }

    #[test]
    fn parses_and_renders() {
        let query = q("(a or b) and C").unwrap_err();
        assert!(query.to_string().contains("unknown leaf C"), "{query}");
        let query = q("(a or b) and c THEN d").unwrap_err();
        assert!(query.to_string().contains("AND and THEN cannot be mixed without parentheses"), "{query}");
        let query = q("((a or b) and c) then d").unwrap();
        assert_eq!(query.text, "((a OR b) AND c) THEN d");
        assert_eq!(query.positive, Expr::Then(vec![Expr::And(vec![Expr::Or(vec![Expr::Leaf(0), Expr::Leaf(1)]), Expr::Leaf(2)]), Expr::Leaf(3)]));
        // Same operator nested is flattened.
        assert_eq!(q("(a THEN b) THEN (c THEN d)").unwrap().positive, Expr::Then((0..4).map(Expr::Leaf).collect()));
        assert_eq!(parse("a-1 AND b_2", &names(&["a-1", "b_2"])).unwrap().text, "a-1 AND b_2");
    }

    #[test]
    fn splits_negations() {
        let query = q("a THEN b THEN NOT (c OR d)").unwrap();
        assert_eq!(query.positive, Expr::Then(vec![Expr::Leaf(0), Expr::Leaf(1)]));
        assert_eq!(query.negated, vec![Expr::Or(vec![Expr::Leaf(2), Expr::Leaf(3)])]);
        assert!(query.after);
        assert_eq!(query.negated_text, vec!["c OR d"]);
        assert_eq!(query.text, "a THEN b THEN NOT (c OR d)");
        let query = q("a AND NOT b AND (c OR d) AND NOT b").unwrap();
        assert_eq!(query.positive, Expr::And(vec![Expr::Leaf(0), Expr::Or(vec![Expr::Leaf(2), Expr::Leaf(3)])]));
        assert_eq!(query.negated, vec![Expr::Leaf(1), Expr::Leaf(1)]);
        assert!(!query.after);
        // A leaf can be used twice, also once positive and once negated.
        let query = parse("a THEN NOT a", &names(&["a"])).unwrap();
        assert_eq!((query.positive, query.negated), (Expr::Leaf(0), vec![Expr::Leaf(0)]));
    }

    #[test]
    fn not_between_steps_of_a_then() {
        let query = q("a THEN NOT (b OR c) THEN d").unwrap();
        assert_eq!(query.text, "a THEN NOT (b OR c) THEN d");
        assert_eq!(query.positive, Expr::Then(vec![Expr::Leaf(0), Expr::Not(Box::new(Expr::Or(vec![Expr::Leaf(1), Expr::Leaf(2)]))), Expr::Leaf(3)]));
        assert!(query.negated.is_empty());
        // Together with a trailing NOT.
        let query = parse("a THEN NOT b THEN c THEN NOT d", &names(&["a", "b", "c", "d"])).unwrap();
        assert!(query.after && query.negated == vec![Expr::Leaf(3)]);
        assert!(matches!(&query.positive, Expr::Then(items) if items.len() == 3));
    }

    #[test]
    fn parses_count() {
        let query = q("count {5} (a or b or c) then d").unwrap();
        assert_eq!(query.text, "COUNT{5}(a OR b OR c) THEN d");
        assert_eq!(query.positive, Expr::Then(vec![Expr::Count(5, vec![0, 1, 2]), Expr::Leaf(3)]));
        assert_eq!(q("a AND NOT COUNT{2}(b OR c) AND d").unwrap().negated, vec![Expr::Count(2, vec![1, 2])]);
        // Only with braces is it a keyword.
        assert_eq!(parse("count THEN x", &names(&["count", "x"])).unwrap().positive, Expr::Then(vec![Expr::Leaf(0), Expr::Leaf(1)]));
        let err = |s: &str| q(s).map(|_| ()).unwrap_err().to_string();
        assert!(err("COUNT{0}(a OR b) THEN c AND d").contains("positive integer"));
        assert!(err("COUNT{x}(a OR b)").contains("positive integer"));
        assert!(err("COUNT{3 (a OR b)").contains("missing its '}'"));
        assert!(err("COUNT{3} a OR b").contains("followed by '('"));
        assert!(err("COUNT{3}(a AND b) THEN c THEN d").contains("joined by OR"));
        assert!(err("COUNT{3}(a OR COUNT{2}(b OR c)) THEN d").contains("joined by OR"));
        assert!(err("COUNT{3}(a OR b) THEN c").contains("leaf d is not used"));
    }

    #[test]
    fn count_sums_leaves() {
        let one = [1, 1, 1, 1];
        // Per-leaf `num_events` is ignored inside COUNT; each document counts once.
        let need = [9, 9, 9, 1];
        assert_eq!(run("COUNT{3}(a OR b OR c) THEN d", &need, &[0, 1, 3, 2, 3]), (vec![true, true, false, true, true], true));
        assert!(!run("COUNT{3}(a OR b OR c) THEN d", &one, &[0, 0, 3]).1);
        let query = q("COUNT{2}(a OR b) THEN (c AND d)").unwrap();
        let mut p = Progress::new(&query.positive);
        let mut took = [false; 4];
        assert!(p.feed(&query.positive, &[0, 1], &one, &mut took));
        assert_eq!(took, [true, true, false, false]);
        assert!(!p.done, "a document matching two leaves of the group is one event");
    }

    #[test]
    fn parses_xor() {
        let query = q("a xor (b and c) xor COUNT{2}(d)").unwrap();
        assert_eq!(query.text, "a XOR (b AND c) XOR COUNT{2}(d)");
        assert_eq!(query.xor, vec!["a", "(b AND c)", "COUNT{2}(d)"]);
        assert!(query.waits());
        // Not flattened and not nested.
        assert!(q("(a XOR b) XOR (c XOR d)").is_err());
        let query = q("(a XOR b) AND NOT (c OR d)").unwrap();
        assert_eq!((query.xor, query.negated.len(), query.after), (vec!["a".to_string(), "b".into()], 1, false));
        assert!(!q("a AND b AND c AND d").unwrap().waits());
        let err = |s: &str| q(s).map(|_| ()).unwrap_err().to_string();
        for s in ["(a XOR b) THEN c THEN d", "(a XOR b) AND c AND d", "(a XOR b) OR (c AND d)", "a AND NOT (b XOR c) AND d", "(a XOR b) THEN NOT (c OR d)"] {
            assert!(err(s).contains("XOR can only be used at the top"), "{s}: {}", err(s));
        }
        assert!(err("a XOR NOT b XOR c XOR d").contains("NOT can only be used"));
        assert!(err("a XOR b AND c AND d").contains("XOR and AND cannot be mixed"));
        assert!(err("a XOR b").contains("leaf c is not used"));
    }

    #[test]
    fn xor_is_exactly_one_operand() {
        let one = [1, 1, 1, 1];
        let query = q("a XOR (b AND c) XOR d").unwrap();
        let mut p = Progress::new(&query.positive);
        let feed = |p: &mut Progress, leaf| p.feed(&query.positive, &[leaf], &one, &mut [false; 4]);
        assert!(feed(&mut p, 1) && !p.done);
        assert!(feed(&mut p, 0) && p.done && !p.violated, "a is the only operand done");
        assert!(p.operand_done(0) && !p.operand_done(1) && !p.operand_done(2));
        assert!(feed(&mut p, 2) && p.violated, "b AND c completes a second operand");
    }

    #[test]
    fn rejects_bad_queries() {
        let err = |s: &str| q(s).map(|_| ()).unwrap_err().to_string();
        assert!(err("").contains("empty"));
        assert!(err("a AND b AND c").contains("leaf d is not used"));
        assert!(err("a AND (b OR c AND d)").contains("cannot be mixed"));
        assert!(err("(a AND b").contains("missing ')'"));
        assert!(err("a AND b) OR (c AND d)").contains("unexpected ')'"));
        assert!(err("a b c d").contains("missing AND, OR or THEN"));
        assert!(err("a AND OR b").contains("OR needs a leaf"));
        assert!(err("a AND b AND c AND d AND").contains("unexpected end"));
        assert!(err("a AND b, c AND d").contains("unexpected character ','"));
        for s in [
            "NOT (a AND b AND c AND d)",
            "a OR NOT b OR c OR d",
            "NOT a THEN b THEN c THEN d",
            "a THEN NOT b THEN NOT c THEN d THEN NOT NOT d",
            "a THEN (b AND NOT c) THEN d",
            "(a AND NOT b) THEN c THEN d",
            "NOT a AND NOT b AND NOT c AND NOT d",
            "a AND b AND c AND NOT NOT d",
        ] {
            assert!(err(s).contains("NOT can only be used at the top"), "{s}: {}", err(s));
        }
        assert!(parse("a", &names(&["a"])).unwrap_err().to_string().contains("at least two leaves"));
        assert!(parse("a THEN a", &names(&["a"])).is_ok());
    }

    /// Feeds leaf events in order: whether each was taken, and whether the expression is done.
    fn run(src: &str, need: &[u64], leaves: &[usize]) -> (Vec<bool>, bool) {
        let query = q(src).unwrap();
        let mut p = Progress::new(&query.positive);
        let took = leaves.iter().map(|l| p.feed(&query.positive, &[*l], need, &mut [false; 4])).collect();
        (took, p.done)
    }

    #[test]
    fn then_is_strict_and_counts_num_events() {
        let one = [1, 1, 1, 1];
        assert_eq!(run("(a THEN b) AND (c AND d)", &one, &[1, 0, 1, 2, 3]), (vec![false, true, true, true, true], true));
        assert!(!run("(a THEN b) AND (c AND d)", &one, &[1, 0, 2, 3]).1, "b before a does not count");
        // b must follow the third a, not the first.
        let need = [3, 1, 1, 1];
        assert_eq!(run("(a THEN b) OR (c AND d)", &need, &[0, 0, 1, 0, 1]), (vec![true, true, false, true, true], true));
        // One event does not complete two THEN operands of the same leaf.
        let (took, done) = parse("a THEN a", &names(&["a"]))
            .map(|query| {
                let mut p = Progress::new(&query.positive);
                let took = p.feed(&query.positive, &[0], &[1], &mut [false]);
                (took, p.done)
            })
            .unwrap();
        assert!(took && !done);
        // A document matching both sides of a THEN counts for the first one only, whatever the leaf order.
        for src in ["a THEN b", "b THEN a"] {
            let query = q(&format!("({src}) AND c AND d")).unwrap();
            let mut p = Progress::new(&query.positive);
            let mut took = [false; 4];
            p.feed(&query.positive, &[0, 1], &one, &mut took);
            assert_eq!(took, if src == "a THEN b" { [true, false, false, false] } else { [false, true, false, false] }, "{src}");
            p.feed(&query.positive, &[0, 1], &one, &mut took);
            assert_eq!(took[..2], [true, true], "{src}");
        }
    }

    #[test]
    fn or_and_and_inside_then() {
        let one = [1, 1, 1, 1];
        // Any branch of an OR completes it; inside AND the order is free.
        assert_eq!(run("a THEN (b OR c) THEN d", &one, &[0, 2, 3]).1, true);
        assert_eq!(run("a THEN (b AND c) THEN d", &one, &[0, 2, 1, 3]).1, true);
        assert_eq!(run("a THEN (b AND c) THEN d", &one, &[0, 2, 3, 1]).1, false);
        // Events of a done operand are not taken anymore.
        assert_eq!(run("a THEN (b AND c AND d)", &one, &[0, 0, 1]).0, vec![true, false, true]);
    }

    /// A correlation rule over leaves named in `leaves` (sorted, so leaf `i` is the i-th name), with `query`.
    fn corr_rule(leaves: &[(&str, u64)], query: &str, hours: i64) -> (Rule, RuleType) {
        let list: String = leaves.iter().map(|(n, k)| format!("  {n}: {{num_events: {k}, filter: [{{term: {{k: {n}}}}}]}}\n")).collect();
        let rule = rule_from(&format!("type: correlation\nquery_key: host.name\ntimeframe: {{hours: {hours}}}\ncorrelation_query: '{query}'\ncorrelation_leaves:\n{list}"));
        let rt = RuleType::new(&rule).unwrap();
        (rule, rt)
    }

    /// `outbound` is leaf 0, `tool` leaf 1.
    fn corr() -> (Rule, RuleType) {
        corr_rule(&[("outbound", 1), ("tool", 1)], "tool THEN outbound", 1)
    }

    fn cev(leaf: usize, host: &str, minute: i64) -> (usize, Event) {
        let ts = 1_700_000_000_000_000 + minute * MIN;
        (leaf, Event { ts, doc: Doc::from_iter([("host".to_string(), json!({"name": host})), ("@timestamp".into(), json!(to_iso(ts))), ("who".into(), json!(format!("{host}-{leaf}-{minute}")))]) })
    }

    fn feed(rule: &Rule, rt: &mut RuleType, events: Vec<(usize, Event)>) -> Vec<Doc> {
        let mut out = Vec::new();
        rt.add_correlation(rule, events.into_iter().map(|(leaf, ev)| (vec![leaf], ev)).collect(), &mut out);
        out
    }

    const OUT: usize = 0;

    const TOOL: usize = 1;

    #[test]
    fn correlation_then_matches_once_per_chain() {
        let (rule, mut rt) = corr();
        let m = feed(&rule, &mut rt, vec![cev(TOOL, "a", 0), cev(OUT, "a", 10)]);
        assert_eq!(m.len(), 1);
        assert_eq!(m[0]["who"], json!("a-0-10"), "the match is the event that completed the chain");
        let info = &m[0]["correlation"];
        assert_eq!(info["key"], json!("a"));
        assert_eq!(info["query"], json!("tool THEN outbound"));
        assert_eq!(info["absent"], Value::Null);
        assert_eq!(info["leaves"]["tool"]["who"], json!("a-1-0"));
        assert_eq!(info["leaves"]["tool"]["count"], json!(1));
        assert_eq!(info["leaves"]["outbound"]["host"], json!({"name": "a"}));
        // The chain was reset: a second outbound alone is nothing.
        assert!(feed(&rule, &mut rt, vec![cev(OUT, "a", 20)]).is_empty());
        let text = rt.match_str(&rule, &m[0], None);
        assert!(text.starts_with("Correlated events for a (tool THEN outbound) between "), "{text}");
    }

    #[test]
    fn correlation_then_needs_order_window_and_same_pivot() {
        let (rule, mut rt) = corr();
        assert!(feed(&rule, &mut rt, vec![cev(OUT, "a", 0), cev(TOOL, "a", 5)]).is_empty(), "wrong order");
        let (rule, mut rt) = corr();
        assert!(feed(&rule, &mut rt, vec![cev(TOOL, "a", 0), cev(OUT, "a", 61)]).is_empty(), "outside the window of the first event");
        let (rule, mut rt) = corr();
        assert!(feed(&rule, &mut rt, vec![cev(TOOL, "a", 0), cev(OUT, "b", 5)]).is_empty(), "different pivot");
        let (rule, mut rt) = corr();
        // The window is measured from the first event: a later start event does not move it.
        assert!(feed(&rule, &mut rt, vec![cev(TOOL, "a", 0), cev(TOOL, "a", 50), cev(OUT, "a", 70)]).is_empty());
        let (rule, mut rt) = corr();
        assert_eq!(feed(&rule, &mut rt, vec![cev(TOOL, "a", 0), cev(OUT, "a", 60)]).len(), 1, "exactly timeframe is inside");
    }

    #[test]
    fn correlation_state_survives_between_runs_and_pivots_are_independent() {
        let (rule, mut rt) = corr();
        assert!(feed(&rule, &mut rt, vec![cev(TOOL, "a", 0), cev(TOOL, "b", 1)]).is_empty());
        let m = feed(&rule, &mut rt, vec![cev(OUT, "b", 5), cev(OUT, "a", 6)]);
        assert_eq!(m.iter().map(|d| d["correlation"]["key"].clone()).collect::<Vec<_>>(), vec![json!("b"), json!("a")]);
    }

    #[test]
    fn correlation_and_or_and_num_events() {
        let (rule, mut rt) = corr_rule(&[("outbound", 1), ("tool", 1)], "tool and outbound", 1);
        assert_eq!(feed(&rule, &mut rt, vec![cev(OUT, "a", 0), cev(TOOL, "a", 3)]).len(), 1, "AND takes any order");
        // ok is leaf 1: it must follow the third failure, the one before does not count.
        let (rule, mut rt) = corr_rule(&[("fail", 3), ("ok", 1)], "fail THEN ok", 1);
        let m = feed(&rule, &mut rt, vec![cev(0, "a", 0), cev(0, "a", 1), cev(1, "a", 2), cev(0, "a", 3), cev(1, "a", 4)]);
        assert_eq!(m.len(), 1);
        assert_eq!(m[0]["who"], json!("a-1-4"));
        assert_eq!(m[0]["correlation"]["leaves"]["fail"]["count"], json!(3));
        assert_eq!(m[0]["correlation"]["leaves"]["ok"]["count"], json!(1));
        // Either failure kind, then a success; the other branch's leaf stays null.
        let (rule, mut rt) = corr_rule(&[("rdp", 2), ("ssh", 2), ("success", 1)], "(ssh OR rdp) THEN success", 1);
        let m = feed(&rule, &mut rt, vec![cev(1, "a", 0), cev(0, "a", 1), cev(0, "a", 2), cev(2, "a", 3)]);
        assert_eq!(m.len(), 1);
        let leaves = &m[0]["correlation"]["leaves"];
        assert_eq!((&leaves["rdp"]["count"], &leaves["ssh"]["count"]), (&json!(2), &json!(1)));
        let (rule, mut rt) = corr_rule(&[("rdp", 2), ("ssh", 2), ("success", 1)], "(ssh OR rdp) THEN success", 1);
        let m = feed(&rule, &mut rt, vec![cev(0, "a", 1), cev(0, "a", 2), cev(2, "a", 3)]);
        assert_eq!(m[0]["correlation"]["leaves"]["ssh"], Value::Null);
        assert!(feed(&rule, &mut rt, vec![cev(1, "a", 10), cev(0, "a", 11), cev(2, "a", 12)]).is_empty(), "one of each is not enough");
    }

    #[test]
    fn correlation_count_sums_leaves() {
        // 5 failures over ssh, rdp and vpn together, then a success; per-leaf counts are reported.
        let (rule, mut rt) = corr_rule(&[("rdp", 1), ("ssh", 1), ("success", 1), ("vpn", 1)], "COUNT{5}(ssh OR rdp OR vpn) THEN success", 1);
        let fails = vec![cev(1, "a", 0), cev(0, "a", 1), cev(3, "a", 2), cev(1, "a", 3)];
        assert!(feed(&rule, &mut rt, fails).is_empty());
        assert!(feed(&rule, &mut rt, vec![cev(2, "a", 4)]).is_empty(), "4 events are not enough");
        let (rule, mut rt) = corr_rule(&[("rdp", 1), ("ssh", 1), ("success", 1), ("vpn", 1)], "COUNT{5}(ssh OR rdp OR vpn) THEN success", 1);
        let fails = vec![cev(1, "a", 0), cev(0, "a", 1), cev(3, "a", 2), cev(1, "a", 3), cev(3, "a", 4)];
        assert!(feed(&rule, &mut rt, fails).is_empty());
        let m = feed(&rule, &mut rt, vec![cev(2, "a", 5)]);
        assert_eq!(m.len(), 1);
        let leaves = &m[0]["correlation"]["leaves"];
        assert_eq!((&leaves["ssh"]["count"], &leaves["rdp"]["count"], &leaves["vpn"]["count"]), (&json!(2), &json!(1), &json!(2)));
        assert_eq!(m[0]["correlation"]["query"], json!("COUNT{5}(ssh OR rdp OR vpn) THEN success"));
        // Under NOT: fewer than 3 events in total.
        let (rule, mut rt) = corr_rule(&[("a", 1), ("b", 1), ("c", 1)], "a THEN NOT COUNT{3}(b OR c)", 1);
        let mut out = feed(&rule, &mut rt, vec![cev(0, "x", 0), cev(1, "x", 1), cev(2, "x", 2), cev(0, "y", 0), cev(1, "y", 1), cev(2, "y", 2), cev(1, "y", 3)]);
        rt.garbage_collect(&rule, 1_700_000_000_000_000 + 90 * MIN, &mut out);
        assert_eq!(out.iter().map(|d| d["correlation"]["key"].clone()).collect::<Vec<_>>(), vec![json!("x")]);
    }

    #[test]
    fn correlation_xor_alerts_at_the_end_of_the_window_with_one_side() {
        let q = "ssh XOR rdp";
        let end = |rule: &Rule, rt: &mut RuleType, mut out: Vec<Doc>| {
            rt.garbage_collect(rule, 1_700_000_000_000_000 + 90 * MIN, &mut out);
            out
        };
        let (rule, mut rt) = corr_rule(&[("rdp", 1), ("ssh", 1)], q, 1);
        let out = feed(&rule, &mut rt, vec![cev(1, "x", 0), cev(1, "x", 5), cev(1, "y", 0), cev(0, "y", 5), cev(0, "z", 0)]);
        assert!(out.is_empty(), "nothing before the window ends");
        let out = end(&rule, &mut rt, out);
        let keys: Vec<_> = out.iter().map(|d| d["correlation"]["key"].clone()).collect();
        assert_eq!(keys, vec![json!("x"), json!("z")], "y had both");
        assert_eq!(out[0]["correlation"]["absent"], json!(["rdp"]));
        assert_eq!(out[1]["correlation"]["absent"], json!(["ssh"]));
        assert_eq!(out[0]["who"], json!("x-1-0"), "the match is the event that completed the operand");
        // Both in the same document: violated at once. A second event after the window is a new chain.
        let (rule, mut rt) = corr_rule(&[("rdp", 1), ("ssh", 1)], q, 1);
        let mut out = Vec::new();
        rt.add_correlation(&rule, vec![(vec![0, 1], cev(0, "x", 0).1)], &mut out);
        assert!(end(&rule, &mut rt, out).is_empty());
        // With a NOT: the negated part ends the chain too, and absent lists both kinds.
        let (rule, mut rt) = corr_rule(&[("c", 1), ("rdp", 1), ("ssh", 1)], "(ssh XOR rdp) AND NOT c", 1);
        let out = feed(&rule, &mut rt, vec![cev(2, "x", 0), cev(2, "y", 0), cev(0, "y", 1)]);
        let out = end(&rule, &mut rt, out);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0]["correlation"]["key"], json!("x"));
        assert_eq!(out[0]["correlation"]["absent"], json!(["rdp", "c"]));
    }

    #[test]
    fn correlation_document_matching_several_leaves_counts_once() {
        let both = |minute| {
            let (_, ev) = cev(0, "a", minute);
            vec![(vec![0, 1], ev)]
        };
        let mut out = Vec::new();
        // AND: the document completes the chain and does not start the next one.
        let (rule, mut rt) = corr_rule(&[("x", 1), ("y", 1)], "x AND y", 1);
        rt.add_correlation(&rule, both(0), &mut out);
        assert_eq!(out.len(), 1);
        assert!(feed(&rule, &mut rt, vec![cev(0, "a", 1)]).is_empty());
        // THEN is strict whatever the leaf order: the second side needs a later document.
        for query in ["x THEN y", "y THEN x"] {
            let (rule, mut rt) = corr_rule(&[("x", 1), ("y", 1)], query, 1);
            let mut out = Vec::new();
            rt.add_correlation(&rule, both(0), &mut out);
            assert!(out.is_empty(), "{query}");
            let second = if query == "x THEN y" { 1 } else { 0 };
            assert_eq!(feed(&rule, &mut rt, vec![cev(second, "a", 1)]).len(), 1, "{query}");
        }
    }

    #[test]
    fn correlation_events_outside_the_query_start_nothing() {
        // finished (leaf 0) alone does not open a chain that started would then complete late.
        let (rule, mut rt) = corr_rule(&[("finished", 1), ("started", 1)], "started THEN NOT finished", 2);
        let mut out = feed(&rule, &mut rt, vec![cev(0, "a", 0)]);
        rt.garbage_collect(&rule, 1_700_000_000_000_000 + 500 * MIN, &mut out);
        assert!(out.is_empty());
    }

    /// `finished` is leaf 0, `started` leaf 1.
    fn absent_rule() -> (Rule, RuleType) {
        corr_rule(&[("finished", 1), ("started", 1)], "started THEN NOT finished", 2)
    }

    #[test]
    fn correlation_then_not_fires_at_the_deadline() {
        let (rule, mut rt) = absent_rule();
        let mut out = Vec::new();
        assert!(feed(&rule, &mut rt, vec![cev(1, "a", 0), cev(1, "b", 1), cev(0, "b", 30)]).is_empty());
        rt.garbage_collect(&rule, 1_700_000_000_000_000 + 119 * MIN, &mut out);
        assert!(out.is_empty(), "still inside the window");
        rt.garbage_collect(&rule, 1_700_000_000_000_000 + 121 * MIN, &mut out);
        assert_eq!(out.len(), 1, "only a lacks its end");
        assert_eq!(out[0]["correlation"]["key"], json!("a"));
        assert_eq!(out[0]["correlation"]["absent"], json!(["finished"]));
        assert_eq!(out[0]["who"], json!("a-1-0"));
        assert_eq!(out[0]["correlation"]["last"], json!(to_iso(1_700_000_000_000_000 + 120 * MIN)));
        let text = rt.match_str(&rule, &out[0], None);
        assert!(text.contains("(started THEN NOT finished) started at ") && text.contains(" and no finished within 2:00:00"), "{text}");
        rt.garbage_collect(&rule, 1_700_000_000_000_000 + 200 * MIN, &mut out);
        assert_eq!(out.len(), 1, "fires once");
    }

    #[test]
    fn correlation_then_not_fires_when_a_late_event_arrives() {
        let (rule, mut rt) = absent_rule();
        // The end shows up after the deadline: too late, the first chain is a match and the late event starts nothing.
        let m = feed(&rule, &mut rt, vec![cev(1, "a", 0), cev(0, "a", 130)]);
        assert_eq!(m.len(), 1);
        // A new start after the deadline opens a fresh chain.
        let m = feed(&rule, &mut rt, vec![cev(1, "c", 0), cev(1, "c", 150)]);
        assert_eq!(m.len(), 1);
    }

    #[test]
    fn correlation_not_between_steps_guards_the_gap() {
        // a (leaf 0) THEN NOT b (leaf 1) THEN c (leaf 2).
        let q = "a THEN NOT b THEN c";
        let leaves = [("a", 1), ("b", 1), ("c", 1)];
        let (rule, mut rt) = corr_rule(&leaves, q, 1);
        let m = feed(&rule, &mut rt, vec![cev(0, "x", 0), cev(2, "x", 5)]);
        assert_eq!(m.len(), 1, "no b between a and c");
        assert_eq!(m[0]["correlation"]["query"], json!(q));
        assert_eq!(m[0]["correlation"]["leaves"]["b"], Value::Null);
        let (rule, mut rt) = corr_rule(&leaves, q, 1);
        assert!(feed(&rule, &mut rt, vec![cev(0, "x", 0), cev(1, "x", 2), cev(2, "x", 5)]).is_empty(), "b between a and c kills the chain");
        // The killed chain is gone: c alone starts nothing, and a new a opens a fresh one.
        assert!(feed(&rule, &mut rt, vec![cev(2, "x", 6)]).is_empty());
        assert_eq!(feed(&rule, &mut rt, vec![cev(0, "x", 10), cev(2, "x", 11)]).len(), 1);
        // A b before a, or another pivot's b, is not in the gap.
        let (rule, mut rt) = corr_rule(&leaves, q, 1);
        assert_eq!(feed(&rule, &mut rt, vec![cev(1, "x", 0), cev(0, "x", 1), cev(1, "y", 2), cev(2, "x", 3)]).len(), 1);
        // A b after c is out of the gap too.
        let (rule, mut rt) = corr_rule(&leaves, q, 1);
        let mut out = feed(&rule, &mut rt, vec![cev(0, "x", 0), cev(2, "x", 1), cev(1, "x", 2)]);
        assert_eq!(out.len(), 1);
        out.clear();
        // A document matching both b and c is a b: the chain is dead.
        let (rule, mut rt) = corr_rule(&leaves, q, 1);
        rt.add_correlation(&rule, vec![(vec![0], cev(0, "x", 0).1), (vec![1, 2], cev(1, "x", 1).1)], &mut out);
        assert!(out.is_empty());
    }

    #[test]
    fn correlation_and_not_counts_from_the_start_of_the_chain() {
        // a (leaf 0) and c (leaf 2) without any b (leaf 1) in the window.
        let (rule, mut rt) = corr_rule(&[("a", 1), ("b", 1), ("c", 1)], "a AND c AND NOT b", 1);
        let mut out = feed(&rule, &mut rt, vec![cev(0, "x", 0), cev(1, "x", 1), cev(2, "x", 2)]);
        out.extend(feed(&rule, &mut rt, vec![cev(0, "y", 0), cev(2, "y", 2)]));
        rt.garbage_collect(&rule, 1_700_000_000_000_000 + 90 * MIN, &mut out);
        assert_eq!(out.len(), 1, "x saw a b");
        assert_eq!(out[0]["correlation"]["key"], json!("y"));
        assert_eq!(out[0]["who"], json!("y-2-2"), "the match is the event that completed the positive part");
        // THEN NOT: a b before the positive part completed does not count.
        let (rule, mut rt) = corr_rule(&[("a", 1), ("b", 1), ("c", 1)], "(a AND c) THEN NOT b", 1);
        let mut out = feed(&rule, &mut rt, vec![cev(0, "x", 0), cev(1, "x", 1), cev(2, "x", 2)]);
        rt.garbage_collect(&rule, 1_700_000_000_000_000 + 90 * MIN, &mut out);
        assert_eq!(out.len(), 1);
        // A leaf may be positive and negated: one start and no second one.
        let (rule, mut rt) = corr_rule(&[("a", 1)], "a THEN NOT a", 1);
        let mut out = feed(&rule, &mut rt, vec![cev(0, "x", 0), cev(0, "x", 5), cev(0, "y", 0)]);
        rt.garbage_collect(&rule, 1_700_000_000_000_000 + 90 * MIN, &mut out);
        assert_eq!(out.iter().map(|d| d["correlation"]["key"].clone()).collect::<Vec<_>>(), vec![json!("y")]);
        // num_events on a negated leaf: fewer than that many.
        let (rule, mut rt) = corr_rule(&[("a", 1), ("b", 2)], "a THEN NOT b", 1);
        let mut out = feed(&rule, &mut rt, vec![cev(0, "x", 0), cev(1, "x", 5), cev(0, "y", 0), cev(1, "y", 5), cev(1, "y", 6)]);
        rt.garbage_collect(&rule, 1_700_000_000_000_000 + 90 * MIN, &mut out);
        assert_eq!(out.iter().map(|d| d["correlation"]["key"].clone()).collect::<Vec<_>>(), vec![json!("x")]);
    }

    #[test]
    fn correlation_replay_does_not_alert_twice() {
        let (rule, mut rt) = corr();
        rt.suppress_until(1_700_000_000_000_000 + 10 * MIN);
        assert!(feed(&rule, &mut rt, vec![cev(TOOL, "a", 0), cev(OUT, "a", 10)]).is_empty());
        assert_eq!(feed(&rule, &mut rt, vec![cev(TOOL, "a", 11), cev(OUT, "a", 12)]).len(), 1);
        // A chain started before the restart still completes after it.
        let (rule, mut rt) = corr();
        rt.suppress_until(1_700_000_000_000_000 + 10 * MIN);
        assert!(feed(&rule, &mut rt, vec![cev(TOOL, "a", 5)]).is_empty());
        assert_eq!(feed(&rule, &mut rt, vec![cev(OUT, "a", 20)]).len(), 1);
    }
}
