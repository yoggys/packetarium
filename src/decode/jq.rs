//! A small jq-style query language for picking values out of JSON bodies:
//!
//! - paths: `.`, `.name`, `."odd key"`, `.["odd key"]`, `.[0]`, `.[-1]`,
//!   `.[2:5]`, `.[]` (every element or value), `..` (every value inside),
//!   and `?` after any of them (accepted; errors are always skipped)
//! - `|` to feed each result into the next step, `,` for the results of
//!   both sides, `(…)` to group, `[…]` to collect results into an array
//! - comparisons `==` `!=` `<` `<=` `>` `>=`, and `and`, `or`, `not`
//! - `select(…)`, `has("key")`, `contains(…)`, `startswith("…")`,
//!   `endswith("…")`, `ascii_downcase`, `ascii_upcase`, `keys`,
//!   `keys_unsorted`, `length`, `type`
//! - literals: numbers, "strings", true, false, null
//!
//! For example `.items[] | select(.price > 10) | .name`. As in jq, a missing
//! key gives null; a step that doesn't fit the value (a key of an array, say)
//! gives nothing instead of an error.

use std::borrow::Cow;

use super::json::Json;

/// At most this many results are kept.
pub const MAX_RESULTS: usize = 10_000;

/// A parsed query.
#[derive(Clone, Debug)]
pub struct Query(Expr);

#[derive(Clone, Debug)]
enum Expr {
    Pipe(Box<Expr>, Box<Expr>),
    Comma(Box<Expr>, Box<Expr>),
    /// `[…]`: every result in one array.
    Collect(Option<Box<Expr>>),
    Or(Box<Expr>, Box<Expr>),
    And(Box<Expr>, Box<Expr>),
    Cmp(Box<Expr>, Op, Box<Expr>),
    /// A path from the input: its steps.
    Path(Vec<Step>),
    /// A path applied to the results of another expression, e.g. `(…).a`.
    Then(Box<Expr>, Vec<Step>),
    Lit(Json),
    Select(Box<Expr>),
    Not,
    Has(Box<Expr>),
    Contains(Box<Expr>),
    StartsWith(Box<Expr>),
    EndsWith(Box<Expr>),
    Lower,
    Upper,
    Keys(bool),
    Length,
    Type,
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Op {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

#[derive(Clone, Debug)]
enum Step {
    Key(String),
    Index(i64),
    Slice(Option<i64>, Option<i64>),
    Iter,
    Recurse,
}

#[derive(Clone, Debug, PartialEq)]
enum Tok {
    Dot,
    DotDot,
    Ident(String),
    Str(String),
    Num(String),
    LBrack,
    RBrack,
    LParen,
    RParen,
    Pipe,
    Comma,
    Colon,
    Question,
    Op(Op),
}

fn lex(src: &str) -> Result<Vec<Tok>, String> {
    let b: Vec<char> = src.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        let next = b.get(i + 1).copied();
        match c {
            c if c.is_whitespace() => i += 1,
            '.' if next == Some('.') => {
                out.push(Tok::DotDot);
                i += 2;
            }
            '.' => {
                out.push(Tok::Dot);
                i += 1;
            }
            '[' | ']' | '(' | ')' | '|' | ',' | ':' | '?' => {
                out.push(match c {
                    '[' => Tok::LBrack,
                    ']' => Tok::RBrack,
                    '(' => Tok::LParen,
                    ')' => Tok::RParen,
                    '|' => Tok::Pipe,
                    ',' => Tok::Comma,
                    ':' => Tok::Colon,
                    _ => Tok::Question,
                });
                i += 1;
            }
            '=' | '!' | '<' | '>' => {
                let eq = next == Some('=');
                let op = match (c, eq) {
                    ('=', true) => Op::Eq,
                    ('!', true) => Op::Ne,
                    ('<', true) => Op::Le,
                    ('>', true) => Op::Ge,
                    ('<', false) => Op::Lt,
                    ('>', false) => Op::Gt,
                    _ => return Err(format!("unexpected '{c}' (comparisons are == != < <= > >=)")),
                };
                out.push(Tok::Op(op));
                i += if eq { 2 } else { 1 };
            }
            '"' => {
                let mut s = String::new();
                i += 1;
                loop {
                    let Some(&c) = b.get(i) else { return Err("a string isn't closed with \"".into()) };
                    i += 1;
                    match c {
                        '"' => break,
                        '\\' => {
                            let Some(&e) = b.get(i) else { return Err("a string isn't closed with \"".into()) };
                            i += 1;
                            s.push(match e {
                                'n' => '\n',
                                't' => '\t',
                                'r' => '\r',
                                e => e,
                            });
                        }
                        c => s.push(c),
                    }
                }
                out.push(Tok::Str(s));
            }
            c if c.is_ascii_digit() || (c == '-' && next.is_some_and(|n| n.is_ascii_digit())) => {
                let start = i;
                i += 1;
                while b.get(i).is_some_and(|c| c.is_ascii_digit() || matches!(c, '.' | 'e' | 'E' | '+' | '-')) {
                    // A '.' only belongs to the number when a digit follows (".[1].a" isn't "1.").
                    if b[i] == '.' && !b.get(i + 1).is_some_and(char::is_ascii_digit) {
                        break;
                    }
                    if matches!(b[i], '+' | '-') && !matches!(b[i - 1], 'e' | 'E') {
                        break;
                    }
                    i += 1;
                }
                let text: String = b[start..i].iter().collect();
                if text.parse::<f64>().is_err() {
                    return Err(format!("'{text}' isn't a number"));
                }
                out.push(Tok::Num(text));
            }
            c if c.is_alphanumeric() || matches!(c, '_' | '$' | '@') => {
                let start = i;
                while b.get(i).is_some_and(|c| c.is_alphanumeric() || matches!(c, '_' | '$' | '@' | '-')) {
                    i += 1;
                }
                out.push(Tok::Ident(b[start..i].iter().collect()));
            }
            c => return Err(format!("unexpected '{c}'")),
        }
    }
    Ok(out)
}

struct Parser {
    toks: Vec<Tok>,
    pos: usize,
}

impl Parser {
    fn peek(&self) -> Option<&Tok> {
        self.toks.get(self.pos)
    }

    fn eat(&mut self, t: &Tok) -> bool {
        if self.peek() == Some(t) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn expect(&mut self, t: &Tok, what: &str) -> Result<(), String> {
        if self.eat(t) {
            Ok(())
        } else {
            Err(format!("expected {what}"))
        }
    }

    fn is_word(&self, w: &str) -> bool {
        matches!(self.peek(), Some(Tok::Ident(x)) if x == w)
    }

    fn pipe(&mut self) -> Result<Expr, String> {
        let mut e = self.comma()?;
        while self.eat(&Tok::Pipe) {
            e = Expr::Pipe(Box::new(e), Box::new(self.comma()?));
        }
        Ok(e)
    }

    fn comma(&mut self) -> Result<Expr, String> {
        let mut e = self.or()?;
        while self.eat(&Tok::Comma) {
            e = Expr::Comma(Box::new(e), Box::new(self.or()?));
        }
        Ok(e)
    }

    fn or(&mut self) -> Result<Expr, String> {
        let mut e = self.and()?;
        while self.is_word("or") {
            self.pos += 1;
            e = Expr::Or(Box::new(e), Box::new(self.and()?));
        }
        Ok(e)
    }

    fn and(&mut self) -> Result<Expr, String> {
        let mut e = self.cmp()?;
        while self.is_word("and") {
            self.pos += 1;
            e = Expr::And(Box::new(e), Box::new(self.cmp()?));
        }
        Ok(e)
    }

    fn cmp(&mut self) -> Result<Expr, String> {
        let left = self.term()?;
        if let Some(Tok::Op(op)) = self.peek().cloned() {
            self.pos += 1;
            let right = self.term()?;
            return Ok(Expr::Cmp(Box::new(left), op, Box::new(right)));
        }
        Ok(left)
    }

    /// An argument in parentheses, e.g. the `(…)` of `select(…)`.
    fn arg(&mut self, name: &str) -> Result<Box<Expr>, String> {
        self.expect(&Tok::LParen, &format!("'(' after {name}"))?;
        let e = self.pipe()?;
        self.expect(&Tok::RParen, &format!("')' to close {name}("))?;
        Ok(Box::new(e))
    }

    fn term(&mut self) -> Result<Expr, String> {
        let Some(t) = self.peek().cloned() else { return Err("the query ends too early".into()) };
        self.pos += 1;
        let e = match t {
            Tok::Dot => {
                let mut steps = Vec::new();
                match self.peek().cloned() {
                    Some(Tok::Ident(k)) => {
                        self.pos += 1;
                        steps.push(Step::Key(k));
                    }
                    Some(Tok::Str(k)) => {
                        self.pos += 1;
                        steps.push(Step::Key(k));
                    }
                    _ => {}
                }
                self.steps(&mut steps)?;
                return Ok(Expr::Path(steps));
            }
            Tok::DotDot => {
                let mut steps = vec![Step::Recurse];
                self.steps(&mut steps)?;
                return Ok(Expr::Path(steps));
            }
            Tok::Str(s) => Expr::Lit(Json::Str(s)),
            Tok::Num(n) => Expr::Lit(Json::Num(n)),
            Tok::LParen => {
                let e = self.pipe()?;
                self.expect(&Tok::RParen, "')'")?;
                e
            }
            Tok::LBrack => {
                if self.eat(&Tok::RBrack) {
                    Expr::Collect(None)
                } else {
                    let e = self.pipe()?;
                    self.expect(&Tok::RBrack, "']'")?;
                    Expr::Collect(Some(Box::new(e)))
                }
            }
            Tok::Ident(w) => match w.as_str() {
                "true" => Expr::Lit(Json::Bool(true)),
                "false" => Expr::Lit(Json::Bool(false)),
                "null" => Expr::Lit(Json::Null),
                "not" => Expr::Not,
                "select" => Expr::Select(self.arg("select")?),
                "has" => Expr::Has(self.arg("has")?),
                "contains" => Expr::Contains(self.arg("contains")?),
                "startswith" => Expr::StartsWith(self.arg("startswith")?),
                "endswith" => Expr::EndsWith(self.arg("endswith")?),
                "ascii_downcase" => Expr::Lower,
                "ascii_upcase" => Expr::Upper,
                "keys" => Expr::Keys(true),
                "keys_unsorted" => Expr::Keys(false),
                "length" => Expr::Length,
                "type" => Expr::Type,
                w => return Err(format!("unknown word '{w}' (paths start with '.', e.g. .{w})")),
            },
            t => return Err(format!("unexpected {}", describe(&t))),
        };
        // Steps after a group or function, e.g. `(…)[0]` or `(…).a`.
        let mut steps = Vec::new();
        self.steps(&mut steps)?;
        Ok(if steps.is_empty() { e } else { Expr::Then(Box::new(e), steps) })
    }

    /// Path steps after the start of a path: `.key`, `."key"`, `[…]`, `?`.
    fn steps(&mut self, steps: &mut Vec<Step>) -> Result<(), String> {
        loop {
            match self.peek() {
                Some(Tok::Question) => self.pos += 1,
                Some(Tok::LBrack) => {
                    self.pos += 1;
                    steps.push(self.bracket()?);
                }
                Some(Tok::Dot) => match self.toks.get(self.pos + 1).cloned() {
                    Some(Tok::Ident(k) | Tok::Str(k)) => {
                        self.pos += 2;
                        steps.push(Step::Key(k));
                    }
                    Some(Tok::LBrack) => self.pos += 1,
                    _ => return Ok(()),
                },
                _ => return Ok(()),
            }
        }
    }

    /// The inside of `[…]` (the `[` already read).
    fn bracket(&mut self) -> Result<Step, String> {
        let int = |p: &mut Parser| -> Result<Option<i64>, String> {
            match p.peek().cloned() {
                Some(Tok::Num(n)) => {
                    p.pos += 1;
                    n.parse::<i64>().map(Some).map_err(|_| format!("'{n}' isn't a whole number"))
                }
                _ => Ok(None),
            }
        };
        let step = match self.peek().cloned() {
            Some(Tok::RBrack) => Step::Iter,
            Some(Tok::Str(k)) => {
                self.pos += 1;
                Step::Key(k)
            }
            _ => {
                let from = int(self)?;
                if self.eat(&Tok::Colon) {
                    Step::Slice(from, int(self)?)
                } else {
                    Step::Index(from.ok_or("expected a number, a \"key\", a slice like 1:3, or nothing inside [ ]")?)
                }
            }
        };
        self.expect(&Tok::RBrack, "']'")?;
        Ok(step)
    }
}

fn describe(t: &Tok) -> String {
    match t {
        Tok::Dot => "'.'".into(),
        Tok::DotDot => "'..'".into(),
        Tok::Ident(w) => format!("'{w}'"),
        Tok::Str(s) => format!("\"{s}\""),
        Tok::Num(n) => format!("'{n}'"),
        Tok::LBrack => "'['".into(),
        Tok::RBrack => "']'".into(),
        Tok::LParen => "'('".into(),
        Tok::RParen => "')'".into(),
        Tok::Pipe => "'|'".into(),
        Tok::Comma => "','".into(),
        Tok::Colon => "':'".into(),
        Tok::Question => "'?'".into(),
        Tok::Op(_) => "a comparison".into(),
    }
}

impl Query {
    pub fn parse(src: &str) -> Result<Query, String> {
        let mut p = Parser { toks: lex(src)?, pos: 0 };
        if p.toks.is_empty() {
            return Err("empty query".into());
        }
        let e = p.pipe()?;
        match p.peek() {
            None => Ok(Query(e)),
            Some(t) => Err(format!("unexpected {} after the end of the query", describe(t))),
        }
    }

    /// Every result for `input`, at most [`MAX_RESULTS`].
    pub fn run<'a>(&self, input: &'a Json) -> Vec<Cow<'a, Json>> {
        let mut out = Vec::new();
        eval(&self.0, input, &mut out);
        out.truncate(MAX_RESULTS);
        out
    }
}

/// jq's truth: everything but null and false.
pub fn truthy(v: &Json) -> bool {
    !matches!(v, Json::Null | Json::Bool(false))
}

/// Results of `e` for `input`, added to `out`.
fn eval<'a>(e: &Expr, input: &'a Json, out: &mut Vec<Cow<'a, Json>>) {
    if out.len() >= MAX_RESULTS {
        return;
    }
    match e {
        Expr::Path(steps) => walk(steps, Cow::Borrowed(input), out),
        Expr::Then(first, steps) => {
            for v in results(first, input) {
                walk(steps, v, out);
            }
        }
        Expr::Pipe(a, b) => {
            for v in results(a, input) {
                match v {
                    Cow::Borrowed(r) => eval(b, r, out),
                    Cow::Owned(o) => out.extend(results(b, &o).into_iter().map(|x| Cow::Owned(x.into_owned()))),
                }
                if out.len() >= MAX_RESULTS {
                    return;
                }
            }
        }
        Expr::Comma(a, b) => {
            eval(a, input, out);
            eval(b, input, out);
        }
        Expr::Collect(e) => {
            let items = e.as_ref().map(|e| results(e, input)).unwrap_or_default();
            out.push(Cow::Owned(Json::Arr(items.into_iter().map(Cow::into_owned).collect())));
        }
        Expr::Or(a, b) | Expr::And(a, b) => {
            let or = matches!(e, Expr::Or(..));
            for l in results(a, input) {
                if truthy(&l) == or {
                    out.push(Cow::Owned(Json::Bool(or)));
                } else {
                    out.extend(results(b, input).iter().map(|r| Cow::Owned(Json::Bool(truthy(r)))));
                }
            }
        }
        Expr::Cmp(a, op, b) => {
            let right = results(b, input);
            for l in results(a, input) {
                out.extend(right.iter().map(|r| Cow::Owned(Json::Bool(compare(&l, *op, r)))));
            }
        }
        Expr::Lit(j) => out.push(Cow::Owned(j.clone())),
        Expr::Select(f) => {
            for v in results(f, input) {
                if truthy(&v) {
                    out.push(Cow::Borrowed(input));
                }
            }
        }
        Expr::Not => out.push(Cow::Owned(Json::Bool(!truthy(input)))),
        Expr::Has(f) => {
            for k in results(f, input) {
                let has = match (input, k.as_ref()) {
                    (Json::Obj(o), Json::Str(k)) => o.iter().any(|(x, _)| x == k),
                    (Json::Arr(a), Json::Num(n)) => n.parse::<f64>().is_ok_and(|i| i >= 0.0 && (i as usize) < a.len()),
                    _ => continue,
                };
                out.push(Cow::Owned(Json::Bool(has)));
            }
        }
        Expr::Contains(f) => {
            for b in results(f, input) {
                out.push(Cow::Owned(Json::Bool(contains(input, &b))));
            }
        }
        Expr::StartsWith(f) | Expr::EndsWith(f) => {
            let Json::Str(s) = input else { return };
            let start = matches!(e, Expr::StartsWith(_));
            for b in results(f, input) {
                if let Json::Str(p) = b.as_ref() {
                    out.push(Cow::Owned(Json::Bool(if start { s.starts_with(p.as_str()) } else { s.ends_with(p.as_str()) })));
                }
            }
        }
        Expr::Lower | Expr::Upper => {
            if let Json::Str(s) = input {
                let s = if matches!(e, Expr::Lower) { s.to_ascii_lowercase() } else { s.to_ascii_uppercase() };
                out.push(Cow::Owned(Json::Str(s)));
            }
        }
        Expr::Keys(sorted) => {
            let keys: Vec<Json> = match input {
                Json::Obj(o) => {
                    let mut k: Vec<&String> = o.iter().map(|(k, _)| k).collect();
                    if *sorted {
                        k.sort();
                    }
                    k.into_iter().map(|k| Json::Str(k.clone())).collect()
                }
                Json::Arr(a) => (0..a.len()).map(|i| Json::Num(i.to_string())).collect(),
                _ => return,
            };
            out.push(Cow::Owned(Json::Arr(keys)));
        }
        Expr::Length => {
            let n = match input {
                Json::Null => 0.0,
                Json::Arr(a) => a.len() as f64,
                Json::Obj(o) => o.len() as f64,
                Json::Str(s) | Json::Raw(s) => s.chars().count() as f64,
                Json::Num(n) => n.parse::<f64>().map_or(0.0, f64::abs),
                Json::Bool(_) => return,
            };
            out.push(Cow::Owned(Json::Num(number_text(n))));
        }
        Expr::Type => {
            let t = match input {
                Json::Null => "null",
                Json::Bool(_) => "boolean",
                Json::Num(_) => "number",
                Json::Str(_) | Json::Raw(_) => "string",
                Json::Arr(_) => "array",
                Json::Obj(_) => "object",
            };
            out.push(Cow::Owned(Json::Str(t.into())));
        }
    }
}

fn results<'a>(e: &Expr, input: &'a Json) -> Vec<Cow<'a, Json>> {
    let mut v = Vec::new();
    eval(e, input, &mut v);
    v
}

/// Apply path steps to a value.
fn walk<'a>(steps: &[Step], v: Cow<'a, Json>, out: &mut Vec<Cow<'a, Json>>) {
    if out.len() >= MAX_RESULTS {
        return;
    }
    let Some((step, rest)) = steps.split_first() else {
        out.push(v);
        return;
    };
    match v {
        Cow::Borrowed(j) => {
            let mut next = Vec::new();
            step_borrowed(step, j, &mut next);
            for n in next {
                walk(rest, n, out);
            }
        }
        Cow::Owned(j) => {
            let mut next = Vec::new();
            step_borrowed(step, &j, &mut next);
            for n in next {
                walk(rest, Cow::Owned(n.into_owned()), out);
            }
        }
    }
}

fn step_borrowed<'a>(step: &Step, j: &'a Json, out: &mut Vec<Cow<'a, Json>>) {
    match (step, j) {
        (Step::Key(k), Json::Obj(o)) => out.push(o.iter().find(|(x, _)| x == k).map_or(Cow::Owned(Json::Null), |(_, v)| Cow::Borrowed(v))),
        (Step::Key(_) | Step::Index(_) | Step::Slice(..), Json::Null) => out.push(Cow::Owned(Json::Null)),
        (Step::Index(i), Json::Arr(a)) => {
            let at = if *i < 0 { a.len().checked_sub(i.unsigned_abs() as usize) } else { usize::try_from(*i).ok() };
            out.push(at.and_then(|i| a.get(i)).map_or(Cow::Owned(Json::Null), Cow::Borrowed));
        }
        (Step::Slice(from, to), Json::Arr(a)) => {
            let (s, e) = slice_bounds(a.len(), *from, *to);
            out.push(Cow::Owned(Json::Arr(a[s..e].to_vec())));
        }
        (Step::Slice(from, to), Json::Str(t)) => {
            let chars: Vec<char> = t.chars().collect();
            let (s, e) = slice_bounds(chars.len(), *from, *to);
            out.push(Cow::Owned(Json::Str(chars[s..e].iter().collect())));
        }
        (Step::Iter, Json::Arr(a)) => out.extend(a.iter().map(Cow::Borrowed)),
        (Step::Iter, Json::Obj(o)) => out.extend(o.iter().map(|(_, v)| Cow::Borrowed(v))),
        (Step::Recurse, j) => recurse(j, out),
        _ => {}
    }
}

/// A value and everything inside it, parents first.
fn recurse<'a>(j: &'a Json, out: &mut Vec<Cow<'a, Json>>) {
    if out.len() >= MAX_RESULTS {
        return;
    }
    out.push(Cow::Borrowed(j));
    match j {
        Json::Arr(a) => a.iter().for_each(|v| recurse(v, out)),
        Json::Obj(o) => o.iter().for_each(|(_, v)| recurse(v, out)),
        _ => {}
    }
}

/// Start and end of a slice, with negative positions counted from the end.
fn slice_bounds(len: usize, from: Option<i64>, to: Option<i64>) -> (usize, usize) {
    let at = |i: i64| if i < 0 { len.saturating_sub(i.unsigned_abs() as usize) } else { (i as u64).min(len as u64) as usize };
    let s = from.map_or(0, at);
    let e = to.map_or(len, at);
    (s, e.max(s))
}

fn number_text(n: f64) -> String {
    if n.fract() == 0.0 && n.abs() < 1e15 {
        format!("{}", n as i64)
    } else {
        n.to_string()
    }
}

fn as_number(j: &Json) -> Option<f64> {
    match j {
        Json::Num(n) => n.parse().ok(),
        _ => None,
    }
}

/// jq's order of types: null < false < true < numbers < strings < arrays < objects.
fn rank(j: &Json) -> u8 {
    match j {
        Json::Null => 0,
        Json::Bool(false) => 1,
        Json::Bool(true) => 2,
        Json::Num(_) => 3,
        Json::Str(_) | Json::Raw(_) => 4,
        Json::Arr(_) => 5,
        Json::Obj(_) => 6,
    }
}

fn order(a: &Json, b: &Json) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    match (a, b) {
        (Json::Num(_), Json::Num(_)) => {
            let (x, y) = (as_number(a).unwrap_or(f64::NAN), as_number(b).unwrap_or(f64::NAN));
            x.partial_cmp(&y).unwrap_or(Ordering::Equal)
        }
        (Json::Str(x) | Json::Raw(x), Json::Str(y) | Json::Raw(y)) => x.cmp(y),
        (Json::Arr(x), Json::Arr(y)) => {
            for (p, q) in x.iter().zip(y) {
                let o = order(p, q);
                if o != Ordering::Equal {
                    return o;
                }
            }
            x.len().cmp(&y.len())
        }
        (Json::Obj(x), Json::Obj(y)) => {
            // Equal when they have the same keys with equal values, in any order.
            let same = x.len() == y.len() && x.iter().all(|(k, v)| y.iter().any(|(k2, v2)| k == k2 && order(v, v2) == Ordering::Equal));
            if same {
                Ordering::Equal
            } else {
                x.len().cmp(&y.len()).then(Ordering::Less)
            }
        }
        _ => rank(a).cmp(&rank(b)),
    }
}

fn compare(a: &Json, op: Op, b: &Json) -> bool {
    use std::cmp::Ordering::*;
    let o = order(a, b);
    match op {
        Op::Eq => o == Equal,
        Op::Ne => o != Equal,
        Op::Lt => o == Less,
        Op::Le => o != Greater,
        Op::Gt => o == Greater,
        Op::Ge => o != Less,
    }
}

/// jq's `contains`: substrings for strings, every element of `b` in some
/// element of `a` for arrays, and key by key for objects.
fn contains(a: &Json, b: &Json) -> bool {
    match (a, b) {
        (Json::Str(x) | Json::Raw(x), Json::Str(y) | Json::Raw(y)) => x.contains(y.as_str()),
        (Json::Arr(x), Json::Arr(y)) => y.iter().all(|q| x.iter().any(|p| contains(p, q))),
        (Json::Obj(x), Json::Obj(y)) => y.iter().all(|(k, q)| x.iter().any(|(k2, p)| k == k2 && contains(p, q))),
        _ => order(a, b) == std::cmp::Ordering::Equal && rank(a) == rank(b),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decode::json::parse;

    fn q(query: &str, doc: &str) -> Vec<String> {
        let j = parse(doc.as_bytes()).expect("test JSON");
        let query = Query::parse(query).unwrap_or_else(|e| panic!("{query}: {e}"));
        query.run(&j).iter().map(|v| v.preview(1000)).collect()
    }

    const DOC: &str = r#"{"items":[{"id":1,"name":"tea","price":3.5,"tags":["hot"]},{"id":2,"name":"Cake","price":12,"tags":[]},{"id":3,"name":"jam","price":10}],"total":3,"odd key":true,"meta":null}"#;

    #[test]
    fn paths() {
        assert_eq!(q(".total", DOC), ["3"]);
        assert_eq!(q(".items[0].name", DOC), ["\"tea\""]);
        assert_eq!(q(".items[-1].id", DOC), ["3"]);
        assert_eq!(q(".items[].id", DOC), ["1", "2", "3"]);
        assert_eq!(q(".items | .[1] | .name", DOC), ["\"Cake\""]);
        assert_eq!(q(".[\"odd key\"]", DOC), ["true"]);
        assert_eq!(q(".\"odd key\"", DOC), ["true"]);
        assert!(q(".items[1:].id?", DOC).is_empty());
        assert_eq!(q(".items[1:][].id", DOC), ["2", "3"]);
        assert_eq!(q(".items[0].name[1:]", DOC), ["\"ea\""]);
        assert_eq!(q(".missing", DOC), ["null"]);
        assert_eq!(q(".meta.deeper[0]", DOC), ["null"]);
        // A key of an array, an index of an object: nothing, no error.
        assert!(q(".items.id", DOC).is_empty());
        assert!(q(".[0]", DOC).is_empty());
        assert_eq!(q(".items[5]", DOC), ["null"]);
    }

    #[test]
    fn recursion_select_and_functions() {
        assert_eq!(q("..|.id?|select(. != null)", DOC), ["1", "2", "3"]);
        assert_eq!(q(".items[] | select(.price > 10) | .name", DOC), ["\"Cake\""]);
        assert_eq!(q(".items[] | select(.price >= 10 and .id != 2) | .id", DOC), ["3"]);
        assert_eq!(q(".items[] | select(.name | ascii_downcase | startswith(\"c\")) | .id", DOC), ["2"]);
        assert_eq!(q(".items[] | select(.tags | contains([\"hot\"])) | .id", DOC), ["1"]);
        assert_eq!(q(".items[] | select(has(\"tags\") | not) | .id", DOC), ["3"]);
        assert_eq!(q(".items | length", DOC), ["3"]);
        assert_eq!(q("keys", DOC), ["[\"items\", \"meta\", \"odd key\", \"total\"]"]);
        assert_eq!(q(".items[0] | keys_unsorted", DOC), ["[\"id\", \"name\", \"price\", \"tags\"]"]);
        assert_eq!(q(".items[].price | type", DOC), ["\"number\"", "\"number\"", "\"number\""]);
        assert_eq!(q(".total == 3.0", DOC), ["true"]);
        assert_eq!(q("(.items[0]).name", DOC), ["\"tea\""]);
        assert_eq!(q(".items[] | select(.name | endswith(\"am\")) | .id", DOC), ["3"]);
        assert_eq!(q(".meta or .total", DOC), ["true"]);
        assert_eq!(q("-1 < .total", DOC), ["true"]);
        assert_eq!(q("[.items[].id]", DOC), ["[1, 2, 3]"]);
        assert_eq!(q(".total, .meta", DOC), ["3", "null"]);
        assert_eq!(q("[] | length", DOC), ["0"]);
        assert_eq!(q("[.items[] | select(.price < 11) | .name] | .[1]", DOC), ["\"jam\""]);
    }

    #[test]
    fn matches_and_errors() {
        let j = parse(DOC.as_bytes()).unwrap();
        let finds = |q: &str| Query::parse(q).unwrap().run(&j).iter().any(|v| truthy(v));
        assert!(finds(".items[].tags[] | select(. == \"hot\")"));
        assert!(!finds(".meta"));
        for bad in ["", "items", "[.a", ".a,", ".a[", ".a[x]", ".a ==", "select(.a", ".a = 1", "\"open", ".a b", ".[1.5]"] {
            assert!(Query::parse(bad).is_err(), "{bad:?} should not parse");
        }
        // Huge fan-out stops at the limit.
        let big = format!("[{}]", vec!["[1,2,3,4,5,6,7,8,9,10]"; 2000].join(","));
        let j = parse(big.as_bytes()).unwrap();
        assert_eq!(Query::parse("..").unwrap().run(&j).len(), MAX_RESULTS);
    }
}
