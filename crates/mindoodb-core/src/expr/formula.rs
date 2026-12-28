//! Expressions as text: `v.eq(v.field("status"), "open")` (reference: `formulaSource.ts`).
//! It looks like JavaScript, but nothing is executed.
use super::eval::to_text;
use super::{DatePart, Expr, Op};
use serde_json::{Map, Value};
use std::fmt::Write;

#[derive(Clone, Debug, PartialEq)]
pub struct SyntaxError {
    pub message: String,
    /// Where, in UTF-16 units, as editors count.
    pub index: usize,
}
impl std::fmt::Display for SyntaxError {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}
impl std::error::Error for SyntaxError {}

type R<T> = Result<T, SyntaxError>;

pub fn parse(source: &str) -> R<Expr> {
    let mut p = Parser { source, at: 0, depth: 0 };
    let e = p.expr()?;
    match p.peek() {
        None => Ok(e),
        Some(_) => p.fail("Unexpected trailing input"),
    }
}

/// More would only be there to exhaust the stack.
const MAX_DEPTH: usize = 200;

struct Parser<'a> {
    source: &'a str,
    at: usize,
    depth: usize,
}
impl Parser<'_> {
    fn fail<T>(&self, message: impl Into<String>) -> R<T> {
        Err(SyntaxError { message: message.into(), index: self.source[..self.at].encode_utf16().count() })
    }
    fn next(&self) -> Option<char> {
        self.source[self.at..].chars().next()
    }
    /// The next character that is no space.
    fn peek(&mut self) -> Option<char> {
        while let Some(c) = self.next().filter(|c| c.is_whitespace() || *c == '\u{feff}') {
            self.at += c.len_utf8();
        }
        self.next()
    }
    fn take(&mut self, c: char) -> bool {
        let is = self.peek() == Some(c);
        self.at += if is { c.len_utf8() } else { 0 };
        is
    }
    fn expect(&mut self, c: char) -> R<()> {
        if self.take(c) {
            Ok(())
        } else {
            self.fail(format!("Expected '{c}'"))
        }
    }
    fn deeper<T>(&mut self, f: impl FnOnce(&mut Self) -> R<T>) -> R<T> {
        if self.depth == MAX_DEPTH {
            return self.fail("Too many levels");
        }
        self.depth += 1;
        let r = f(self);
        self.depth -= 1;
        r
    }
    fn expr(&mut self) -> R<Expr> {
        self.deeper(Self::any_expr)
    }
    fn any_expr(&mut self) -> R<Expr> {
        match self.peek() {
            None => self.fail("Expected expression"),
            Some('(') => {
                self.expect('(')?;
                let e = self.expr()?;
                self.expect(')')?;
                Ok(e)
            }
            Some(c) if "\"'[{-".contains(c) || c.is_ascii_digit() => Ok(Expr::Literal { value: self.literal()? }),
            Some(_) => {
                let name = self.name()?;
                if name == "v" {
                    self.expect('.')?;
                    return self.call();
                }
                Ok(constant(&name).map_or(Expr::Variable { name }, |value| Expr::Literal { value }))
            }
        }
    }
    /// What comes after `v.`
    fn call(&mut self) -> R<Expr> {
        let helper = self.name()?;
        self.expect('(')?;
        let e = match helper.as_str() {
            "literal" | "string" | "number" | "boolean" => {
                let is_wrong = |v: &Option<Value>| match helper.as_str() {
                    "string" => !matches!(v, Some(Value::String(_))),
                    "number" => !matches!(v, Some(Value::Number(_))),
                    "boolean" => !matches!(v, Some(Value::Bool(_))),
                    _ => false,
                };
                let value = self.literal()?;
                if is_wrong(&value) {
                    return self.fail(format!("Expected {helper} literal"));
                }
                Expr::Literal { value }
            }
            "field" => Expr::Field { path: self.string()? },
            "value" => Expr::Value { path: self.string()? },
            "origin" => Expr::Origin,
            "parent" => Expr::Parent { path: self.last(Self::string)? },
            "ifElse" => {
                let mut args = self.list(')', Self::expr)?;
                if args.len() < 3 || args.len() % 2 == 0 {
                    return self.fail("ifElse expects condition/value pairs followed by one default value (odd argument count >= 3)");
                }
                let mut e = args.pop().expect("at least three");
                while let (Some(value), Some(condition)) = (args.pop(), args.pop()) {
                    e = super::v::if_else(condition, value, e);
                }
                e
            }
            "let" => {
                self.expect('{')?;
                let bindings = self.list('}', |p| p.pair(Self::expr))?;
                self.expect('}')?;
                for c in ",({".chars() {
                    self.expect(c)?;
                }
                let names = self.list('}', Self::name)?;
                if let Some(n) = names.iter().find(|n| !bindings.iter().any(|(b, _)| b == *n)) {
                    return self.fail(format!("Unknown let binding '{n}'"));
                }
                self.expect('}')?;
                self.expect(')')?;
                self.peek();
                if !self.source[self.at..].starts_with("=>") {
                    return self.fail("Expected =>");
                }
                self.at += 2;
                Expr::Let { bindings: unique(bindings), result: Box::new(self.last(Self::expr)?) }
            }
            "datePart" => {
                let value = self.expr()?;
                self.expect(',')?;
                let name = self.last(Self::string)?;
                let Some(part) = date_part(&name) else { return self.fail(format!("Unsupported date part '{name}'")) };
                super::v::date_part(value, part)
            }
            "decryptField" => {
                let (field, more) = (self.string()?, self.another());
                let key = if more { Some(Box::new(self.last(Self::expr)?)) } else { None };
                Expr::Decrypt { field, key, json: false, path: None }
            }
            "decryptJson" => {
                let (field, more) = (self.string()?, self.another());
                let path = if more { Some(self.string()?).filter(|p| !p.is_empty()) } else { None };
                let key = if more && self.another() { Some(Box::new(self.last(Self::expr)?)) } else { None };
                Expr::Decrypt { field, key, json: true, path }
            }
            "json" => {
                let (field, more) = (self.string()?, self.another());
                let path = if more { Some(self.last(Self::string)?).filter(|p| !p.is_empty()) } else { None };
                Expr::Json { field, path }
            }
            name => {
                let args = self.list(')', Self::expr)?;
                let Some((op, _)) = Op::ALL.iter().find(|(_, h)| *h == name) else {
                    return self.fail(format!("Unknown helper 'v.{name}'"));
                };
                Expr::Operation { op: *op, args, part: None }
            }
        };
        self.expect(')')?;
        Ok(e)
    }
    /// Whether one more argument follows.
    fn another(&mut self) -> bool {
        self.take(',') && self.peek() != Some(')')
    }
    /// The last argument, which a comma may follow.
    fn last<T>(&mut self, f: impl FnOnce(&mut Self) -> R<T>) -> R<T> {
        let v = f(self)?;
        self.take(',');
        Ok(v)
    }
    /// Up to `end`, which stays.
    fn list<T>(&mut self, end: char, one: impl Fn(&mut Self) -> R<T>) -> R<Vec<T>> {
        let mut all = vec![];
        while self.peek() != Some(end) {
            all.push(one(self)?);
            if !self.take(',') {
                break;
            }
        }
        Ok(all)
    }
    fn pair<T>(&mut self, value: impl FnOnce(&mut Self) -> R<T>) -> R<(String, T)> {
        let key = if matches!(self.peek(), Some('"' | '\'')) { self.string()? } else { self.name()? };
        self.expect(':')?;
        Ok((key, value(self)?))
    }
    fn literal(&mut self) -> R<Option<Value>> {
        self.deeper(Self::any_literal)
    }
    fn any_literal(&mut self) -> R<Option<Value>> {
        Ok(Some(match self.peek() {
            None => return self.fail("Expected value"),
            Some('{') => {
                self.expect('{')?;
                // JSON has no `undefined` either.
                let all = self.list('}', |p| p.pair(Self::literal))?;
                self.expect('}')?;
                all.into_iter().filter_map(|(k, v)| Some((k, v?))).collect::<Map<_, _>>().into()
            }
            Some('[') => {
                self.expect('[')?;
                let all = self.list(']', Self::literal)?;
                self.expect(']')?;
                all.into_iter().map(Option::unwrap_or_default).collect()
            }
            Some('"' | '\'') => self.string()?.into(),
            Some(c) if c == '-' || c.is_ascii_digit() => self.number()?,
            Some(_) => {
                let name = self.name()?;
                return constant(&name).map_or_else(|| self.fail(format!("Unsupported literal '{name}'")), Ok);
            }
        }))
    }
    fn string(&mut self) -> R<String> {
        let Some(quote @ ('"' | '\'')) = self.peek() else { return self.fail("Expected string literal") };
        self.at += 1;
        let (mut s, mut escaped) = (String::new(), false);
        while let Some(c) = self.next() {
            self.at += c.len_utf8();
            match c {
                c if escaped => s.push(match c {
                    'n' => '\n',
                    'r' => '\r',
                    't' => '\t',
                    // `format` writes these three like JSON. (The reference reads them as letters.)
                    'b' => '\u{8}',
                    'f' => '\u{c}',
                    'u' => self.unit()?,
                    c => c,
                }),
                '\\' => {}
                c if c == quote => return Ok(s),
                c => s.push(c),
            }
            escaped = c == '\\' && !escaped;
        }
        self.fail("Unterminated string literal")
    }
    /// Behind `\u`: four digits, or a pair of surrogates.
    fn unit(&mut self) -> R<char> {
        let four = |s: &str| s.get(..4).filter(|h| h.bytes().all(|b| b.is_ascii_hexdigit())).and_then(|h| u16::from_str_radix(h, 16).ok());
        let rest = &self.source[self.at..];
        let Some(first) = four(rest) else { return self.fail("Expected four hexadecimal digits") };
        if let Some(c) = char::from_u32(first.into()) {
            self.at += 4;
            return Ok(c);
        }
        let second = rest[4..].strip_prefix("\\u").and_then(four);
        match second.map(|second| char::decode_utf16([first, second]).next()) {
            Some(Some(Ok(c))) => {
                self.at += 10;
                Ok(c)
            }
            _ => self.fail("Unpaired surrogate"),
        }
    }
    fn number(&mut self) -> R<Value> {
        let rest = &self.source[self.at..];
        let digits = |s: &str| s.bytes().take_while(u8::is_ascii_digit).count();
        let mut len = usize::from(rest.starts_with('-'));
        len += digits(&rest[len..]);
        if rest[len..].starts_with('.') {
            len += 1 + digits(&rest[len + 1..]);
        }
        // `format` writes very large and very small ones like this.
        if let Some(power) = rest[len..].strip_prefix(['e', 'E']) {
            let sign = usize::from(power.starts_with(['+', '-']));
            let n = digits(&power[sign..]);
            len += if n > 0 { 1 + sign + n } else { 0 };
        }
        let Some(n) = rest[..len].parse::<f64>().ok().filter(|n| n.is_finite()) else { return self.fail("Expected number literal") };
        self.at += len;
        // 2e3 is 2000, as in the reference.
        let is_whole = n.fract() == 0.0 && n.abs() < (1i64 << 53) as f64;
        Ok(if is_whole { (n as i64).into() } else { rest[..len].parse::<i64>().map_or_else(|_| n.into(), Into::into) })
    }
    fn name(&mut self) -> R<String> {
        let starts = |c: char| c.is_ascii_alphabetic() || c == '_' || c == '$';
        if !self.peek().is_some_and(starts) {
            return self.fail("Expected identifier");
        }
        let rest = &self.source[self.at..];
        let len = rest.find(|c: char| !starts(c) && !c.is_ascii_digit()).unwrap_or(rest.len());
        self.at += len;
        Ok(rest[..len].into())
    }
}
fn constant(name: &str) -> Option<Option<Value>> {
    Some(match name {
        "true" => Some(true.into()),
        "false" => Some(false.into()),
        "null" => Some(Value::Null),
        "undefined" => None,
        _ => return None,
    })
}
fn date_part(name: &str) -> Option<DatePart> {
    serde_json::from_value(name.into()).ok()
}
/// As in an object: the last value for a name counts, at the place of the first.
fn unique(all: Vec<(String, Expr)>) -> Vec<(String, Expr)> {
    let mut out: Vec<(String, Expr)> = vec![];
    for (name, e) in all {
        match out.iter_mut().find(|(n, _)| *n == name) {
            Some(old) => old.1 = e,
            None => out.push((name, e)),
        }
    }
    out
}

/// The text for an expression, always laid out the same way.
pub fn format(e: &Expr) -> String {
    let mut out = String::new();
    write(&mut out, e, 0);
    out
}
fn quoted(s: &str) -> String {
    Value::from(s).to_string()
}
fn line(out: &mut String, level: usize) {
    out.push('\n');
    out.extend(std::iter::repeat_n("  ", level));
}
/// One argument per line.
fn lines<'a>(out: &mut String, args: impl IntoIterator<Item = &'a Expr>, level: usize) {
    for a in args {
        line(out, level + 1);
        write(out, a, level + 1);
        out.push(',');
    }
    line(out, level);
    out.push(')');
}
fn write(out: &mut String, e: &Expr, level: usize) {
    match e {
        Expr::Literal { value: None } => out.push_str("undefined"),
        Expr::Literal { value: Some(v @ Value::Number(_)) } => out.push_str(&to_text(Some(v))),
        Expr::Literal { value: Some(v) } => out.push_str(&v.to_string()),
        Expr::Field { path } => out.push_str(&format!("v.field({})", quoted(path))),
        Expr::Value { path } => out.push_str(&format!("v.value({})", quoted(path))),
        Expr::Origin => out.push_str("v.origin()"),
        Expr::Parent { path } => out.push_str(&format!("v.parent({})", quoted(path))),
        Expr::Variable { name } => out.push_str(name),
        Expr::If { .. } => {
            let (mut parts, mut rest) = (vec![], e);
            while let Expr::If { condition, when_true, when_false } = rest {
                parts.extend([&**condition, &**when_true]);
                rest = when_false;
            }
            parts.push(rest);
            out.push_str("v.ifElse(");
            lines(out, parts, level);
        }
        Expr::Let { bindings, result } => {
            out.push_str("v.let(");
            line(out, level + 1);
            out.push('{');
            for (name, e) in bindings {
                line(out, level + 2);
                let _ = write!(out, "{name}: ");
                write(out, e, level + 2);
                out.push(',');
            }
            if !bindings.is_empty() {
                line(out, level + 1);
            }
            out.push_str("},");
            line(out, level + 1);
            let names: Vec<&str> = bindings.iter().map(|b| b.0.as_str()).collect();
            let _ = write!(out, "({{ {} }}) => ", names.join(", "));
            write(out, result, level + 1);
            out.push(',');
            line(out, level);
            out.push(')');
        }
        Expr::Decrypt { field, key, json, path } => {
            out.push_str(if *json { "v.decryptJson(" } else { "v.decryptField(" });
            out.push_str(&quoted(field));
            if *json && (path.is_some() || key.is_some()) {
                let _ = write!(out, ", {}", quoted(path.as_deref().unwrap_or_default()));
            }
            if let Some(k) = key {
                out.push_str(", ");
                write(out, k, level);
            }
            out.push(')');
        }
        Expr::Json { field, path } => {
            let path = path.as_ref().map_or(String::new(), |p| format!(", {}", quoted(p)));
            let _ = write!(out, "v.json({}{path})", quoted(field));
        }
        Expr::Operation { op, args, part } => {
            let _ = write!(out, "v.{}(", op.helper());
            if *op != Op::DatePart && args.len() > 1 && args.iter().any(is_long) {
                return lines(out, args, level);
            }
            for (i, a) in args.iter().enumerate() {
                out.push_str(if i > 0 { ", " } else { "" });
                write(out, a, level);
            }
            if *op == Op::DatePart {
                let part = serde_json::to_string(&part.unwrap_or(DatePart::Year)).unwrap_or_default();
                let _ = write!(out, ", {part}");
            }
            out.push(')');
        }
    }
}
/// As one of several arguments it gets a line of its own.
fn is_long(e: &Expr) -> bool {
    match e {
        Expr::Operation { args, .. } => !args.is_empty(),
        Expr::If { .. } | Expr::Let { .. } => true,
        Expr::Decrypt { key: Some(k), .. } => spans_lines(k),
        _ => false,
    }
}
fn spans_lines(e: &Expr) -> bool {
    match e {
        Expr::If { .. } | Expr::Let { .. } => true,
        Expr::Decrypt { key: Some(k), .. } => spans_lines(k),
        Expr::Operation { op, args, .. } => *op != Op::DatePart && args.iter().any(spans_lines),
        _ => false,
    }
}
