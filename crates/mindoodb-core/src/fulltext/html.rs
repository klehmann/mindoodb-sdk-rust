//! The text someone sees of HTML, to find it by (reference: `htmlToText.ts`). It is not
//! made to be shown: what it returns is text and may look like markup again.
use std::borrow::Cow;

/// Their content is no text.
const SKIPPED: [&str; 10] = ["script", "style", "template", "noscript", "title", "textarea", "svg", "math", "object", "iframe"];
/// Words go on across them.
const INLINE: [&str; 32] = [
    "a", "abbr", "acronym", "b", "bdi", "bdo", "big", "cite", "code", "del", "dfn", "em", "font", "i", "ins", "kbd", "mark", "nobr", "q",
    "s", "samp", "small", "span", "strike", "strong", "sub", "sup", "time", "tt", "u", "var", "wbr",
];
/// They have no end tag.
const VOID: [&str; 14] = ["area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source", "track", "wbr"];
/// Tags that tell HTML from text with angle brackets.
const TELLING: [&str; 36] = [
    "!doctype",
    "html",
    "head",
    "body",
    "div",
    "p",
    "br",
    "table",
    "tbody",
    "tr",
    "td",
    "span",
    "a",
    "b",
    "i",
    "u",
    "ul",
    "ol",
    "li",
    "font",
    "img",
    "hr",
    "h1",
    "h2",
    "h3",
    "h4",
    "h5",
    "h6",
    "strong",
    "em",
    "center",
    "blockquote",
    "pre",
    "style",
    "section",
    "article",
];
/// So many hidden elements without an end are looked for. Each costs a pass over the rest.
const UNCLOSED: usize = 8;

/// From U+00A0 on.
const LATIN1: &str = "nbsp iexcl cent pound curren yen brvbar sect uml copy ordf laquo not shy reg macr deg plusmn sup2 sup3 acute micro \
    para middot cedil sup1 ordm raquo frac14 frac12 frac34 iquest Agrave Aacute Acirc Atilde Auml Aring AElig Ccedil \
    Egrave Eacute Ecirc Euml Igrave Iacute Icirc Iuml ETH Ntilde Ograve Oacute Ocirc Otilde Ouml times Oslash Ugrave \
    Uacute Ucirc Uuml Yacute THORN szlig agrave aacute acirc atilde auml aring aelig ccedil egrave eacute ecirc euml \
    igrave iacute icirc iuml eth ntilde ograve oacute ocirc otilde ouml divide oslash ugrave uacute ucirc uuml yacute \
    thorn yuml";
const NAMED: [(&str, char); 31] = [
    ("amp", '&'),
    ("lt", '<'),
    ("gt", '>'),
    ("quot", '"'),
    ("apos", '\''),
    ("OElig", 'Œ'),
    ("oelig", 'œ'),
    ("Scaron", 'Š'),
    ("scaron", 'š'),
    ("Zcaron", 'Ž'),
    ("zcaron", 'ž'),
    ("Yuml", 'Ÿ'),
    ("euro", '€'),
    ("hellip", '…'),
    ("ndash", '–'),
    ("mdash", '—'),
    ("bull", '•'),
    ("trade", '™'),
    ("lsquo", '‘'),
    ("rsquo", '’'),
    ("sbquo", '‚'),
    ("ldquo", '“'),
    ("rdquo", '”'),
    ("bdquo", '„'),
    ("lsaquo", '‹'),
    ("rsaquo", '›'),
    ("ensp", ' '),
    ("emsp", ' '),
    ("thinsp", ' '),
    ("zwnj", '\u{200C}'),
    ("zwj", '\u{200D}'),
];

fn is_space(b: u8) -> bool {
    b.is_ascii_whitespace() || b == 0x0b
}
/// How many bytes from the start are like this.
fn run(s: &str, max: usize, f: impl Fn(u8) -> bool) -> usize {
    s.bytes().take(max).take_while(|b| f(*b)).count()
}
pub fn looks_like_html(text: &str) -> bool {
    text.match_indices('<').any(|(i, _)| {
        let rest = &text[i + 1..];
        let n = run(rest, 12, |b| b.is_ascii_alphanumeric() || b == b'!');
        let ends = rest[n..].chars().next().is_none_or(|c| c.is_whitespace() || c == '/' || c == '>');
        n > 0 && ends && TELLING.iter().any(|t| rest[..n].eq_ignore_ascii_case(t))
    })
}

/// The reference after an `&`: how long it is and what it stands for. Zero: it is none.
fn reference(s: &str) -> (usize, Option<char>) {
    let code = |n: Option<u32>| match n {
        Some(0) | None => ' ',
        Some(n) => char::from_u32(n).unwrap_or(' '),
    };
    let (n, c) = if let Some(rest) = s.strip_prefix(['#']) {
        if let Some(hex) = rest.strip_prefix(['x', 'X']) {
            let n = run(hex, 6, |b| b.is_ascii_hexdigit());
            (if n > 0 { n + 2 } else { 0 }, Some(code(u32::from_str_radix(&hex[..n], 16).ok())))
        } else {
            let n = run(rest, 7, |b| b.is_ascii_digit());
            (if n > 0 { n + 1 } else { 0 }, Some(code(rest[..n].parse().ok())))
        }
    } else {
        let n = run(s, 8, |b| b.is_ascii_alphanumeric());
        let name = &s[..n];
        let latin = || LATIN1.split_whitespace().position(|l| l == name).and_then(|i| char::from_u32(0xA0 + i as u32));
        let c = NAMED.iter().find(|(k, _)| *k == name).map(|(_, c)| *c).or_else(latin);
        (if n > 1 && s.as_bytes()[0].is_ascii_alphabetic() { n } else { 0 }, c)
    };
    match (n, c) {
        (0, _) | (_, None) => (0, None),
        (n, c) => (n + usize::from(s[n..].starts_with(';')), c),
    }
}
fn decode(text: &str) -> Cow<'_, str> {
    if !text.contains('&') {
        return text.into();
    }
    let (mut out, mut rest) = (String::with_capacity(text.len()), text);
    while let Some(i) = rest.find('&') {
        let (n, c) = reference(&rest[i + 1..]);
        out.push_str(&rest[..i]);
        out.push(c.unwrap_or('&'));
        rest = &rest[i + 1 + n..];
    }
    out.push_str(rest);
    out.into()
}

/// Behind the `>` of a tag. One in a value does not count.
fn tag_end(html: &[u8], start: usize) -> usize {
    let (mut quote, mut after_equals) = (None, false);
    for (i, b) in html.iter().copied().enumerate().skip(start) {
        match quote {
            Some(q) if q == b => quote = None,
            Some(_) => {}
            None if b == b'>' => return i + 1,
            None if after_equals && (b == b'"' || b == b'\'') => quote = Some(b),
            None => {}
        }
        after_equals = b == b'=' || (after_equals && is_space(b));
    }
    html.len()
}
/// The attributes of a tag. None as the value: it has none, or one without quotes.
fn attributes(tag: &str) -> impl Iterator<Item = (&str, Option<&str>)> {
    let b = tag.as_bytes();
    let mut at = run(tag, tag.len(), |c| !is_space(c));
    std::iter::from_fn(move || {
        let skip = |from: usize, f: &dyn Fn(u8) -> bool| from + b[from..].iter().take_while(|c| f(**c)).count();
        at = skip(at, &|c| is_space(c) || c == b'/' || c == b'>');
        if at >= b.len() {
            return None;
        }
        // An `=` in front belongs to the name.
        let end = skip(at + 1, &|c| !is_space(c) && !b"=/>".contains(&c));
        let name = tag.get(at..end).unwrap_or_default();
        let equals = skip(end, &is_space);
        at = end;
        if b.get(equals) != Some(&b'=') {
            return Some((name, None));
        }
        let value = skip(equals + 1, &is_space);
        let Some(q) = b.get(value).copied().filter(|q| *q == b'"' || *q == b'\'') else {
            at = skip(value, &|c| !is_space(c) && c != b'>');
            return Some((name, None));
        };
        let end = skip(value + 1, &|c| c != q);
        at = (end + 1).min(b.len());
        Some((name, tag.get(value + 1..end)))
    })
}
fn is_hidden(tag: &str) -> bool {
    let hides = |style: &str| {
        decode(style).split(';').any(|rule| {
            let Some((name, value)) = rule.split_once(':') else { return false };
            let value = value.trim_start().to_ascii_lowercase();
            let word = |w: &str| {
                let rest = value.strip_prefix(w);
                rest.is_some_and(|r| !r.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_'))
            };
            match name.trim().to_ascii_lowercase().as_str() {
                "display" => word("none"),
                "visibility" => word("hidden"),
                "opacity" => value.split('!').next().and_then(|v| v.trim().parse::<f64>().ok()) == Some(0.0),
                _ => false,
            }
        })
    };
    let mut style = None;
    for (name, value) in attributes(tag) {
        if name.eq_ignore_ascii_case("hidden") {
            return true;
        }
        if name.eq_ignore_ascii_case("style") && style.is_none() {
            style = value;
        }
    }
    style.is_some_and(hides)
}

struct Hidden<'h> {
    name: &'h str,
    depth: usize,
    /// If it has no end, only the tag itself is left out.
    resume: usize,
}
pub fn html_to_text(html: &str) -> String {
    let lower = html.to_ascii_lowercase();
    let bytes = html.as_bytes();
    let find = |s: &str, what: &str, from: usize| s.get(from..).and_then(|r| r.find(what)).map(|i| i + from);
    let (mut out, mut at, mut unclosed) = (String::new(), 0, 0);
    let mut hidden: Option<Hidden> = None;
    loop {
        let Some(open) = find(html, "<", at) else {
            match hidden.take() {
                Some(h) => (at, unclosed) = (h.resume, unclosed + 1),
                None => {
                    out.push_str(&html[at..]);
                    break;
                }
            }
            continue;
        };
        if hidden.is_none() {
            out.push_str(&html[at..open]);
        }
        let next = bytes.get(open + 1).copied().unwrap_or(0);
        if html[open..].starts_with("<!--") {
            at = find(html, "-->", open + 4).map_or(html.len(), |i| i + 3);
            continue;
        }
        if next == b'!' || next == b'?' {
            at = find(html, ">", open).map_or(html.len(), |i| i + 1);
            continue;
        }
        let closing = next == b'/';
        let start = open + 1 + usize::from(closing);
        if !bytes.get(start).is_some_and(u8::is_ascii_alphabetic) {
            if hidden.is_none() {
                out.push('<');
            }
            at = open + 1;
            continue;
        }
        let end = tag_end(bytes, open + 1);
        let length = bytes[start..end].iter().take_while(|b| !is_space(**b) && **b != b'/' && **b != b'>').count();
        let name = &lower[start..start + length];
        at = end;
        if !closing && SKIPPED.contains(&name) && bytes[end - 2] != b'/' {
            at = find(&lower, &format!("</{name}"), end).map_or(html.len(), |i| tag_end(bytes, i + 1));
            if hidden.is_none() {
                out.push(' ');
            }
            continue;
        }
        if let Some(h) = &mut hidden {
            if name == h.name {
                h.depth = if closing { h.depth - 1 } else { h.depth + 1 };
                if h.depth == 0 {
                    hidden = None;
                    out.push(' ');
                }
            }
            continue;
        }
        if !INLINE.contains(&name) {
            out.push(' ');
        }
        if !closing && !VOID.contains(&name) && unclosed < UNCLOSED && is_hidden(&html[open..end]) {
            hidden = Some(Hidden { name, depth: 1, resume: end });
        }
    }
    // Nobody sees them, but they would split words.
    let seen: String = decode(&out).chars().filter(|c| !['\u{AD}', '\u{34F}', '\u{200B}', '\u{2060}', '\u{FEFF}'].contains(c)).collect();
    seen.split_whitespace().collect::<Vec<_>>().join(" ")
}
