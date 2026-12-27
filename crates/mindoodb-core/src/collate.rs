//! Texts in the order of a language: keys whose bytes compare like the texts, the same on
//! every device, so that SQLite can sort by them (reference: `collation/collationKey.ts`,
//! same keys).
//!
//! A small part of the Unicode Collation Algorithm that matches ICU on ordinary text:
//! letters first, then accents, then lowercase before uppercase. Letters of other
//! alphabets come after Latin in the order of their code points.
use icu_properties::props::{GeneralCategory as Gc, Script};
use icu_properties::CodePointMapData;
use std::collections::HashMap;
use std::sync::OnceLock;
use unicode_normalization::UnicodeNormalization;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Collation {
    /// Also German (ä = a), English, French, Italian, Dutch and Portuguese.
    #[default]
    Root,
    /// ä = ae
    GermanPhonebook,
    Norwegian,
    Danish,
    Swedish,
    Finnish,
    Polish,
    Spanish,
}
impl Collation {
    const ALL: [Self; 8] =
        [Self::Root, Self::GermanPhonebook, Self::Norwegian, Self::Danish, Self::Swedish, Self::Finnish, Self::Polish, Self::Spanish];
    /// For a language tag like `da-DK`, or a [`Self::name`].
    pub fn of(locale: &str) -> Self {
        let tag = locale.to_lowercase();
        if tag.contains("phonebk") || tag == "de-phonebook" {
            return Self::GermanPhonebook;
        }
        match tag.split(['-', '_']).next().unwrap_or_default() {
            "nb" | "no" | "nn" => Self::Norwegian,
            "da" => Self::Danish,
            "sv" => Self::Swedish,
            "fi" => Self::Finnish,
            "pl" => Self::Polish,
            "es" => Self::Spanish,
            _ => Self::Root,
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Self::Root => "root",
            Self::GermanPhonebook => "de-phonebook",
            Self::Norwegian => "nb",
            Self::Danish => "da",
            Self::Swedish => "sv",
            Self::Finnish => "fi",
            Self::Polish => "pl",
            Self::Spanish => "es",
        }
    }
}
/// What counts as a difference.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Strength {
    Letters = 1,
    Accents,
    Case,
}

/// Punctuation, symbols and spaces in the order of ICU. What stands together differs only in its variant.
const PUNCTUATION: &str = "  _ - \u{2010} \u{2012} \u{2013} \u{2014} \u{2015} \u{2053} , ; \u{204f} : ! \u{a1} ? \u{bf} \u{203d} . \u{b7} \u{2055} \u{2056} \u{2058} \u{2059} \u{205a} \u{205b} \u{205c} \u{205d} \u{205e} '\u{2018}\u{2019}\u{201a}\u{201b} \u{2039} \u{203a} \"\u{201c}\u{201d}\u{201e}\u{201f} \u{ab} \u{bb} ( ) [ ] { } \u{2045} \u{2046} \u{2016} \u{a7} \u{b6} \u{204b} @ * \u{204e} \u{2051} / \\ & \u{204a} # % \u{2030} \u{2031} \u{2020} \u{2021} \u{2022} \u{2023} \u{2027} \u{2043} \u{204c} \u{204d} \u{2032} \u{2035} \u{2038} \u{203b} \u{203f} \u{2054} \u{2040} \u{2050} \u{2041} \u{2042} ` ^ \u{b0} \u{a9} \u{ae} + \u{b1} \u{f7} \u{d7} < = > \u{ac} | \u{a6} ~ \u{2052} \u{2044} \u{a4} \u{a2} $ \u{a3} \u{a5} \u{20a0} \u{20a1} \u{20a2} \u{20a3} \u{20a4} \u{20a5} \u{20a6} \u{20a9} \u{20aa} \u{20ab} \u{20ac} \u{20ad} \u{20ae} \u{20af} \u{20b0} \u{20b1} \u{20b2} \u{20b3} \u{20b4} \u{20b5} \u{20b6} \u{20b7} \u{20b8} \u{20b9} \u{20ba} \u{20bb} \u{20bc} \u{20bd} \u{20be} \u{20bf} \u{20c0}";

/// Combining marks in the order of ICU.
const MARKS: &[&[u32]] = &[
    &[0x34f],
    &[0x332],
    &[0x313, 0x343],
    &[0x314],
    &[0x301, 0x341],
    &[0x300, 0x340],
    &[0x306],
    &[0x302],
    &[0x30c],
    &[0x30a],
    &[0x342],
    &[0x308],
    &[0x344],
    &[0x30b],
    &[0x303],
    &[0x307],
    &[0x338],
    &[0x327],
    &[0x328],
    &[0x304],
    &[0x30d, 0x30e, 0x312, 0x315, 0x31a, 0x33d, 0x33e, 0x33f, 0x346, 0x34a, 0x34b, 0x34c, 0x350, 0x351, 0x352, 0x357, 0x35b, 0x35d, 0x35e],
    &[
        0x316, 0x317, 0x318, 0x319, 0x31c, 0x31d, 0x31e, 0x31f, 0x320, 0x329, 0x32a, 0x32b, 0x32c, 0x32f, 0x333, 0x33a, 0x33b, 0x33c,
        0x347, 0x348, 0x349, 0x34d, 0x34e, 0x353, 0x354, 0x355, 0x356, 0x359, 0x35a, 0x35c, 0x35f, 0x362,
    ],
    &[0x336, 0x337],
    &[0x335],
    &[0x305],
    &[0x309],
    &[0x30f],
    &[0x310],
    &[0x311],
    &[0x31b],
    &[0x321],
    &[0x322],
    &[0x323],
    &[0x324],
    &[0x325],
    &[0x326],
    &[0x32d],
    &[0x32e],
    &[0x330],
    &[0x331],
    &[0x334],
    &[0x339],
    &[0x345],
    &[0x358],
    &[0x360],
    &[0x361],
    &[0x363],
    &[0x368],
    &[0x369],
    &[0x364],
    &[0x36a],
    &[0x365],
    &[0x36b],
    &[0x366],
    &[0x36c],
    &[0x36d],
    &[0x367],
    &[0x36e],
    &[0x36f],
];

// First level: what character.
const P_PUNCTUATION: u32 = 0x10;
/// Symbols outside the table, by code point.
const P_SYMBOL: u32 = 0x1000;
const P_DIGIT: u32 = 0x12_0000;
const P_LATIN: u32 = 0x13_0000;
/// Room for letters that a language files after another.
const LATIN_STEP: u32 = 0x20;
/// Other Latin letters, by code point.
const P_LATIN_EXTRA: u32 = P_LATIN + 26 * LATIN_STEP;
/// What Nordic languages file after z.
const P_LATIN_TAIL: u32 = P_LATIN_EXTRA + 0x2_0000;
const P_OTHER: u32 = 0x20_0000;

// Second level: which accent. Marks have 2 and more.
const S_COMMON: u32 = 0;
/// ä in the phone book: like ae, but after it.
const S_ABOVE_COMMON: u32 = 1;
const S_UNKNOWN_MARK: u32 = MARKS.len() as u32 + 2;
const S_STROKE: u32 = S_UNKNOWN_MARK + 1;
const S_ETH: u32 = S_UNKNOWN_MARK + 2;
const S_TAILORED: u32 = S_UNKNOWN_MARK + 3;
/// Between the letters of æ, after every accent.
const S_LIGATURE: u32 = S_UNKNOWN_MARK + 10;
const S_PUNCTUATION_VARIANT: u32 = S_UNKNOWN_MARK + 20;

// Third level: a ａ ⓐ A Ａ Ⓐ, then ligatures, then ª ₐ ᴬ.
const T_LOWER: u32 = 0;
const T_COMPAT_LOWER: u32 = 1;
const T_CIRCLE_LOWER: u32 = 2;
const T_UPPER: u32 = 3;
const T_COMPAT_UPPER: u32 = 4;
const T_CIRCLE_UPPER: u32 = 5;
const T_EXPANSION: u32 = 6;
const T_EXPANSION_UPPER: u32 = 7;
const T_SUPER: u32 = 8;
const T_SUB: u32 = 9;
const T_SUPER_UPPER: u32 = 10;
/// Where each of them goes when uppercase comes first (Danish).
const UPPER_FIRST: [u32; 11] = [5, 6, 7, 0, 1, 2, 8, 3, 9, 10, 4];

/// The weights of a character on the three levels.
#[derive(Clone, Copy, PartialEq)]
struct Element(u32, u32, u32);

const fn latin(letter: char, after: u32) -> u32 {
    P_LATIN + (letter as u32 - 'a' as u32) * LATIN_STEP + after
}
fn raise(t: u32) -> u32 {
    match t {
        T_LOWER => T_UPPER,
        T_COMPAT_LOWER => T_COMPAT_UPPER,
        T_CIRCLE_LOWER => T_CIRCLE_UPPER,
        T_EXPANSION => T_EXPANSION_UPPER,
        t => t,
    }
}
fn raised(e: &Element, upper: bool) -> Element {
    Element(e.0, e.1, if upper { raise(e.2) } else { e.2 })
}
fn one(p: u32, s: u32) -> Vec<Element> {
    vec![Element(p, s, T_LOWER)]
}

struct Tables {
    /// Punctuation with its weight and variant.
    punctuation: HashMap<char, (u32, u32)>,
    marks: HashMap<char, u32>,
    /// Letters that do not decompose.
    letters: HashMap<char, Vec<Element>>,
    ascii: Vec<Vec<Element>>,
    /// What each language files differently: lowercase letters, or two of them.
    tailored: HashMap<Collation, HashMap<&'static str, Vec<Element>>>,
}
fn tables() -> &'static Tables {
    static TABLES: OnceLock<Tables> = OnceLock::new();
    TABLES.get_or_init(|| {
        let ligature = |a, b| {
            vec![
                Element(latin(a, 0), S_COMMON, T_EXPANSION),
                Element(0, S_LIGATURE, T_EXPANSION),
                Element(latin(b, 0), S_COMMON, T_EXPANSION),
            ]
        };
        let mut t = Tables {
            // The first group is the space that separates the others.
            punctuation: [" "]
                .into_iter()
                .chain(PUNCTUATION[2..].split(' '))
                .zip(P_PUNCTUATION..)
                .flat_map(|(group, p)| group.chars().zip(0..).map(move |(c, variant)| (c, (p, variant))))
                .collect(),
            marks: MARKS.iter().zip(2..).flat_map(|(g, s)| g.iter().filter_map(move |c| Some((char::from_u32(*c)?, s)))).collect(),
            letters: [
                ('ß', ligature('s', 's')),
                ('æ', ligature('a', 'e')),
                ('œ', ligature('o', 'e')),
                ('ø', one(latin('o', 0), S_STROKE)),
                ('ł', one(latin('l', 0), S_STROKE)),
                ('đ', one(latin('d', 0), S_STROKE)),
                ('ð', one(latin('d', 0), S_ETH)),
                ('ħ', one(latin('h', 0), S_STROKE)),
                ('ŧ', one(latin('t', 0), S_STROKE)),
                ('ı', one(latin('i', 1), S_COMMON)),
                ('ŋ', one(latin('n', 1), S_COMMON)),
            ]
            .into(),
            ascii: vec![],
            tailored: HashMap::new(),
        };
        t.ascii = (0..0x80u8)
            .map(|c| {
                let mut out = vec![];
                root(&t, c.into(), &mut out);
                out
            })
            .collect();
        let diaeresis = t.marks[&'\u{308}'];
        t.tailored = Collation::ALL.into_iter().map(|c| (c, tailored(c, diaeresis))).collect();
        t
    })
}
fn tailored(c: Collation, diaeresis: u32) -> HashMap<&'static str, Vec<Element>> {
    let [z1, z2, z3] = [1, 2, 3].map(|n| P_LATIN_TAIL + n);
    let thorn = vec![Element(latin('t', 0), S_COMMON, T_COMPAT_LOWER), Element(latin('h', 0), S_COMMON, T_COMPAT_LOWER)];
    let mut m: HashMap<&'static str, Vec<Element>> = match c {
        Collation::Root => return HashMap::new(),
        Collation::GermanPhonebook => [("ä", 'a'), ("ö", 'o'), ("ü", 'u')]
            .into_iter()
            .map(|(k, l)| (k, vec![Element(latin(l, 0), S_COMMON, T_LOWER), Element(latin('e', 0), S_ABOVE_COMMON, T_LOWER)]))
            .collect(),
        Collation::Norwegian | Collation::Danish => [
            ("æ", one(z1, S_COMMON)),
            ("ä", one(z1, diaeresis)),
            ("ę", one(z1, S_TAILORED)),
            ("ø", one(z2, S_COMMON)),
            ("ö", one(z2, diaeresis)),
            ("ő", one(z2, S_TAILORED)),
            ("œ", one(z2, S_TAILORED + 1)),
            ("å", one(z3, S_COMMON)),
            ("aa", one(z3, S_TAILORED)),
        ]
        .into(),
        Collation::Swedish | Collation::Finnish => [
            ("å", one(z1, S_COMMON)),
            ("ä", one(z2, S_COMMON)),
            ("æ", one(z2, S_TAILORED)),
            ("ę", one(z2, S_TAILORED + 1)),
            ("ö", one(z3, S_COMMON)),
            ("ø", one(z3, S_TAILORED)),
            ("ő", one(z3, S_TAILORED + 1)),
            ("œ", one(z3, S_TAILORED + 2)),
        ]
        .into(),
        Collation::Polish => [
            ("ą", 'a', 1),
            ("ć", 'c', 1),
            ("ę", 'e', 1),
            ("ł", 'l', 1),
            ("ń", 'n', 2),
            ("ó", 'o', 1),
            ("ś", 's', 1),
            ("ź", 'z', 1),
            ("ż", 'z', 2),
        ]
        .map(|(k, l, after)| (k, one(latin(l, after), S_COMMON)))
        .into(),
        Collation::Spanish => [("ñ", one(latin('n', 2), S_COMMON))].into(),
    };
    if matches!(c, Collation::Norwegian | Collation::Danish | Collation::Swedish | Collation::Finnish) {
        m.extend([("ü", one(latin('y', 0), diaeresis)), ("ű", one(latin('y', 0), S_TAILORED)), ("þ", thorn)]);
    }
    match c {
        Collation::Danish => m.retain(|k, _| !["ę", "œ"].contains(k)),
        Collation::Swedish => m.extend([("ô", one(z3, S_TAILORED + 3))]),
        Collation::Finnish => {
            m.retain(|k, _| !["ę", "ő", "ű", "œ"].contains(k));
            m.extend([("þ", one(latin('z', 1), S_COMMON)), ("ŋ", one(latin('n', 0), S_ABOVE_COMMON))]);
        }
        _ => {}
    }
    m
}

fn category(c: char) -> Gc {
    CodePointMapData::<Gc>::new().get(c)
}
fn is_mark(c: char) -> bool {
    matches!(category(c), Gc::NonspacingMark | Gc::SpacingMark | Gc::EnclosingMark)
}
/// The lowercase form, if that is one character.
fn lower(c: char) -> char {
    let mut l = c.to_lowercase();
    match (l.next(), l.next()) {
        (Some(l), None) => l,
        _ => c,
    }
}
fn is_upper(c: char) -> bool {
    !c.to_lowercase().eq([c])
}
fn mark(t: &Tables, c: char) -> Element {
    Element(0, t.marks.get(&c).copied().unwrap_or(S_UNKNOWN_MARK), T_LOWER)
}
/// The elements of a character that no language files differently.
fn root(t: &Tables, c: char, out: &mut Vec<Element>) {
    if c == '\u{ffff}' {
        // Above all others: "from A to A\uFFFF" is everything that starts with A.
        return out.push(Element(P_OTHER + 0x11_0000, S_COMMON, T_LOWER));
    }
    let upper = is_upper(c);
    if let Some(special) = t.letters.get(&lower(c)) {
        return out.extend(special.iter().map(|e| raised(e, upper)));
    }
    let compat = !c.nfkd().eq(c.nfd());
    for part in c.nfkd() {
        if is_mark(part) {
            out.push(mark(t, part));
            continue;
        }
        let gc = category(part);
        if matches!(gc, Gc::Control | Gc::Format) {
            continue;
        }
        let (base, upper) = (lower(part), upper || is_upper(part));
        let form = |low, up| if upper { up } else { low };
        let third = match u32::from(c) {
            _ if !compat => form(T_LOWER, T_UPPER),
            0x1d62..=0x1d6a | 0x2080..=0x209c | 0x2c7c => T_SUB,
            0xaa
            | 0xb2
            | 0xb3
            | 0xb9
            | 0xba
            | 0x2b0..=0x2ff
            | 0x1d2c..=0x1d6a
            | 0x1d78
            | 0x1d9b..=0x1dbf
            | 0x2070..=0x209f
            | 0x2c7d
            | 0xa69c
            | 0xa69d
            | 0xa770
            | 0xa7f8
            | 0xa7f9
            | 0xfe50..=0xfe6b => form(T_SUPER, T_SUPER_UPPER),
            0x2460..=0x24ff | 0x3251..=0x32bf | 0x1f10b..=0x1f1ff => form(T_CIRCLE_LOWER, T_CIRCLE_UPPER),
            _ => form(T_COMPAT_LOWER, T_COMPAT_UPPER),
        };
        let code = u32::from(base);
        let first = match base {
            'a'..='z' => latin(base, 0),
            '0'..='9' => P_DIGIT + code - 0x30,
            _ if gc == Gc::DecimalNumber => P_DIGIT + 0x100 + code,
            _ if part.is_alphabetic()
                && matches!(gc, Gc::UppercaseLetter | Gc::LowercaseLetter | Gc::TitlecaseLetter | Gc::ModifierLetter | Gc::OtherLetter) =>
            {
                if let Some(nested) = t.letters.get(&base).filter(|_| part != c) {
                    out.extend(nested.iter().map(|e| Element(e.0, e.1, e.2.max(third))));
                    continue;
                }
                let is_latin = (0x2b0..=0x2ff).contains(&u32::from(part)) || CodePointMapData::<Script>::new().get(part) == Script::Latin;
                code + if is_latin { P_LATIN_EXTRA } else { P_OTHER }
            }
            _ => {
                let third = if compat { T_COMPAT_LOWER } else { T_LOWER };
                out.push(match t.punctuation.get(&part) {
                    Some((p, 0)) => Element(*p, S_COMMON, third),
                    Some((p, variant)) => Element(*p, S_PUNCTUATION_VARIANT + variant, third),
                    None => Element(P_SYMBOL + u32::from(part), S_COMMON, third),
                });
                continue;
            }
        };
        out.push(Element(first, S_COMMON, third));
    }
}

fn elements(text: &str, c: Collation) -> Vec<Element> {
    let t = tables();
    let letters = &t.tailored[&c];
    // One or two characters as an entry, with the marks that remain.
    let find = |chars: &[char]| -> Option<(&Vec<Element>, bool)> {
        let original: String = chars.iter().collect();
        let key = original.to_lowercase();
        let e = letters.get(key.as_str())?;
        let titled = || {
            let mut k = key.chars();
            k.next().is_some_and(|f| f.to_uppercase().chain(k).eq(original.chars()))
        };
        // aa, Aa and AA are one letter, aA is none.
        (chars.len() == 1 || original == key || original == key.to_uppercase() || titled()).then_some((e, original != key))
    };
    let chars: Vec<char> = if text.is_ascii() { text.chars().collect() } else { text.nfc().collect() };
    let (mut out, mut i) = (Vec::with_capacity(chars.len()), 0);
    let add = |out: &mut Vec<Element>, (e, upper): (&Vec<Element>, bool), marks: &[char]| {
        out.extend(e.iter().map(|e| raised(e, upper)));
        out.extend(marks.iter().map(|m| mark(t, *m)));
    };
    while i < chars.len() {
        let ch = chars[i];
        if !letters.is_empty() {
            if let Some(next) = chars.get(i + 1).filter(|_| letters.contains_key("aa")) {
                let last: Vec<char> = next.nfd().collect();
                if let Some(e) = find(&[ch, last[0]]) {
                    add(&mut out, e, &last[1..]);
                    i += 2;
                    continue;
                }
            }
            if !ch.is_ascii() {
                if let Some(e) = find(&[ch]) {
                    add(&mut out, e, &[]);
                    i += 1;
                    continue;
                }
                // With one more accent: ǿ is ø with an acute.
                let parts: Vec<char> = ch.nfd().collect();
                let (last, rest) = parts.split_last().expect("at least the character");
                let head: Vec<char> = rest.iter().copied().nfc().collect();
                let upper = is_upper(ch);
                let known = match head[..] {
                    [h] => find(&[h]).map(|(e, _)| (e, std::slice::from_ref(last))),
                    _ => None,
                };
                if let Some((e, marks)) =
                    known.or_else(|| (parts.len() > 1).then(|| find(&parts[..1])).flatten().map(|(e, _)| (e, &parts[1..])))
                {
                    add(&mut out, (e, upper), marks);
                    i += 1;
                    continue;
                }
            }
        }
        match t.ascii.get(ch as usize) {
            Some(e) => out.extend(e),
            None => root(t, ch, &mut out),
        }
        i += 1;
    }
    out
}

/// Weights become characters below the surrogates, so that UTF-8 and UTF-16 agree on the order.
const UNIT: u32 = 0x100;

/// Keys of one language and strength compare like the texts.
pub fn key(text: &str, c: Collation, strength: Strength) -> String {
    let elements = elements(text, c);
    let unit = |w: u32| char::from_u32(UNIT + w).expect("below the surrogates");
    let mut key = String::with_capacity(elements.len() * 4 + 2);
    for e in elements.iter().filter(|e| e.0 != 0) {
        key.extend([unit(e.0 >> 14), unit(e.0 & 0x3fff)]);
    }
    let mut level = |weights: &mut dyn Iterator<Item = u32>| {
        key.push('\u{1}');
        // The lowest weights at the end say nothing.
        let mut lowest = 0;
        for w in weights {
            if w == 0 {
                lowest += 1;
                continue;
            }
            key.extend(std::iter::repeat_n(unit(0), std::mem::take(&mut lowest)));
            key.push(unit(w));
        }
    };
    if strength >= Strength::Accents {
        level(&mut elements.iter().map(|e| e.1));
    }
    if strength >= Strength::Case {
        level(&mut elements.iter().map(|e| if c == Collation::Danish { UPPER_FIRST[e.2 as usize] } else { e.2 }));
    }
    key
}
pub fn compare(a: &str, b: &str, c: Collation, strength: Strength) -> std::cmp::Ordering {
    key(a, c, strength).cmp(&key(b, c, strength))
}
