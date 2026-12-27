use super::config::{ExtractionConfig, TextConfig};
use super::extract::{plain_text, text_fields};
use super::html::{html_to_text, looks_like_html};
use super::index::Index;
use super::words::{distance, phrases};
use super::{Near, Scores, TextSearch};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

fn fields(v: Value, c: &TextConfig) -> Value {
    json!(text_fields(v.as_object().unwrap(), c))
}
fn texts(v: Value) -> BTreeMap<String, String> {
    serde_json::from_value(v).unwrap()
}
fn found(i: &Index, s: impl Into<TextSearch>) -> Vec<String> {
    let mut ids: Vec<String> = i.search(&s.into(), None).unwrap().into_iter().map(|h| h.doc_id).collect();
    ids.sort();
    ids
}

// ts: DocumentFullTextIndex › collects text from strings, arrays, and nested objects
// ts: DocumentFullTextIndex › normalizes rich-text block markers to whitespace
// ts: DocumentFullTextIndex › extracts text from rich-text span shapes
#[test]
fn text_of_values() {
    for (v, text) in [
        (json!("hello world"), "hello world"),
        (json!(["alpha", "beta"]), "alpha beta"),
        (json!({ "a": "one", "b": { "c": "two" } }), "one two"),
        (json!(42), ""),
        (json!(true), ""),
        (json!(null), ""),
        (json!("first\u{FFFC}second"), "first second"),
        (json!({ "type": "immutableString", "value": "tagged" }), "tagged"),
    ] {
        assert_eq!(plain_text(&v), text);
    }
    let spans = json!([
        { "type": "block", "value": { "tag": "paragraph" } },
        { "type": "text", "value": "Hello ", "marks": { "bold": true } },
        { "type": "text", "value": "world" },
        { "type": "block", "value": { "tag": "paragraph" } },
        { "type": "text", "value": "Second paragraph" },
    ]);
    assert_eq!(plain_text(&spans), "Hello  world Second paragraph");
    // However deep it goes.
    let deep = (0..1000).fold(json!("deep"), |v, _| json!([v]));
    assert_eq!(plain_text(&deep), "");
}

// ts: DocumentFullTextIndex › auto mode indexes non-underscore top-level fields with text
// ts: DocumentFullTextIndex › explicit include resolves nested paths and keeps only those
// ts: DocumentFullTextIndex › truncates values at maxFieldBytes instead of skipping them
#[test]
fn fields_of_a_document() {
    let doc = json!({
        "title": "Quarterly report", "body": "All numbers are up.", "count": 42, "_internal": "hidden",
        "notes_encrypted": "AAAA", "notes_encrypted_key": "k", "tags": ["red", "green"], "blank": "  ",
    });
    let all = json!({ "title": "Quarterly report", "body": "All numbers are up.", "tags": "red green" });
    assert_eq!(fields(doc, &TextConfig::on()), all);
    let doc = json!({ "title": "ignored", "body": "text body", "meta": { "abstract": "short summary" } });
    let some = json!({ "meta.abstract": "short summary", "body": "text body" });
    assert_eq!(fields(doc, &TextConfig::on().including(&["meta.abstract", "body"])), some);
    let small = TextConfig { max_field_bytes: 10, ..TextConfig::on() };
    assert_eq!(fields(json!({ "body": "0123456789ABCDEF" }), &small), json!({ "body": "0123456789" }));
    // Not in the middle of a character.
    assert_eq!(fields(json!({ "body": "012345678😀" }), &small), json!({ "body": "012345678" }));
}

// ts: DocumentFullTextIndex › sanitizes untyped setup-document values into a FulltextConfig
// ts: DocumentFullTextIndex › includes language and format version in the fingerprint
// ts: FulltextHtml › sanitizes html and keeps the fingerprint of configurations without it
#[test]
fn configurations() {
    for v in [json!(null), json!("nope"), json!([])] {
        assert_eq!((TextConfig::from_json(&v), ExtractionConfig::from_json(&v)), (None, None));
    }
    let v = json!({
        "enabled": true, "include": ["body", 42, "meta.abstract"], "attachments": "yes", "language": "de", "maxFieldBytes": 4096,
        "unknownProp": true,
    });
    let c = TextConfig::from_json(&v).unwrap();
    let clean = json!({ "enabled": true, "include": ["body", "meta.abstract"], "language": "de", "maxFieldBytes": 4096 });
    assert_eq!(serde_json::to_value(&c).unwrap(), clean);
    let html = TextConfig::from_json(&json!({ "html": ["a", 1] })).unwrap();
    assert_eq!(serde_json::to_value(&html).unwrap(), json!({ "html": ["a"] }));

    let on = TextConfig::on();
    let german = TextConfig { language: "de".into(), ..on.clone() };
    assert_ne!(on.fingerprint(), german.fingerprint());
    assert!(on.fingerprint().contains("\"format\""));
    assert_ne!(on.fingerprint(), on.clone().html(&["a"]).fingerprint());
    assert_eq!(on.clone().including(&["a", "b"]).fingerprint(), on.clone().including(&["b", "a"]).fingerprint());
    // It says nothing about the words.
    assert_eq!(on.fingerprint(), TextConfig { max_memory_documents: 5, ..on.clone() }.fingerprint());
}

// ts: DocumentFullTextIndex › segments words and ignores punctuation
#[test]
fn words() {
    let words = |s: &str| phrases(s).concat();
    assert_eq!(words("Hello, world! Foo-bar 123"), ["hello", "world", "foo", "bar", "123"]);
    assert_eq!(words("..."), Vec::<String>::new());
    assert_eq!(words("STRASSE Straße"), ["strasse", "straße"]);
    // One sign after the other, but only as long as nothing is between them.
    assert_eq!(phrases("会議は 明日"), [vec!["会", "議", "は"], vec!["明", "日"]]);
    let d = |a: &str, b: &str, max| distance(&a.chars().collect::<Vec<_>>(), &b.chars().collect::<Vec<_>>(), max);
    assert_eq!(
        [d("kitten", "sitting", 3), d("kitten", "sitting", 2), d("abc", "abc", 0), d("", "ab", 2)],
        [Some(3), None, Some(0), Some(2)]
    );
}

// ts: DocumentFullTextIndex › adds, searches (prefix, case-insensitive), and removes documents
// ts: DocumentFullTextIndex › re-adding a document replaces its previous content
// ts: DocumentFullTextIndex › handles previously unseen field names (transparent rebuild)
#[test]
fn an_index() {
    let mut i = Index::new(None).unwrap();
    i.put("doc-1", &texts(json!({ "title": "Zen and the Art of Motorcycle Maintenance" }))).unwrap();
    i.put("doc-2", &texts(json!({ "title": "The Art of Computer Programming" }))).unwrap();
    assert_eq!(found(&i, "art"), ["doc-1", "doc-2"]);
    assert_eq!(found(&i, "motorcy"), ["doc-1"]);
    assert_eq!(found(&i, "art computer"), ["doc-2"]);
    assert!(i.remove("doc-2").unwrap() && !i.remove("doc-2").unwrap());
    assert_eq!((found(&i, "computer"), i.len().unwrap()), (vec![], 1));

    i.put("doc-1", &texts(json!({ "title": "first document" }))).unwrap();
    assert_eq!((found(&i, "zen"), found(&i, "first"), i.len().unwrap()), (vec![], vec!["doc-1".to_string()], 1));
    i.put("doc-2", &texts(json!({ "summary": "second document" }))).unwrap();
    assert_eq!(found(&i, "document"), ["doc-1", "doc-2"]);
    assert_eq!(i.fields(), ["summary", "title"]);
    assert_eq!(found(&i, TextSearch::of("document").fields(&["summary"])), ["doc-2"]);
    assert_eq!(found(&i, TextSearch::of("document").fields(&["nope"])), Vec::<String>::new());
    i.put("doc-2", &texts(json!({ "summary": "..." }))).unwrap();
    assert_eq!(i.len().unwrap(), 1);
}

#[test]
fn similar_words() {
    let mut i = Index::new(None).unwrap();
    for (id, text) in [("a", "invoice"), ("b", "invoce"), ("c", "voice"), ("d", "invoices")] {
        i.put(id, &texts(json!({ "t": text }))).unwrap();
    }
    assert_eq!(found(&i, TextSearch::of("invoise").whole_words()), Vec::<String>::new());
    assert_eq!(found(&i, TextSearch::of("invoise").whole_words().fuzzy(1.0)), ["a"]);
    assert_eq!(found(&i, TextSearch::of("invoise").whole_words().fuzzy(0.3)), ["a", "b", "d"]);
    assert_eq!(found(&i, TextSearch::of("invoise").fuzzy(1.0).fields(&["t"])), ["a"]);
    // What a query means to FTS5 does not matter.
    for q in ["\"", "NEAR(a b)", "t:invoice OR *", "a AND NOT b", "^", "col : x", "'", "\u{E000}", "0\u{E000}invoice", "\u{E001}"] {
        i.search(&q.into(), None).unwrap();
    }
}

fn docs() -> [(&'static str, Value); 7] {
    [
        ("d1", json!({ "subject": "Quarterly report draft", "body": "Revenue grew in the north region. Müller signs off." })),
        ("d2", json!({ "subject": "Lunch on Friday", "body": "Pizza or sushi? The report can wait." })),
        ("d3", json!({ "subject": "Straße und Brücke", "body": "Die Brücke über die Straße wird gesperrt." })),
        ("d4", json!({ "subject": "東京の会議", "body": "会議は明日です。Report attached." })),
        ("d5", json!({ "subject": "C++ build fails", "body": "The build of c++ module fails on ARM." })),
        ("d6", json!({ "subject": "RE: Quarterly report", "body": "Approved. MÜLLER" })),
        ("d7", json!({ "title": "Only a title field", "body": "nothing about reports here" })),
    ]
}
/// Without an index.
fn matches(fields: &BTreeMap<String, String>, s: &TextSearch) -> bool {
    let all: Vec<Vec<String>> =
        fields.iter().filter(|(k, _)| s.fields.as_ref().is_none_or(|f| f.contains(k))).map(|(_, t)| phrases(t).concat()).collect();
    let is_there = |p: &Vec<String>| {
        let ends = |a: &String, b: &String| if s.prefix { a.starts_with(b.as_str()) } else { a == b };
        let (last, first) = p.split_last().unwrap();
        all.iter().any(|t| t.windows(p.len()).any(|w| w[..first.len()] == *first && ends(&w[first.len()], last)))
    };
    let wanted = phrases(&s.query);
    !wanted.is_empty() && if s.any { wanted.iter().any(is_there) } else { wanted.iter().all(is_there) }
}
// ts: FulltextTable › matches the same documents as the in-memory engine
#[test]
fn finds_what_matches() {
    let mut i = Index::new(None).unwrap();
    let mut all: BTreeMap<&str, BTreeMap<String, String>> = BTreeMap::new();
    let saturday = ("d2", json!({ "subject": "Lunch on Saturday", "body": "Pizza. The report can wait." }));
    for (id, v) in docs().into_iter().chain([saturday]) {
        let t = texts(v);
        i.put(id, &t).unwrap();
        all.insert(id, t);
    }
    all.remove("d7");
    i.remove("d7").unwrap();
    assert_eq!(i.len().unwrap(), 6);
    let q = TextSearch::of;
    let searches = [
        q("report"),
        q("report").whole_words(),
        q("quarterly report"),
        q("quarterly report").any(),
        q("rep"),
        q("müller"),
        q("MÜLLER"),
        q("mueller"),
        q("brücke straße"),
        q("会議"),
        q("report").fields(&["subject"]),
        q("report").fields(&["body"]),
        q("report").fields(&["title", "unknown"]),
        q("report").fields(&["unknown"]),
        q("build arm"),
        q("pizza report").fields(&["body"]),
        q("   "),
        q("title"),
    ];
    let mut hits = vec![];
    for s in searches {
        let expected: Vec<&str> = all.iter().filter(|(_, f)| matches(f, &s)).map(|(id, _)| *id).collect();
        assert_eq!(found(&i, s.clone()), expected, "{s:?}");
        hits.push(expected.len());
    }
    assert_eq!(hits, [4, 4, 2, 4, 4, 2, 2, 0, 1, 1, 2, 2, 0, 0, 1, 1, 0, 0]);
    let limited = i.search(&"report".into(), Some(2)).unwrap();
    assert!(limited.len() == 2 && limited[0].score >= limited[1].score);
    // In all fields together, not only within one.
    assert_eq!(found(&i, "lunch pizza"), ["d2"]);
}

// ts: DocumentFullTextIndex › serializes and restores the full engine state
// ts: FulltextTable › restores the field ids and keeps searching by field after a restart
#[cfg(not(target_family = "wasm"))]
#[test]
fn comes_back() {
    let dir = std::env::temp_dir().join(format!("mdbrs-text-{}", crate::ids::uuid_v4()));
    let (path, key) = (dir.join("index"), crate::sqlite::Key::new([1; 32]));
    let mut i = Index::open(&path, &key).unwrap();
    i.write(|i| {
        i.state.fingerprint = "x".into();
        docs().into_iter().try_for_each(|(id, v)| i.put(id, &texts(v)))
    })
    .unwrap();
    // What fails leaves nothing.
    let failed: anyhow::Result<()> = i.write(|i| {
        i.put("d9", &texts(json!({ "other": "nowhere" })))?;
        i.state.fingerprint = "y".into();
        anyhow::bail!("no")
    });
    assert!(failed.is_err() && found(&i, "nowhere").is_empty() && !i.fields().contains(&"other".into()));
    drop(i);
    let mut i = Index::open(&path, &key).unwrap();
    assert_eq!((i.len().unwrap(), i.state.fingerprint.as_str()), (7, "x"));
    assert_eq!(found(&i, TextSearch::of("report").fields(&["title"])), Vec::<String>::new());
    assert_eq!(found(&i, TextSearch::of("title").fields(&["body"])), Vec::<String>::new());
    assert_eq!(found(&i, TextSearch::of("field").fields(&["title"])), ["d7"]);
    i.put("d8", &texts(json!({ "summary": "fresh field" }))).unwrap();
    i.put("d1", &texts(json!({ "summary": "stale" }))).unwrap();
    assert_eq!(i.fields(), ["body", "subject", "summary", "title"]);
    assert_eq!(found(&i, TextSearch::of("fresh").fields(&["summary"])), ["d8"]);
    assert_eq!(found(&i, TextSearch::of("fresh").fields(&["body"])), Vec::<String>::new());
    assert_eq!(found(&i, "revenue"), Vec::<String>::new());

    // Whoever comes second has a copy. It goes its own way.
    let mut second = Index::open(&path, &key).unwrap();
    second.write(|i| i.put("d9", &texts(json!({ "title": "elsewhere" })))).unwrap();
    assert_eq!((found(&second, "pizza"), found(&second, "elsewhere")), (vec!["d2".to_string()], vec!["d9".to_string()]));
    assert_eq!(found(&i, "elsewhere"), Vec::<String>::new());

    let has = |i: &mut Index, word: &str| {
        let mut copy = i.copy(i.state.clone(), Some(&dir)).unwrap();
        copy.contains(word)
    };
    assert!(has(&mut i, "pizza"));
    i.write(|i| i.remove("d2").and_then(|_| i.clean())).unwrap();
    assert!(!has(&mut i, "pizza") && has(&mut i, "gesperrt"));
    i.settle().unwrap();
    drop((i, second));
    let files: Vec<String> = std::fs::read_dir(&dir).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
    assert!(files.iter().all(|f| f.starts_with("index")), "{files:?}");
    std::fs::write(&path, b"no database").unwrap();
    assert_eq!(Index::open(&path, &key).unwrap().len().unwrap(), 0, "it is built again");
    std::fs::remove_dir_all(&dir).unwrap();
}

// ts: FulltextHtml › keeps the text and separates blocks, not inline elements
// ts: FulltextHtml › drops scripts, styles, titles and comments
// ts: FulltextHtml › decodes character references
// ts: FulltextHtml › removes characters nobody sees inside words
// ts: FulltextHtml › handles > in attribute values, stray < and unfinished tags
// ts: FulltextHtml › leaves out hidden elements with everything in them
// ts: FulltextHtml › keeps text that only Outlook hides
// ts: FulltextHtml › keeps its position after letters that grow in lower case
// ts: FulltextHtml › does not take look-alikes for hidden
// ts: FulltextHtml › indexes what follows a hidden element without an end tag
#[test]
fn text_of_html() {
    let page = "<html><head><title>Titel</title><style>.a{color:red}</style></head><body><!-- Notiz -->\
                <!--[if mso]><p>Outlook</p><![endif]--><script>var x = '<p>nein</p>';</script><p>Hallo</p></body></html>";
    let outlook = "<!--[if mso]><v:rect>Outlook</v:rect><![endif]--><a style=\"mso-hide:all\">Bestellung ansehen</a>";
    for (html, text) in [
        ("<div>Unser An<b>gebot</b></div><div>vom Montag</div>", "Unser Angebot vom Montag"),
        ("<table><tr><td>Preis</td><td>120</td></tr></table>", "Preis 120"),
        ("eins<br>zwei<br/>drei", "eins zwei drei"),
        (page, "Hallo"),
        ("<p>Gr&uuml;&szlig;e &amp; K&#252;sse &#x20AC;&nbsp;5 &unknown; AT&T</p>", "Grüße & Küsse € 5 &unknown; AT&T"),
        ("<p>&lt;script&gt;alert&lt;/script&gt;</p>", "<script>alert</script>"),
        ("&yuml;&yacute;&thorn;&nbsp;&divide;&times;&frac12;&#0;&#xD800;&#x110000;.", "ÿýþ ÷×½ ."),
        ("<p>Rech&shy;nung An\u{200B}gebot</p>", "Rechnung Angebot"),
        ("<a title=\"a > b\" href=x>Link</a> 3 < 4", "Link 3 < 4"),
        ("<p>Don't</p> it's <b>ok</b>", "Don't it's ok"),
        ("<p>Text</p><a href='", "Text"),
        ("<p>Text</p><!-- offen", "Text"),
        ("<div style=\"display:none\">weg <div>auch</div> weg</div><p>da</p>", "da"),
        ("<p hidden>weg</p><p style=\"visibility:hidden\">weg</p><p style=\"opacity:0\">weg</p>da", "da"),
        (outlook, "Bestellung ansehen"),
        ("<div>İİİ İstanbul</div><STYLE>.x{color:red}</STYLE><p>Fat<b>ura</b></p>", "İİİ İstanbul Fatura"),
        ("<div style=\"overflow:hidden\">da</div>", "da"),
        ("<p class=\"hidden\" title=\"so hidden here\">da</p>", "da"),
        ("<p style=\"opacity:0.9\">da</p><input type=\"hidden\" value=\"x\"><p>auch</p>", "da auch"),
        ("<td style=\"display:none\">x<p>Hallo</p>", "x Hallo"),
    ] {
        assert_eq!(html_to_text(html), text, "{html}");
    }
}
#[test]
fn whatever_html_it_is() {
    // Cut anywhere, also within what is no ASCII.
    let html = "<p style='display:none;é=\"ü\"' hidden=é>ä&#xE4;&auml</p><é><a ü=\"é\" =x / >ß</a ü><!--é--><!é><style é>ö</style é><";
    for (from, _) in html.char_indices() {
        for (to, _) in html.char_indices().filter(|(to, _)| *to >= from) {
            html_to_text(&html[from..to]);
        }
    }
}
// ts: FulltextHtml › stays fast on hostile input
#[test]
fn hostile_html() {
    let start = Instant::now();
    html_to_text(&"<p style=\"display:none\">".repeat(40_000));
    html_to_text(&(0..40_000).map(|i| format!("<x{i} hidden>")).collect::<String>());
    html_to_text(&"<".repeat(400_000));
    html_to_text(&"<style>".repeat(40_000));
    html_to_text(&"<!--".repeat(40_000));
    html_to_text(&"&".repeat(400_000));
    assert!(start.elapsed() < Duration::from_secs(5));
}
// ts: FulltextHtml › tells HTML from plain text
#[test]
fn html_or_not() {
    assert!(!looks_like_html("Von: Ada <ada@example.com>, a < b"));
    assert!(looks_like_html("Hallo<br>Welt") && looks_like_html("<!DOCTYPE html>") && looks_like_html("<p"));
}

// ts: FulltextHtml › indexes the first alternative with text, HTML without markup
// ts: FulltextHtml › strips HTML before the size cap
#[test]
fn html_fields() {
    let c = TextConfig::on().including(&["subject", "htmlBody|textBody"]).html(&["htmlBody", "textBody"]);
    let mail = json!({ "subject": "A < B", "htmlBody": "<p>Hallo</p>", "textBody": "Plain" });
    assert_eq!(fields(mail, &c), json!({ "subject": "A < B", "htmlBody|textBody": "Hallo" }));
    let mail = json!({ "htmlBody": "<img src=x>", "textBody": "Von Ada <ada@example.com>" });
    assert_eq!(fields(mail, &c), json!({ "htmlBody|textBody": "Von Ada <ada@example.com>" }));
    let small = TextConfig { max_field_bytes: 5, ..TextConfig::on().html(&["body"]) };
    let long = format!("<div class=\"{}\">Hallo Welt</div>", "x".repeat(100));
    assert_eq!(fields(json!({ "body": long }), &small), json!({ "body": "Hallo" }));
}

/// Compared with looking at every single one, also after many were removed and replaced.
// ts: VectorSearch › finds nearly all that an exact comparison finds among many vectors
#[test]
fn nearest_vectors() {
    let mut n = 88172645463325252u64;
    let mut number = move || {
        n ^= n << 13;
        n ^= n >> 7;
        n ^= n << 17;
        (n >> 40) as f32 / (1u64 << 23) as f32 - 1.0
    };
    // Some topics, and vectors around them. The size is no multiple of anything.
    let topics: Vec<Vec<f32>> = (0..40).map(|_| (0..75).map(|_| number()).collect()).collect();
    let mut made = 0;
    let mut one = || -> Vec<f32> {
        made += 1;
        let v: Vec<f32> = topics[made % topics.len()].iter().map(|x| x + number()).collect();
        let length = v.iter().map(|x| x * x).sum::<f32>().sqrt();
        v.into_iter().map(|x| x / length).collect()
    };
    let mut index = Index::new(None).unwrap();
    let mut all: BTreeMap<String, Vec<f32>> = BTreeMap::new();
    for i in 0..6000 {
        // The later ones are again those of before.
        let (id, v) = (format!("d{}", i % 4000), one());
        index
            .write(|index| {
                index.put(&id, &BTreeMap::new())?;
                index.put_vectors(&id, &[("a".into(), v.clone()), ("b".into(), vec![1.0, 0.0])])
            })
            .unwrap();
        all.insert(id, v);
    }
    for i in (0..4000).step_by(3) {
        assert!(index.write(|index| index.remove(&format!("d{i}"))).unwrap());
        all.remove(&format!("d{i}"));
    }
    let count = |index: &Index, sql: &str| index.db.query_row(sql, [], |r| r.get::<_, i64>(0)).unwrap();
    assert_eq!(count(&index, "SELECT count(*) FROM vector"), 2 * all.len() as i64);
    assert_eq!(count(&index, "SELECT sum(256 - free) FROM page"), 2 * all.len() as i64);
    let evens = |id: &str| id.ends_with(['0', '2', '4', '6', '8']);
    let some = Scores::collect(|add| {
        all.keys().filter(|id| evens(id)).for_each(|id| add(id, 0.0));
        Ok(())
    });
    let some = some.unwrap();
    let mut right = 0;
    for turn in 0..40 {
        let v = one();
        let among = (turn % 2 == 1).then_some(&*some);
        let found = index.nearest(&Near::to("a", &v).limit(10), among).unwrap();
        let dot = |o: &Vec<f32>| -> f32 { v.iter().zip(o).map(|(a, b)| a * b).sum() };
        let mut best: Vec<(f32, &String)> = all.iter().filter(|(id, _)| among.is_none() || evens(id)).map(|(id, o)| (dot(o), id)).collect();
        best.sort_by(|a, b| b.0.total_cmp(&a.0));
        right += best[..10].iter().filter(|(_, id)| found.get(id).is_some()).count();
        let ids = found.ids().unwrap();
        assert!(ids.len() == 10 && (among.is_none() || ids.iter().all(|id| evens(id))));
        assert!((found.get(&ids[0]).unwrap() - f64::from(best[0].0)).abs() < 0.02);
    }
    assert!(right >= 390, "{right} of 400");
    let nothing = |field: &str, v: &[f32]| index.nearest(&Near::to(field, v), None).unwrap().ids().unwrap().is_empty();
    assert!(nothing("a", &[1.0; 74]) && nothing("a", &[0.0; 75]) && nothing("a", &[f32::NAN; 75]) && nothing("c", &[1.0; 75]));
    index.write(|index| index.reset(String::new())).unwrap();
    assert_eq!(count(&index, "SELECT (SELECT count(*) FROM bits) + (SELECT count(*) FROM page) + (SELECT count(*) FROM vector)"), 0);
}
