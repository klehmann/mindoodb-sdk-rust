//! The same paths as in the tests of the other packages, `bindings/android/…/TenantTest.kt`.
use mindoodb::*;
use serde::{Deserialize, Serialize};
use std::io::{Read, Seek, SeekFrom};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::sleep;
use std::time::{Duration, Instant};

/// Is gone at the end.
struct Dir(PathBuf);
impl Dir {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("mindoodb-sdk-{}-{n}-{}", std::process::id(), Timestamp::now().0));
        std::fs::create_dir(&dir).unwrap();
        Self(dir)
    }
    fn at(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}
impl Drop for Dir {
    fn drop(&mut self) {
        _ = std::fs::remove_dir_all(&self.0);
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct Person {
    name: String,
    country: String,
    age: i64,
}
fn person(name: &str, country: &str, age: i64) -> Person {
    Person { name: name.into(), country: country.into(), age }
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
enum State {
    #[default]
    Planned,
    Seen,
}
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
struct Film {
    title: String,
    state: Atomic<State>,
    code: Option<Atomic>,
    likes: Counter,
    released: Timestamp,
    cover: Option<Bytes>,
}

fn label(r: &ViewRow) -> String {
    let v = if r.is_category { &r.value } else { &r.values["name"] };
    v.as_str().unwrap().into()
}
fn labels(rows: &[ViewRow]) -> Vec<String> {
    rows.iter().map(label).collect()
}
fn title(fields: &Object) -> &str {
    fields["title"].as_str().unwrap()
}
fn titles(db: &Database) -> Vec<String> {
    db.query::<Object>(Query::new().sort(Sort::ascending("title"))).unwrap().iter().map(|d| title(&d.fields).into()).collect()
}

#[test]
fn everything_on_one_device() -> Result<()> {
    let dir = Dir::new();
    let team = Tenant::create(dir.at("t"), "Our team", "anna/team", "secret")?;
    assert!(Tenant::exists(dir.at("t")) && team.id().len() == 24 && team.is_admin() && team.server().is_none());
    assert_eq!(team.label()?, "Our team");
    assert!(Tenant::create(dir.at("x"), "x", "cn=anna", "secret").is_err());
    let people = team.database("people");
    let ada = people.create(&person("Ada", "Spain", 36))?;
    people.create(&person("Ben", "Spain", 40))?;
    people.create(&person("Cleo", "France", 39))?;
    assert_eq!(people.document(&ada)?, Some(person("Ada", "Spain", 36)));
    assert_eq!(people.document::<Person>("nobody")?, None);
    let by_name = Query::new().sort(Sort::ascending("name")).with("fields", json!(["name", "country", "age"]));
    let names = |rows: Vec<Doc<Person>>| rows.into_iter().map(|d| d.fields.name).collect::<Vec<_>>();
    assert_eq!(names(people.query(&by_name)?), ["Ada", "Ben", "Cleo"]);
    assert!(people.query::<Person>(Query::new().with("filter", json!({ "no": "expression" }))).is_err());

    // A list on the screen.
    let mut list = people.observe::<Person>(&by_name)?;
    assert_eq!(names(list.next().unwrap()?), ["Ada", "Ben", "Cleo"]);
    assert!(list.next_within(Duration::from_millis(20)).is_none());
    let told = Arc::new(AtomicUsize::new(0));
    let count = told.clone();
    let subscription = people.on_change(move || _ = count.fetch_add(1, Ordering::SeqCst))?;
    let writer = std::thread::spawn({
        let (people, ada) = (people.clone(), ada.clone());
        move || people.update(&ada, &json!({ "name": "Zoe" }))
    });
    assert_eq!(names(list.next_within(Duration::from_secs(10)).unwrap()?), ["Ben", "Cleo", "Zoe"]);
    writer.join().unwrap()?;
    assert_eq!(told.load(Ordering::SeqCst), 1);
    drop(subscription);

    let design = json!({ "columns": [
        { "name": "country", "isCategory": true, "sorting": "ascending" },
        { "name": "name", "sorting": "ascending" },
        { "name": "age", "totalMode": "sum" },
    ] });
    let closed = people.view(&design, &ViewPage::default())?;
    assert_eq!(labels(&closed.rows), ["France", "Spain"]);
    assert_eq!(closed.rows[1].totals["age"], 76.0);
    let open = people.view(&design, &ViewPage { toggled: [closed.rows[1].entry()].into(), ..Default::default() })?;
    assert_eq!(open.rows.iter().map(|r| r.place.as_str()).collect::<Vec<_>>(), ["1", "2", "2.1", "2.2"]);
    assert!(open.rows[1].is_open && open.next.is_none());
    let rows = |page: ViewPage| people.view(&design, &page).map(|v| labels(&v.rows));
    assert_eq!(rows(ViewPage { open_levels: 1, count: 2, ..Default::default() })?, ["France", "Cleo"]);
    assert_eq!(rows(ViewPage { key: Some("spain".into()), ..Default::default() })?, ["Spain"]);
    assert_eq!(rows(ViewPage { category: Some("Spain".into()), starts_with: Some("b".into()), ..Default::default() })?, ["Ben"]);
    assert_eq!(rows(ViewPage { from: Some("G".into()), to: Some("T".into()), ..Default::default() })?, ["Spain"]);
    assert_eq!(rows(ViewPage { ids: Some(vec![ada.clone()]), all_open: true, ..Default::default() })?, ["Spain", "Zoe"]);

    // Step by step.
    let nav = people.navigate(&design, &Navigate::default())?;
    let at = |r: Result<Option<ViewRow>>| r.unwrap().as_ref().map(label).unwrap_or_default();
    assert_eq!([at(nav.next()), at(nav.next()), at(nav.next()), at(nav.current())], ["France", "Spain", "", "Spain"]);
    assert_eq!(
        [at(nav.last_child()), at(nav.previous_sibling()), at(nav.parent()), at(nav.previous_sibling())],
        ["Zoe", "Ben", "Spain", "France"]
    );
    nav.expand_all()?;
    assert_eq!(labels(&nav.rows_backwards().collect::<Result<Vec<_>>>()?), ["Zoe", "Ben", "Spain", "Cleo", "France"]);
    let spain = nav.category(&["Spain"])?.unwrap();
    assert_eq!(labels(&nav.children(Some(&spain))?), ["Ben", "Zoe"]);
    assert_eq!(labels(&nav.categories(None, &Children::Between(Some("G".into()), None))?), ["Spain"]);
    assert_eq!(labels(&nav.categories(None, &Children::Key("france".into()))?), ["France"]);
    let ben = nav.documents(Some(&spain), &Children::Starting("b".into()))?.remove(0);
    assert_eq!((ben.path.clone(), ben.siblings, ben.is_selected), (vec!["Spain".into()], 2, Some(false)));
    nav.select_with_categories(&[ben.entry()])?;
    let selected = nav.selection()?;
    assert_eq!(selected, RowMarks { all: false, others: [ben.entry(), spain.entry()].into() });
    assert!(selected.has(&ben.entry()));
    assert_eq!(labels(&nav.selected_rows().collect::<Result<Vec<_>>>()?), ["Spain", "Ben"]);
    nav.set_expansion(&nav.expansion()?)?;
    assert_eq!(at(nav.go_to(&ben.place)), "Ben");
    let abe = people.create(&person("Abe", "Spain", 5))?;
    assert_eq!(nav.update()?, ViewUpdate { added: 1, removed: 0 });
    assert_eq!(nav.current()?.unwrap().place, "2.2");
    assert_eq!(nav.document_ids("people")?.len(), 4);
    assert_eq!(nav.sorted(&[ben.entry(), EntryId::new("people", &abe)])?.iter().map(|e| &e.id).collect::<Vec<_>>(), [&abe, &ben.id]);
    assert_eq!(nav.rows_of(&ben.entry())?[0].place, "2.2");
    assert_eq!((nav.root()?.totals["age"], nav.origins()?), (120.0, vec!["people".into()]));
    let list = people.merge(&design, &[vec!["Spain".into()], vec!["France".into()]], None)?;
    let top = list.page(None, 3)?;
    assert_eq!(labels(&top.rows), ["Abe", "Ben", "Cleo"]);
    assert_eq!(labels(&list.page(top.next.as_deref(), 50)?.rows), ["Zoe"]);
    assert_eq!((list.count()?, list.count_at_most()?, list.categories()?.len()), (4, 4, 2));
    assert_eq!(at(list.go_to_cursor(top.rows[1].cursor.as_ref().unwrap())), "Ben");
    people.delete(&abe)?;

    team.database("guests").create(&person("Gil", "Spain", 1))?;
    let with = |sources: Value| {
        let mut d = design.clone();
        d["sources"] = sources;
        d
    };
    let origins = |rows: &[ViewRow]| rows.iter().map(|r| r.origin.clone()).collect::<Vec<_>>();
    let both = with(json!([{ "db": "people" }, { "db": "guests" }]));
    let page = people.view(&both, &ViewPage { category: Some("Spain".into()), ..Default::default() })?;
    assert_eq!(origins(&page.rows), ["people", "guests", "people"]);

    // Also from another tenant.
    let south = Tenant::create(dir.at("south"), "South", "anna/south", "secret")?;
    south.database("people").create(&person("Sam", "Spain", 4))?;
    let across = with(json!([{ "db": "people" }, { "db": "people", "tenant": south.id(), "origin": "south" }]));
    let sum = people.view(&across, &ViewPage { key: Some("Spain".into()), all_open: true, ..Default::default() })?.rows;
    assert_eq!((sum[0].totals["age"], origins(&sum[1..])), (80.0, vec!["people".into(), "south".into(), "people".into()]));

    // The same for a view.
    let mut page = people.observe_view(&design, ViewPage::default())?;
    assert_eq!(page.next().unwrap()?.rows.len(), 2);
    let dora = people.create(&person("Dora", "Peru", 1))?;
    assert_eq!(page.next().unwrap()?.rows.len(), 3);
    people.delete(&dora)?;

    people.enable_search(&["name"])?;
    assert_eq!(people.search("zo", 50)?.iter().map(|h| &h.id).collect::<Vec<_>>(), [&ada]);
    let changes = people.history(&ada, 0, 50)?.changes;
    let first = &changes[changes.len() - 2];
    assert_eq!(first.by, "cn=anna/o=team");
    assert_eq!(people.document_after::<Person>(&ada, &first.id)?.unwrap().name, "Ada");
    people.restore(&ada, &first.id)?;
    assert_eq!(people.document::<Person>(&ada)?.unwrap().name, "Ada");

    std::fs::write(dir.at("a.txt"), "hello")?;
    let file = people.add_file_from(&ada, dir.at("a.txt"), "text/plain")?;
    let files = people.files(&ada)?;
    assert_eq!((files[0].file_name.as_str(), files[0].size, &files[0].id), ("a.txt", 5, &file));
    assert_eq!(people.read_file_range(&ada, &file, 1..3)?, b"el");
    people.save_file(&ada, &file, dir.at("copy"))?;
    assert_eq!(std::fs::read(dir.at("copy"))?, b"hello");
    people.remove_file(&ada, &file)?;
    assert!(people.files(&ada)?.is_empty());

    let sums = people.aggregate(&json!({ "groupBy": ["country"], "totals": { "age": { "op": "sum", "field": "age" } } }))?;
    assert_eq!(sums["groups"].as_array().unwrap().len(), 2);
    team.pause()
}

#[test]
fn another_password_and_storage() -> Result<()> {
    let dir = Dir::new();
    let at = dir.at("t");
    Tenant::choose_storage(&at, Storage::Files)?;
    let team = Tenant::create(&at, "Our team", "anna/team", "old")?;
    let id = team.database("notes").create(&json!({ "title": "Milk" }))?;
    assert_eq!(team.change_password("wrong", "new").unwrap_err().kind(), ErrorKind::WrongPassword);
    team.change_password("old", "new")?;
    drop(team);
    assert_eq!(Tenant::open(&at, "old").err().unwrap().kind(), ErrorKind::WrongPassword);
    assert_eq!(title(&Tenant::open(&at, "new")?.database("notes").document::<Object>(&id)?.unwrap()), "Milk");
    assert!(Tenant::ask_to_join(dir.at("u"), "nonsense", "x", "y", "z").is_err());
    Ok(())
}

/// Each comes from where it happens, not from a list.
#[test]
fn kinds_of_errors() -> Result<()> {
    let dir = Dir::new();
    let at = dir.at("t");
    let team = Tenant::create(&at, "Our team", "anna/team", "secret")?;
    let notes = team.database("notes");
    let kind = |r: Result<()>| r.unwrap_err().kind();
    assert_eq!(kind(team.sync(&[]).map(drop)), ErrorKind::NoServer);
    // Nobody listens there.
    let port = std::net::TcpListener::bind("127.0.0.1:0")?.local_addr()?.port();
    assert_eq!(kind(team.publish(&format!("http://127.0.0.1:{port}"), None)), ErrorKind::Network);
    assert_eq!(kind(notes.aggregate(&json!({ "totals": { "n": { "op": "nonsense" } } })).map(drop)), ErrorKind::Invalid);

    let id = notes.create(&json!({ "title": "Milk" }))?;
    notes.delete(&id)?;
    let change = |id: &str| notes.update(id, &json!({ "title": "Tea" })).map(drop);
    assert_eq!((kind(change(&id)), kind(change("nothing"))), (ErrorKind::Deleted, ErrorKind::NotFound));
    drop((notes, team));

    // The password is right, but the bag with the keys is not.
    std::fs::write(at.join("keys.bag"), [7; 100])?;
    assert_ne!(Tenant::open(&at, "secret").err().unwrap().kind(), ErrorKind::WrongPassword);
    assert_eq!(Tenant::open(&at, "wrong").err().unwrap().kind(), ErrorKind::WrongPassword);
    Ok(())
}

#[test]
fn files_in_pieces() -> Result<()> {
    let dir = Dir::new();
    let films = Tenant::create(dir.at("t"), "Films", "Anna Smith/Acme", "secret")?.database("films");
    let film = films.create(&json!({ "title": "Sea" }))?;
    let all: Vec<u8> = (0..900_000u32).map(|n| (n * 7 / 5) as u8).collect();
    let id = films.add_file_stream(&film, "sea.mp4", "video/mp4", &all[..700_000])?;
    films.append_to_file(&film, &id, &all[700_000..])?;
    struct Broken(usize);
    impl Read for Broken {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.0 += 1;
            if self.0 > 9 {
                Err(std::io::Error::other("no camera"))
            } else {
                Ok(buf.len())
            }
        }
    }
    let error = films.add_file_stream(&film, "half.mp4", "video/mp4", Broken(0)).unwrap_err();
    assert!(error.to_string().contains("no camera"), "{error}");
    let writer = films.write_file(&film, "pieces.mp4", "video/mp4")?;
    writer.write(all[..10].into())?;
    writer.cancel();
    drop(films.write_file(&film, "nothing.mp4", "video/mp4")?);
    assert_eq!(films.files(&film)?.iter().map(|f| f.file_name.as_str()).collect::<Vec<_>>(), ["sea.mp4"]);
    let writer = films.write_file(&film, "pieces.mp4", "video/mp4")?;
    for piece in all.chunks(100_000) {
        writer.write(piece.into())?;
    }
    let pieces = writer.finish()?;
    assert!(films.read_file(&film, &pieces)? == all);

    let mut file = films.open_file(&film, &id)?;
    assert_eq!(file.size(), 900_000);
    assert_eq!(file.read_at(262_100, 100)?, all[262_100..262_200]);
    assert_eq!((file.read_at(899_990, 100)?.len(), file.read_at(900_000, 1)?.len()), (10, 0));
    file.seek(SeekFrom::End(-800_000))?;
    let mut rest = vec![];
    file.read_to_end(&mut rest)?;
    assert!(rest == all[100_000..]);
    assert!(file.seek(SeekFrom::Current(-900_001)).is_err());
    Ok(())
}

#[test]
fn kinds_of_values() -> Result<()> {
    let dir = Dir::new();
    let films = Tenant::create(dir.at("t"), "Films", "Anna Smith/Acme", "secret")?.database("films");
    let day = Timestamp(1_800_000_000_123);
    let sea = Film { title: "Sea".into(), likes: Counter(2), released: day, cover: Some(Bytes(vec![1, 255])), ..Default::default() };
    let id = films.create(&sea)?;
    assert_eq!(films.document::<Film>(&id)?, Some(sea));
    let bare = films.create(&json!({ "title": "Sky", "released": day, "state": Atomic(State::Seen), "code": Atomic("x") }))?;
    films.update(&bare, &json!({ "likes": Counter(4) }))?;
    let sky =
        Film { title: "Sky".into(), state: State::Seen.into(), code: Some("x".into()), likes: Counter(4), released: day, cover: None };
    assert_eq!(films.document::<Film>(&bare)?, Some(sky));

    let found = |q: Query| films.query::<Film>(q).map(|r| r.into_iter().map(|d| d.fields.title).collect::<Vec<_>>());
    let both = field("likes").gt(1) & field("released").eq(day);
    assert_eq!(found(Query::from(both.clone()).sort(Sort::descending("likes")).limit(5))?, ["Sky", "Sea"]);
    assert_eq!(found((both & !field("title").contains("SE")).into())?, ["Sky"]);
    assert_eq!(found(field("state").is_one_of([Atomic(State::Planned)]).into())?, ["Sea"]);
    assert_eq!(found((field("likes").gte(4) | field("title").starts_with("se")).into())?.len(), 2);
    let seen = films.text(&id, "title")?.unwrap();
    films.edit(&id, |film| {
        film.set(json!(["cast", "lead"]), "Eva").set("released", Timestamp(0)).add("likes", 3);
        film.append("tags", ["blue", "green"]).insert("tags", 0, ["red"]).remove_items("tags", 1, 1);
        film.write("title", "The Sea").remove("cover");
        film.write_spans("review", &[Span::text("A "), Span::text("great").mark("bold", true), Span::text(" film")]);
    })?;
    films.edit_since(&id, &seen, |film| _ = film.write("title", "Sea and Sky"))?;
    films.edit(&id, |film| _ = film.replace_text("review", 0, 1, "One").format("review", 0, 3, json!({ "em": true })))?;
    let mut now = films.document::<Object>(&id)?.unwrap();
    now.retain(|name, _| !name.starts_with('_') && name != "state" && name != "code");
    let expected = json!({ "title": "The Sea and Sky", "likes": 5, "tags": ["red", "green"], "cast": { "lead": "Eva" },
        "released": "1970-01-01T00:00:00.000Z", "review": "One great film" });
    assert_eq!(Value::Object(now), expected);
    let review = films.text(&id, "review")?.unwrap();
    assert_eq!(review.text, "One great film");
    let spans = [Span::text("One").mark("em", true), Span::text(" "), Span::text("great").mark("bold", true), Span::text(" film")];
    assert_eq!(review.spans, spans);
    assert_eq!(films.text("nobody", "title")?, None);

    // Nothing is written if a value cannot be.
    struct Broken;
    impl Serialize for Broken {
        fn serialize<S: serde::Serializer>(&self, _: S) -> std::result::Result<S::Ok, S::Error> {
            Err(serde::ser::Error::custom("broken"))
        }
    }
    assert!(films.edit(&id, |film| _ = film.set("title", "No").set("x", Broken)).is_err());
    assert_eq!(films.document::<Film>(&id)?.unwrap().title, "The Sea and Sky");
    Ok(())
}

#[test]
fn values_outside_of_a_database() {
    let date = Timestamp::parse("2026-01-31T00:00:00.000Z").unwrap();
    assert_eq!(date.to_string(), "2026-01-31T00:00:00.000Z");
    assert_eq!(Timestamp::parse("tomorrow"), None);
    for t in [date, Timestamp(-5), Timestamp(0)] {
        assert_eq!(Timestamp::from(std::time::SystemTime::from(t)), t);
    }
    // What is written can be read again, without a database in between.
    let film = Film { title: "Sea".into(), likes: Counter(7), released: date, cover: Some(Bytes(vec![0, 9])), ..Default::default() };
    let json = serde_json::to_string(&film).unwrap();
    assert_eq!(serde_json::from_str::<Film>(&json).unwrap(), film);
    let v = Vector(vec![1.5, -0.25]);
    assert_eq!(serde_json::from_value::<Vector>(json!(v)).unwrap(), v);
    assert!(serde_json::from_value::<Counter>(json!(1.5)).is_err());
    assert!(serde_json::from_value::<Vector>(json!([1, 2, 3])).is_err());
}

#[test]
fn databases_on_this_device() -> Result<()> {
    let dir = Dir::new();
    let team = Tenant::create(dir.at("t"), "Our team", "anna/team", "secret")?;
    let here = || team.databases().unwrap().into_iter().map(|d| (d.name, d.unsent)).collect::<Vec<_>>();
    for db in ["notes", "films"] {
        team.database(db).create(&json!({ "title": db }))?;
    }
    assert_eq!(here(), [("films".into(), 1), ("notes".into(), 1)]);
    let refused = team.delete_database("notes", false).unwrap_err();
    assert!(refused.is_only_here() && !refused.is_wiped());
    team.delete_database("notes", true)?;
    assert_eq!(here(), [("films".into(), 1)]);
    assert!(team.delete_from_device(false).unwrap_err().is_only_here());
    team.delete_from_device(true)?;
    assert!(!Tenant::exists(dir.at("t")));
    Ok(())
}

#[test]
fn drafts() -> Result<()> {
    let dir = Dir::new();
    let team = Tenant::create(dir.at("t"), "Our team", "anna/team", "secret")?;
    let films = team.database("films");
    let alien = films.create(&json!({ "title": "Alien", "year": 1979 }))?;
    let cats = films.create(&json!({ "title": "Cats" }))?;
    let draft = team.create_draft(Some("Clean up"))?;
    assert_eq!(draft.label(), Some("Clean up"));
    let changed = draft.database("films");
    changed.update(&alien, &json!({ "title": "Aliens" }))?;
    changed.delete(&cats)?;
    changed.create(&json!({ "title": "Dune" }))?;
    assert_eq!(titles(&changed), ["Aliens", "Dune"]);
    assert_eq!(titles(&films), ["Alien", "Cats"]);
    let before = films.changed_documents::<Object>(None, 1)?;
    assert!(before.docs.len() == 1 && before.more);
    let rest = films.changed_documents::<Object>(Some(&before.next), 200)?;
    assert_eq!((rest.docs.len(), &rest.docs[0].id, title(rest.docs[0].fields.as_ref().unwrap())), (1, &cats, "Cats"));
    let all = draft.changes(None)?.remove(0);
    assert_eq!((all.name.as_str(), all.created, all.changed, all.deleted), ("films", 1, 1, 1));
    assert_eq!(all.docs[0], DraftDocument { id: alien.clone(), kind: DraftKind::Changed });
    let field = draft.difference("films", &alien)?.fields.remove(0);
    assert_eq!(field, DraftField { field: "title".into(), before: Some("Alien".into()), after: Some("Aliens".into()) });
    assert!(!draft.commit(Some("films"), Some(&[&alien]))?);
    draft.discard(Some("films"), Some(&[&cats]))?;
    assert_eq!(team.drafts()?.iter().map(Draft::id).collect::<Vec<_>>(), [draft.id()]);
    draft.commit(None, None)?;
    assert_eq!(titles(&films), ["Aliens", "Cats", "Dune"]);
    assert!(team.drafts()?.is_empty());
    assert_eq!(films.changed_documents::<Object>(Some(&rest.next), 200)?.docs.len(), 2);
    assert!(changed.query::<Object>(()).is_err());
    Ok(())
}

#[test]
fn more_with_documents() -> Result<()> {
    let dir = Dir::new();
    let team = Tenant::create(dir.at("t"), "Our team", "anna/team", "secret")?;
    let (notes, others, again) = (team.database("notes"), team.database("others"), team.database("again"));
    let mine = notes.create_for(&[], &json!({ "title": "Mine" }))?;
    assert_eq!(notes.readers(&mine)?.unwrap().iter().map(|r| r.is_device).collect::<Vec<_>>(), [false]);
    assert!(notes.add_readers(&mine, &["nobody/team"]).is_err());
    let id = notes.create(&json!({ "title": "One", "state": Atomic("new") }))?;
    assert_eq!(notes.readers(&id)?, None);
    assert!(notes.can(AccessOperation::Change, Some(&id), Some(&json!({ "title": "Two" })))?);
    assert!(notes.can(AccessOperation::Create, None, None::<&()>)?);

    sleep(Duration::from_millis(5));
    let before = Timestamp::now();
    sleep(Duration::from_millis(5));
    let seen = notes.text(&id, "title")?.unwrap();
    for state in ["done", "late"] {
        notes.edit_since(&id, &seen, |note| _ = note.set("state", Atomic(state)))?;
    }
    let mut conflict = notes.conflicts(&id)?.remove(0);
    conflict.values.sort_by_key(|v| v.to_string());
    assert_eq!((conflict.field.as_str(), conflict.values), ("state", vec!["done".into(), "late".into()]));
    notes.update(&id, &json!({ "state": Atomic("done") }))?;
    assert!(notes.conflicts(&id)?.is_empty());
    assert_eq!(notes.as_of(before, false).document::<Object>(&id)?.unwrap()["state"], "new");
    assert_eq!(notes.as_of(before, true).document::<Object>(&id)?, None);
    assert!(notes.as_of(before, false).create(&json!({})).is_err());

    let copy = notes.copy(&id, &others, &Copying::default())?;
    assert!(copy != id && title(&others.document::<Object>(&copy)?.unwrap()) == "One");
    assert_eq!(notes.copy(&id, &others, &Copying { keep_id: true, history: true, ..Default::default() })?, id);
    let south = Tenant::create(dir.at("south"), "South", "anna/south", "secret")?;
    let there = notes.copy(&id, &south.database("notes"), &Copying::default())?;
    assert_eq!(title(&south.database("notes").document::<Object>(&there)?.unwrap()), "One");
    notes.add_file(&id, "a.pdf", "application/pdf", &[1, 2, 3])?;
    assert_eq!(again.import_documents(&notes.export_documents(std::slice::from_ref(&id))?)?, std::slice::from_ref(&id));
    assert_eq!(again.files(&id)?[0].size, 3);

    notes.enable_search_with(&[], &[], true)?;
    assert_eq!(notes.read_files(|_| Err("broken"))?, 1);
    let read = |f: &UnreadFile| Ok::<_, Error>(Some(format!("cucumber {} {}", notes.read_file(&f.doc_id, &f.id)?.len(), f.file_name)));
    assert_eq!(notes.read_files(read)?, 0);
    assert_eq!(notes.search("cucumber", 50)?[0].id, id);
    drop((team, notes, others, again));
    Tenant::delete(dir.at("t"))?;
    assert!(!Tenant::exists(dir.at("t")));
    Ok(())
}

#[test]
fn agents_and_history() -> Result<()> {
    let dir = Dir::new();
    let team = Tenant::create(dir.at("t"), "Our team", "anna/team", "secret")?;
    let deals = team.database("deals");
    assert!(deals.history_setup()?.is_none() && deals.agent_runs(&AgentRunsQuery::default()).is_err());
    let setup = HistorySetup { coalesce_agent_runs: true, retention_days: Some(30.0), ..HistorySetup::of(&["state", "amount"]) };
    deals.set_history_setup(Some(&setup))?;
    assert_eq!(deals.history_setup()?, Some(setup));

    let start = Timestamp::now();
    let agent = Agent { model: Some("large".into()), tool: Some("deals/close".into()), run_id: Some("r1".into()), ..Agent::new("mcp") };
    let id =
        deals.create_with(&json!({ "state": Atomic("open"), "amount": 5 }), &Creating { id_prefix: Some("deal"), ..Default::default() })?;
    deals.create(&json!({ "state": Atomic("open") }))?;
    assert!(id.starts_with("deal_"));
    assert!(deals.create_with(&json!({}), &Creating { id_prefix: Some("Deal!"), ..Default::default() }).is_err());
    assert_eq!(deals.query::<Object>(Query::new().id_prefix("deal"))?.len(), 1);
    sleep(Duration::from_millis(5));
    let draft = team.create_draft(None)?;
    draft.database("deals").as_agent(&agent).edit(&id, |d| _ = d.set("state", Atomic("won")))?;
    draft.commit(None, None)?;
    sleep(Duration::from_millis(5));
    let confirmed = Agent { confirmed: true, run_id: None, ..agent.clone() };
    deals.as_agent(&confirmed).update(&id, &json!({ "amount": 7 }))?;
    assert!(deals.as_agent(&Agent::new("")).create(&json!({})).is_err());
    let agents: Vec<_> = deals.history(&id, 0, 50)?.changes.into_iter().map(|c| c.agent).collect();
    assert_eq!(agents, [None, Some(agent.clone()), Some(confirmed)]);

    let end = Timestamp(Timestamp::now().0 + 1);
    let of_deal = HistoryQuery { doc_id: Some(id.clone()), fields: Some(vec!["state".into()]), ..Default::default() };
    let found = deals.query_history(&of_deal)?;
    assert_eq!(found.coverage, HistoryCoverage::Partial); // There may have been more before the 30 days.
    assert_eq!((found.total, found.rows[0].value.as_str(), found.rows[1].value.as_str()), (2, Some("open"), Some("won")));
    assert_eq!((found.rows[0].valid_to, found.rows[1].valid_to), (Some(found.rows[1].valid_from), None));
    assert_eq!((found.rows[1].agent.as_ref(), found.rows[1].by.as_str()), (Some(&agent), "cn=anna/o=team"));
    let then = HistoryQuery { time: HistoryTime::AsOf(found.rows[1].valid_from), ..of_deal.clone() };
    assert_eq!(deals.query_history(&then)?.rows[0].value, "open");
    let agents = HistoryQuery { by_agent: Some(true), newest_first: true, ..Default::default() };
    assert_eq!(deals.query_history(&agents)?.rows.iter().map(|r| &r.value).collect::<Vec<_>>(), [&json!(7), &json!("won")]);

    let runs = deals.agent_runs(&AgentRunsQuery { limit: Some(1), ..Default::default() })?;
    assert!(runs.runs[0].confirmed && runs.runs[0].run_id.is_none() && runs.next.is_some());
    let runs = deals.agent_runs(&AgentRunsQuery { after: runs.next, range: Some((start, end)), ..Default::default() })?;
    assert_eq!((runs.runs[0].run_id.as_deref(), &runs.runs[0].docs[0].doc_id, runs.next), (Some("r1"), &id, None));

    let range = HistoryRange { id_prefix: Some("deal".into()), ..HistoryRange::new(start, end) };
    let values = deals.durations("state", &range)?.values;
    assert!(values.len() == 2 && values.iter().all(|v| v.count == 1 && v.docs == 1 && v.total_ms > 0));
    let ways = deals.transitions("state", &range)?.transitions;
    assert!(ways.iter().any(|t| t.from == Some("open".into()) && t.to == "won" && t.avg_after_ms.is_some()));
    let sum = json!({ "sum": { "op": "sum", "field": "amount" } }).as_object().unwrap().clone();
    let wins = HistoryRange { filter: Some(field("state").eq("won")), ..range.clone() };
    let trend = deals.trend(&TrendQuery { group_by: Some("state".into()), totals: sum, ..TrendQuery::new(wins, Bucket::Day) })?;
    let last = trend.points.last().unwrap();
    assert_eq!((last.key.as_str(), last.count, last.totals["sum"].as_f64()), (Some("won"), 1, Some(7.0)));
    let stats = deals.change_stats(ChangesBy::Agent, &range, None, None)?;
    assert_eq!((stats.stats[0].key.as_str(), stats.stats[0].changes, stats.coverage), ("agent", 2, HistoryCoverage::Full));

    let first = deals.scan_entries(None, 1)?;
    assert!(first.more && first.entries[0].by == "cn=anna/o=team" && first.entries[0].received_at.is_none());
    let rest = deals.scan_entries(Some(&first.next), 100)?;
    assert!(!rest.more && rest.entries.iter().filter(|e| e.doc_id == id).count() >= 2);
    assert!(deals.scan_entries(Some(&rest.next), 100)?.entries.is_empty());
    deals.set_history_setup(None)?;
    assert_eq!(deals.history_setup()?, None);
    Ok(())
}

#[test]
fn near_in_meaning_and_on_the_map() -> Result<()> {
    let dir = Dir::new();
    let films = Tenant::create(dir.at("t"), "Our team", "anna/team", "secret")?.database("films");
    for (title, year, v, lat) in
        [("Cat", 1990, [1., 0., 0.1], 52.52), ("Dog", 2000, [1., 0.8, 0.], 52.53), ("Car", 2010, [0., 1., 0.], 48.1)]
    {
        films.create(&json!({ "title": title, "year": year, "meaning": Vector(v.into()), "lat": lat, "lng": 13.4 }))?;
    }
    films.enable_search_with(&[], &["meaning"], false)?;
    films.enable_queries(&["address.city"], &[&["lat", "lng"]])?;
    let near = Near::new("meaning", &[1., 0., 0.], 2);
    let names = |rows: &[Doc<Object>]| rows.iter().map(|d| title(&d.fields).to_string()).collect::<Vec<_>>();
    let found = films.query::<Object>(Query::new().near(near.clone()))?;
    assert_eq!(names(&found), ["Cat", "Dog"]);
    assert!((found[0].nearness.unwrap() - 0.995).abs() < 0.01);
    assert_eq!(names(&films.query(Query::new().filter(field("year").gt(1995)).near(near))?), ["Dog", "Car"]);
    let around = films.query::<Object>(Query::new().geo(Geo::around(52.53, 13.4, 5000.)))?;
    assert_eq!(names(&around), ["Dog", "Cat"]);
    assert!((around[1].distance.unwrap() - 1112.).abs() < 5.);
    assert_eq!(films.query::<Object>(Query::new().geo(Geo::closest_to(48., 13.)).limit(1))?[0].fields["title"], "Car");
    assert_eq!(names(&films.query(Query::new().geo(Geo::within(48., 13., 49., 14.)))?), ["Car"]);
    Ok(())
}

/// As in a server or an app with an event loop.
#[tokio::test]
async fn in_an_async_program() {
    let dir = Dir::new();
    let at = dir.at("t");
    let team = tokio::task::spawn_blocking(move || Tenant::create(at, "Our team", "anna/team", "secret")).await.unwrap().unwrap();
    let list = team.database("list");
    let changed = Arc::new(tokio::sync::Notify::new());
    let wake = changed.clone();
    let _subscription = list.on_query_change(field("done").eq(false), move || wake.notify_one()).unwrap();
    let writers: Vec<_> = (0..20)
        .map(|n| {
            let list = list.clone();
            tokio::task::spawn_blocking(move || list.create(&json!({ "title": format!("{n:02}"), "done": false })))
        })
        .collect();
    let mut found = 0;
    while found < 20 {
        tokio::time::timeout(Duration::from_secs(20), changed.notified()).await.unwrap();
        let list = list.clone();
        found = tokio::task::spawn_blocking(move || list.query::<Object>(field("done").eq(false))).await.unwrap().unwrap().len();
    }
    for w in writers {
        w.await.unwrap().unwrap();
    }
    // Its own threads and connections end here, where nothing may wait.
    #[cfg(feature = "direct")]
    {
        let own = team.clone();
        tokio::task::spawn_blocking(move || own.start_direct("Server", Reach::Machine)).await.unwrap().unwrap();
        assert!(team.is_direct());
    }
    drop((team, list, _subscription));
}

// ---- with a server

fn enter(dir: &Dir, name: &str, server: Option<&str>) -> Tenant {
    let end = Instant::now() + Duration::from_secs(90);
    loop {
        if let Some(team) = Tenant::enter(dir.at(name), "secret", server).unwrap() {
            return team;
        }
        assert!(Instant::now() < end, "nobody let {name} in");
        sleep(Duration::from_secs(3));
    }
}

/// `interop/joining.sh ts|rust cargo test -p mindoodb -- --ignored all_ways`
#[test]
#[ignore = "needs a server"]
fn all_ways_into_a_tenant() -> Result<()> {
    let var = |name: &str| std::env::var(name).unwrap_or_else(|_| panic!("{name} is missing"));
    let url = var("MINDOODB_SERVER_URL");
    let dir = Dir::new();
    let ask = |at: &str, name: &str, device: &str| Tenant::request_to_join(dir.at(at), name, "secret", device);
    let sync = |team: &Tenant| assert_eq!(team.sync(&["notes"]).unwrap().refused, 0);
    let read = |team: &Tenant| {
        sync(team);
        titles(&team.database("notes"))
    };
    let add = |team: &Tenant, title: &str| {
        team.database("notes").create(&json!({ "title": title })).unwrap();
        sync(team);
    };
    let anna = Tenant::create(dir.at("anna"), "Our team", "Anna Smith/Acme", "secret")?;
    anna.publish(&url, Some((&std::fs::read_to_string(var("MINDOODB_SERVER_USER"))?, &var("MINDOODB_SERVER_PASSWORD"))))?;
    let news = Arc::new(AtomicUsize::new(0));
    let count = news.clone();
    let _follow = anna.on_server_change(move || _ = count.fetch_add(1, Ordering::SeqCst))?;
    add(&anna, "A");

    // A device of her own, without an administrator.
    let request = ask("tablet", "Anna Smith/Acme", "Tablet")?;
    assert_eq!(Tenant::waiting_request(dir.at("tablet"))?.as_ref(), Some(&request));
    let seen = anna.read_request(&request)?;
    assert_eq!((seen.device.as_str(), seen.is_own_name, Some(seen.code)), ("Tablet", true, Tenant::waiting_code(dir.at("tablet"))?));
    assert!(anna.can_add_devices()?);
    anna.add_own_device(&request)?;
    let tablet = enter(&dir, "tablet", Some(&url));
    assert!(tablet.is_approved()? && !tablet.is_admin());
    assert_eq!(read(&tablet), ["A"]);
    let before = news.load(Ordering::SeqCst);
    add(&tablet, "B");
    let end = Instant::now() + Duration::from_secs(20);
    while news.load(Ordering::SeqCst) == before {
        assert!(Instant::now() < end, "the server told nothing");
        sleep(Duration::from_millis(50));
    }
    let own = anna.own_devices()?;
    assert_eq!((own.len(), own[0].label.as_str(), &own[0].code), (1, "Tablet", &tablet.device_code()));

    // Somebody else: the administrator lets them in, and they add a device themselves.
    let from = ask("ben", "Ben Miller/Acme", "Phone")?;
    assert!(anna.add_own_device(&from).is_err());
    anna.decide_request(&anna.read_request(&from)?, true)?;
    let ben = enter(&dir, "ben", Some(&url));
    assert_eq!(read(&ben), ["A", "B"]);
    ben.add_own_device(&ask("ben-2", "Ben Miller/Acme", "Tablet")?)?;
    let second = enter(&dir, "ben-2", Some(&url));
    assert_eq!(read(&second), ["A", "B"]);
    add(&second, "C");

    // With a link for one person.
    let link = anna.invite(None, 7, Some("Cleo Jones/Acme"))?;
    Tenant::ask_to_join(dir.at("cleo"), &link, "Cleo Jones/Acme", "secret", "Phone")?;
    let waiting = anna.join_requests()?.remove(0);
    assert!(waiting.name == "cn=Cleo Jones/o=Acme" && waiting.is_proven && waiting.problems.is_empty());
    anna.decide_request(&waiting, true)?;
    let cleo = enter(&dir, "cleo", None);
    add(&cleo, "D");
    for team in [&cleo, &ben, &anna, &tablet] {
        assert_eq!(read(team), ["A", "B", "C", "D"]);
    }

    // Only for Ben.
    let secret = anna.database("notes").create_for(&["Ben Miller/Acme"], &json!({ "title": "E" }))?;
    for team in [&anna, &ben, &cleo] {
        sync(team);
    }
    let has = |team: &Tenant| team.database("notes").document::<Object>(&secret).unwrap().is_some();
    assert_eq!((has(&anna), has(&ben), has(&cleo)), (true, true, false));

    // What nobody keeps. Whoever does not listen yet hears nothing, so it is said until somebody does.
    let live = anna.database("notes").live();
    let (tell, heard) = std::sync::mpsc::channel();
    let listening = ben.database("notes").live().on_message(move |m| _ = tell.send(m))?;
    let typing = loop {
        live.send("typing", json!({ "room": "lobby" }))?;
        if let Ok(m) = heard.recv_timeout(Duration::from_millis(300)) {
            break m;
        }
    };
    assert_eq!((typing.from.as_str(), typing.kind.as_str(), &typing.data), ("cn=Anna Smith/o=Acme", "typing", &json!({ "room": "lobby" })));
    assert!((typing.date.0 - mindoodb::Timestamp::now().0).abs() < 60_000);
    drop(listening);
    assert!(live.send("", ()).is_err());

    // The administrator's key in parts.
    let access = |team: &Tenant| team.admin_key().state().unwrap().access;
    assert_eq!(access(&anna), AdminAccess::Whole);
    let own = anna.administration().members()?.into_iter().find(|m| m.is_me).unwrap().devices;
    let phone = own.iter().find(|d| d.is_this).unwrap();
    assert_eq!((own.len(), own.iter().find_map(|d| d.added_by.as_ref()), &phone.added_by), (2, Some(&phone.id), &None));
    assert!(anna.admin_key().share_with(&[]).is_err());
    let sheet = anna.admin_key().share_with(&own)?;
    assert!(sheet.devices.len() == 2 && sheet.devices.contains(&"Tablet".to_string()));
    anna.admin_key().lock();
    assert!(access(&anna) == AdminAccess::Locked && anna.is_admin());
    tablet.sync(&[])?;
    tablet.admin_key().ask("Let Dora in")?;
    anna.sync(&[])?;
    let asked = anna.admin_key().requests()?;
    assert_eq!((asked.len(), asked[0].device.as_str(), asked[0].reason.as_str()), (1, "Tablet", "Let Dora in"));
    anna.admin_key().answer(&asked[0], true)?;
    tablet.sync(&[])?;
    assert_eq!(access(&tablet), AdminAccess::Open);
    tablet.admin_key().lock();
    assert_eq!(tablet.admin_key().ask_and_wait("Nobody looks", Duration::from_millis(200))?.access, AdminAccess::Asked);
    let answer = std::thread::spawn({
        let tablet = tablet.clone();
        move || tablet.admin_key().ask_and_wait("Once more", Duration::from_secs(60))
    });
    loop {
        anna.sync(&[])?;
        if let Some(r) = anna.admin_key().requests()?.iter().find(|r| r.reason == "Once more") {
            anna.admin_key().answer(r, false)?;
            break;
        }
    }
    assert_eq!(answer.join().unwrap()?.access, AdminAccess::Refused);
    anna.admin_key().open(&sheet.code)?;
    assert_eq!(access(&anna), AdminAccess::Open);

    // All devices are lost, and two people help.
    assert_eq!(anna.recovery().contacts()?, None);
    anna.recovery().set_contacts(&["Ben Miller/Acme", "Cleo Jones/Acme"])?;
    let p = anna.recovery().protection()?;
    assert!(p.has_contacts && !p.has_sheet && p.is_protected);
    ben.sync(&[])?;
    cleo.sync(&[])?;
    assert_eq!(ben.recovery().people_to_help()?, ["cn=Anna Smith/o=Acme"]);
    let help = [ben.recovery().help("Anna Smith/Acme")?, cleo.recovery().help("Anna Smith/Acme")?];
    // A server lets one address ask only ten times in a minute.
    let mut back = Tenant::recover(dir.at("back"), "secret", "New phone", &help, None);
    if back.as_ref().is_err_and(|e| e.to_string().contains("429")) {
        sleep(Duration::from_secs(60));
        back = Tenant::recover(dir.at("back"), "secret", "New phone", &help, None);
    }
    let back = back?;
    let back = back.unwrap_or_else(|| enter(&dir, "back", None));
    assert_eq!(read(&back), ["A", "B", "C", "D", "E"]);
    assert!(back.recovery().contacts()?.is_some_and(|c| c.names.len() == 2 && c.is_active));
    back.recovery().remove_contacts()?;
    assert!(!back.recovery().create_sheet("my first school")?.is_empty() && back.recovery().protection()?.has_sheet);
    back.recovery().remove_sheets()?;
    drop(back);

    // Groups and rights.
    let administration = anna.administration();
    administration.add_to_group("Editors", &["Ben Miller/Acme"])?;
    assert_eq!(administration.groups()?, [MemberGroup { name: "editors".into(), members: vec!["cn=Ben Miller/o=Acme".into()] }]);
    assert_eq!(administration.access(None)?, None);
    let limits = Access { change: false, delete: false, undelete: false, ..Access::ALL };
    administration.set_access(&limits, None)?;
    assert_eq!(administration.access(Some("notes"))?, Some(limits));
    let conditions = Some(json!([{ "key": "title", "op": "equals", "value": "A" }]));
    let mut rule = AccessRule { groups: vec!["Editors".into()], conditions, ..AccessRule::allow(AccessOperation::Change, "notes") };
    rule.id = administration.set_rule(&rule)?;
    assert_eq!(administration.rules()?, [rule.clone()]);
    assert_eq!(administration.set_rule(&rule)?, rule.id);
    assert!(cleo.administration().delete_rule(&rule.id).is_err());
    for team in [&anna, &ben, &cleo] {
        sync(team);
    }
    let first = anna.database("notes").query::<Object>(field("title").eq("A"))?.remove(0).id;
    let may = |team: &Tenant| team.database("notes").can(AccessOperation::Change, Some(&first), Some(&json!({ "title": "A" }))).unwrap();
    assert_eq!((may(&ben), may(&cleo), cleo.database("notes").can(AccessOperation::Create, None, None::<&()>)?), (true, false, true));
    assert!(cleo.database("notes").update(&first, &json!({ "title": "Z" })).is_err());
    administration.clear_access(None)?;

    // Somebody leaves.
    administration.remove_member("Cleo Jones/Acme", None, true)?;
    let members = administration.members()?;
    let left = members.iter().find(|m| m.name == "cn=Cleo Jones/o=Acme").unwrap();
    assert!(!left.is_me && left.devices[0].is_removed && left.devices[0].shall_wipe);
    anna.sync(&[])?;
    assert!(cleo.sync(&[]).unwrap_err().is_wiped());
    assert!(!Tenant::exists(dir.at("cleo")));

    // A device is taken back.
    ben.remove_own_device(&ben.own_devices()?[0])?;
    ben.sync(&[])?;
    assert!(ben.own_devices()?.is_empty());
    assert_eq!(second.sync(&["notes"]).unwrap_err().kind(), ErrorKind::NotMember);
    Ok(())
}

#[test]
#[ignore = "needs a server"]
fn more_for_administrators() -> Result<()> {
    let var = |name: &str| std::env::var(name).unwrap_or_else(|_| panic!("{name} is missing"));
    let url = var("MINDOODB_SERVER_URL");
    let dir = Dir::new();
    let anna = Tenant::create(dir.at("anna"), "Our team", "Anna Smith/Acme", "secret")?;
    anna.publish(&url, Some((&std::fs::read_to_string(var("MINDOODB_SERVER_USER"))?, &var("MINDOODB_SERVER_PASSWORD"))))?;
    let join = |at: &str, name: &str| -> Result<Tenant> {
        let request = Tenant::request_to_join(dir.at(at), name, "secret", "Laptop")?;
        anna.decide_request(&anna.read_request(&request)?, true)?;
        anna.sync(&[])?;
        Ok(enter(&dir, at, Some(&url)))
    };
    let (ben, cleo) = (join("ben", "Ben Miller/Acme")?, join("cleo", "Cleo Jones/Acme")?);
    let sync = |databases: &[&str]| [&anna, &ben, &cleo, &anna].iter().for_each(|t| _ = t.sync(databases).unwrap());
    let administration = anna.administration();

    // Another administrator.
    let request = ben.administration().request_to_be_admin("Laptop", "secret")?;
    let asked = administration.read_admin_request(&request)?;
    assert_eq!((asked.name.as_str(), asked.label.as_str(), asked.code.is_empty()), ("cn=Ben Miller/o=Acme", "Laptop", false));
    administration.add_admin(&request, None)?;
    sync(&[]);
    assert!(ben.is_admin() && !ben.admin_key().state()?.is_founder && anna.admin_key().state()?.is_founder);
    ben.administration().add_to_group("Sales", &["Cleo Jones/Acme"])?;
    let admin = administration.admins()?.remove(0);
    assert_eq!((admin.name.as_str(), admin.status, admin.until), ("cn=Ben Miller/o=Acme", AdminStatus::Active, None));
    administration.end_admin(&admin, None)?;
    assert_eq!(administration.admins()?[0].status, AdminStatus::Ended);
    administration.resume_admin(&admin)?;

    // A key for some.
    let keys = anna.keys();
    keys.create("board", Some("The board"), None, &["Ben Miller/Acme"])?;
    let secret = anna.database("notes").create_with_key("board", &json!({ "title": "Secret" }))?;
    anna.database("notes").create(&json!({ "title": "Open" }))?;
    sync(&["notes"]);
    let count = |team: &Tenant| titles(&team.database("notes")).len();
    assert_eq!((count(&ben), count(&cleo)), (2, 1));
    let key = keys.all()?.remove(0);
    assert_eq!((key.id.as_str(), key.title.as_str(), key.people.len(), key.is_here), ("board", "The board", 2, true));
    assert!(!cleo.keys().all()?[0].is_here);
    keys.share("board", &["Cleo Jones/Acme"])?;
    keys.unshare("board", &["Ben Miller/Acme"])?;
    sync(&["notes"]);
    assert_eq!(count(&cleo), 2);
    administration.set_access(&Access::ALL, None)?;
    keys.set_for_database("minutes", Some("board"))?;
    assert_eq!(keys.of_database("minutes")?.as_deref(), Some("board"));
    keys.set_for_database("minutes", None)?;
    keys.delete("board")?;
    assert!(keys.all()?.is_empty());

    // Erased everywhere.
    administration.purge("notes", &[&secret], Some("By mistake"))?;
    let purge = administration.purges()?.remove(0);
    assert_eq!((purge.documents, purge.reason.as_deref()), (vec![secret], Some("By mistake")));
    sync(&["notes"]);
    assert_eq!((count(&anna), count(&cleo)), (1, 1));

    // Links for guests.
    assert_eq!(anna.guests().access()?, None);
    anna.guests().set_access(Some(&GuestAccess::default()))?;
    let report = anna.database("notes").create(&json!({ "title": "Report" }))?;
    anna.database("notes").add_file(&report, "a.txt", "text/plain", b"Hello")?;
    let options = GuestLinkOptions { name: "Anna", pin: "4711", days: 14, limit: 5 };
    let link = anna.guests().create_read_link("notes", &report, &options)?.link;
    let info = Guests::read(&format!("https://example.org/guest#{link}"))?;
    assert_eq!((info.name.as_str(), info.is_upload), ("Anna", false));
    let refused = Guests::open(&link, "0000").unwrap_err();
    assert!(refused.guest_refused().is_some_and(|r| !r.locked && r.attempts_left.is_some()));
    let content = Guests::open(&link, "4711")?;
    assert_eq!((title(&content.fields), &content.files[0].data[..]), ("Report", &b"Hello"[..]));
    let upload = anna.guests().create_upload_link("gfolders_in", &["Ben Miller/Acme"], &options)?.link;
    let file = GuestFile { file_name: "b.txt".into(), mime_type: "text/plain".into(), data: b"Hi".to_vec() };
    let sent = Guests::send(&upload, "4711", "application", json!({ "title": "From outside" }).as_object().unwrap().clone(), vec![file])?;
    sync(&["gfolders_in"]);
    let got: Object = ben.database("gfolders_in").document(&sent)?.unwrap();
    assert_eq!((title(&got), &got["type"]), ("From outside", &json!("application")));
    let mut links = anna.guests().links()?;
    assert_eq!(links.len(), 2);
    links.retain(|l| l.is_upload);
    assert_eq!(anna.guests().usage(&links[0])?.unwrap().documents, 1);
    anna.guests().set_pin(&links[0], "0815")?;
    assert!(Guests::open(&upload, "4711").is_err());
    anna.guests().revoke(&links[0])?;
    assert!(anna.guests().links()?.iter().any(|l| l.is_upload && l.is_revoked));

    // What programs do.
    let audience = Audience { groups: vec!["Sales".into()], ..Audience::default() };
    let app = PublishedApp { title: "Customers".into(), audience: audience.clone(), ..PublishedApp::new("crm") };
    let setup = SyncSetup { databases: vec!["customers".into()], is_required: true, audience, ..SyncSetup::new("sales") };
    let provisioning = anna.provisioning();
    provisioning.publish_app(&app)?;
    provisioning.publish_sync_setup(&setup)?;
    provisioning.set_service(Service::Llm, Some(&json!({ "denyUse": true })))?;
    administration.set_group_mail("Sales", Some("sales@example.org"))?;
    let mailbox = administration.create_team_mailbox("Sales")?;
    sync(&[]);
    assert_eq!((provisioning.apps()?[0].title.as_str(), provisioning.my_apps()?.len()), ("Customers", 0));
    assert_eq!(cleo.provisioning().my_apps()?[0].id, "crm");
    assert_eq!(cleo.provisioning().my_databases()?, [SyncedDatabase { database: "customers".into(), is_required: true }]);
    assert_eq!(cleo.provisioning().service(Service::Llm)?.unwrap()["denyUse"], true);
    assert_eq!(cleo.administration().group_mails()?[0].address, "sales@example.org");
    assert_eq!(cleo.administration().team_mailboxes()?[0].id, mailbox);
    provisioning.withdraw_app("crm")?;
    provisioning.withdraw_sync_setup("sales")?;
    provisioning.set_service(Service::Llm, None)?;
    administration.set_group_mail("Sales", None)?;
    administration.remove_team_mailbox("Sales")?;
    assert!(provisioning.apps()?.is_empty() && provisioning.sync_setups()?.is_empty() && administration.team_mailboxes()?.is_empty());

    // Servers and databases.
    let server = administration.trusted_servers()?.remove(0);
    administration.distrust_server(&server)?;
    assert!(administration.trusted_servers()?.is_empty());
    administration.trust_server(&url)?;
    administration.set_allowed_databases(Some(&["notes"]))?;
    assert_eq!(administration.allowed_databases()?, Some(vec!["notes".to_string()]));
    assert!(anna.database("other").create(&json!({})).is_err());
    administration.set_allowed_databases(None)?;
    assert_eq!(administration.allowed_databases()?, None);
    Ok(())
}

/// The same way. Two devices of one person, then without the server.
#[cfg(feature = "direct")]
#[test]
#[ignore = "needs a server"]
fn progress_and_directly() -> Result<()> {
    let var = |name: &str| std::env::var(name).unwrap_or_else(|_| panic!("{name} is missing"));
    let url = var("MINDOODB_SERVER_URL");
    let dir = Dir::new();
    let eva = Tenant::create(dir.at("eva"), "Our team", "Eva/Acme", "secret")?;
    eva.publish(&url, Some((&std::fs::read_to_string(var("MINDOODB_SERVER_USER"))?, &var("MINDOODB_SERVER_PASSWORD"))))?;
    for n in 0..50 {
        eva.database("notes").create(&json!({ "title": n.to_string() }))?;
    }
    let steps = Mutex::new(vec![]);
    let result = eva.sync_with_progress(&["notes"], |p| steps.lock().unwrap().push(p.fraction))?;
    let steps = steps.into_inner().unwrap();
    assert!(result.sent >= 50 && !result.cancelled && steps.last() == Some(&1.) && steps.is_sorted(), "{result:?} {steps:?}");

    // `cancel_sync` ends one on another thread, and the next one goes on.
    eva.add_own_device(&Tenant::request_to_join(dir.at("two"), "Eva/Acme", "secret", "Two")?)?;
    let two = enter(&dir, "two", Some(&url));
    let cancelled = two.sync_with_progress(&["notes"], |_| two.cancel_sync())?;
    assert!(cancelled.cancelled);
    two.sync(&["notes"])?;
    assert_eq!(two.database("notes").query::<Object>(())?.len(), 50);

    eva.start_direct("One", Reach::Machine)?;
    two.start_direct("Two", Reach::Machine)?;
    for team in [&eva, &two, &eva] {
        team.sync(&["notes"])?;
    }
    let id = eva.database("notes").create(&json!({ "title": "Directly" }))?;
    let end = Instant::now() + Duration::from_secs(10);
    let device = loop {
        if let Some(d) = two.devices()?.into_iter().find(|d| d.label == "One" && d.is_nearby) {
            break d;
        }
        assert!(Instant::now() < end, "the other device is not there");
        sleep(Duration::from_millis(100));
    };
    assert!(device.name == "cn=Eva/o=Acme" && device.is_mine);
    assert_eq!(two.sync_with(&device, &["notes"], |_| ())?.received, 1);
    assert_eq!(title(&two.database("notes").document::<Object>(&id)?.unwrap()), "Directly");
    eva.stop_direct();
    assert!(!eva.is_direct() && two.sync_with(&device, &[], |_| ()).is_err());
    Ok(())
}
