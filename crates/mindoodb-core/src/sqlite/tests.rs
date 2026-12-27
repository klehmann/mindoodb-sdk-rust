use super::*;

struct Files(PathBuf);
impl Files {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("mdbrs-sqlite-{}", crate::ids::uuid_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
    /// Whether any file has this text.
    fn show(&self, text: &str) -> bool {
        let all = std::fs::read_dir(&self.0).unwrap().map(|e| std::fs::read(e.unwrap().path()).unwrap());
        all.into_iter().any(|b| b.windows(text.len()).any(|w| w == text.as_bytes()))
    }
}
impl Drop for Files {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
const SOME: &str = "CREATE TABLE t(a TEXT); INSERT INTO t VALUES('readable'); CREATE INDEX i ON t(a);";
fn read(db: &Connection) -> String {
    db.query_row("SELECT a FROM t", [], |r| r.get(0)).unwrap()
}

#[test]
fn only_with_the_key() {
    let dir = Files::new();
    let file = dir.0.join("a.db");
    let key = Key::new([1; 32]);
    {
        let db = open(&file, Some(&key)).unwrap();
        db.execute_batch("PRAGMA journal_mode=WAL").unwrap();
        db.execute_batch(SOME).unwrap();
        let provider: String = db.query_row("PRAGMA cipher_provider", [], |r| r.get(0)).unwrap();
        assert_eq!(provider, "rust");
        assert!(!dir.show("readable") && !dir.show("CREATE TABLE") && !dir.show("SQLite format"));
    }
    assert_eq!(read(&open(&file, Some(&key)).unwrap()), "readable");
    let refused = |key: Option<Key>| open(&file, key.as_ref()).unwrap_err().downcast::<NotReadable>().unwrap();
    assert_eq!(refused(None), NotReadable(file.clone()));
    assert_eq!(refused(Some(Key::new([2; 32]))), NotReadable(file.clone()));
    // A changed page is noticed.
    let mut bytes = std::fs::read(&file).unwrap();
    bytes[5000] ^= 1;
    std::fs::write(&file, bytes).unwrap();
    let db = open(&file, Some(&key)).unwrap();
    assert!(db.query_row("SELECT a FROM t", [], |r| r.get::<_, String>(0)).is_err());
}

#[test]
fn a_plain_file_is_encrypted_once() {
    let dir = Files::new();
    let file = dir.0.join("a.db");
    {
        let db = open(&file, None).unwrap();
        db.execute_batch("PRAGMA auto_vacuum=INCREMENTAL; PRAGMA journal_mode=WAL; PRAGMA user_version=7;").unwrap();
        db.execute_batch(SOME).unwrap();
    }
    assert!(dir.show("readable"));
    // From a run that was interrupted.
    std::fs::write(dir.0.join("a.db.encrypting"), "half of it").unwrap();
    let key = Key::new([1; 32]);
    for _ in 0..2 {
        let db = open(&file, Some(&key)).unwrap();
        assert_eq!(read(&db), "readable");
        let number = |name: &str| db.query_row(&format!("PRAGMA {name}"), [], |r| r.get::<_, i64>(0)).unwrap();
        assert_eq!((number("user_version"), number("auto_vacuum")), (7, 2));
        drop(db);
        assert!(!dir.show("readable"));
        assert_eq!(std::fs::read_dir(&dir.0).unwrap().count(), 1);
    }
}

/// Made with SQLCipher and OpenSSL's or Apple's cryptography, the format is the same.
#[test]
fn the_format_of_others() {
    // `PRAGMA key="x'0101...'"; CREATE TABLE t(a TEXT); INSERT INTO t VALUES('readable');`
    let dir = Files::new();
    let file = dir.0.join("a.db");
    std::fs::write(&file, include_bytes!("commoncrypto.db")).unwrap();
    assert_eq!(read(&open(&file, Some(&Key::new([1; 32]))).unwrap()), "readable");
}

/// Tables of another version of this program are made again.
// ts: SqliteSchema › drops and rebuilds a full-text cache whose format is too new
#[test]
fn a_file_of_another_version() {
    use super::kept::{Kept, State};
    #[derive(Clone, Default, PartialEq, serde::Serialize, serde::Deserialize)]
    struct Now(i64);
    #[derive(Clone, Default, PartialEq, serde::Serialize, serde::Deserialize)]
    struct Later(i64);
    impl State for Now {
        const VERSION: u32 = 1;
        const SCHEMA: &'static str = "CREATE TABLE a (x)";
    }
    impl State for Later {
        const VERSION: u32 = 9;
        const SCHEMA: &'static str = "CREATE TABLE b (x)";
    }
    fn state<S: State>(path: &Path) -> (S, i64) {
        let k = Kept::<S>::open(path, &Key::new([3; 32])).unwrap();
        (k.state.clone(), k.db.query_row("SELECT count(*) FROM sqlite_master WHERE name IN ('a','b')", [], |r| r.get(0)).unwrap())
    }
    let dir = Files::new();
    let f = dir.0.join("a.cache");
    let mut k = Kept::<Later>::open(&f, &Key::new([3; 32])).unwrap();
    k.write(|k| {
        k.state = Later(7);
        Ok(())
    })
    .unwrap();
    drop(k);
    assert!(state::<Later>(&f) == (Later(7), 1));
    assert!(state::<Now>(&f) == (Now(0), 1));
    assert!(state::<Later>(&f) == (Later(0), 1));
}
