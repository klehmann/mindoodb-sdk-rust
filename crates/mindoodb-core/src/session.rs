//! Small blocking facade that the Swift, Dart and browser probes share.
use crate::crypto::unb64;
use crate::lock::Mutex;
use crate::trust::{Directory, Trust, DIRECTORY_DB};
use crate::{doc::Document, HttpClient, Identity, KeyRing, Store};
use anyhow::{Context, Result};
use serde_json::{json, Value};

pub struct Session {
    who: Identity,
    keys: KeyRing,
    state: Mutex<State>,
    root_admin_pem: String,
    server: String,
    tenant: String,
    db: String,
}

struct State {
    store: Mutex<Store>,
    directory_store: Mutex<Store>,
    directory: Directory,
}

impl Session {
    /// `config_json` is the spike's fixture format (TEST keys in clear text). A
    /// real API would take keys from the platform's key store.
    pub fn open(config_json: &str, store_path: &str) -> Result<Self> {
        let c: Value = serde_json::from_str(config_json)?;
        let s = |k: &str| c[k].as_str().with_context(|| format!("{k} is missing"));
        let mut keys = KeyRing::default();
        keys.add("default", unb64(s("defaultKey")?)?);
        keys.add("$publicinfos", unb64(s("publicInfosKey")?)?);
        let directory_store = Store::open(format!("{store_path}.directory"))?;
        let directory = Directory::load(&directory_store, None, &keys, s("adminSigningPem")?)?;
        Ok(Self {
            who: Identity::from_pkcs8(
                s("username")?,
                s("signingPublicKeyPem")?,
                &unb64(s("signingPrivateKeyPkcs8")?)?,
                &unb64(s("encryptionPrivateKeyPkcs8")?)?,
            )?,
            keys,
            state: Mutex::new(State {
                store: Mutex::new(Store::open(store_path)?),
                directory_store: Mutex::new(directory_store),
                directory,
            }),
            root_admin_pem: s("adminSigningPem")?.into(),
            server: s("serverUrl")?.into(),
            tenant: s("tenantId")?.into(),
            db: s("dbId")?.into(),
        })
    }
    fn client(&self, db: &str) -> HttpClient {
        HttpClient::connect(&self.server, &self.tenant, db, &self.who)
    }
    /// Directory first, then pull and push of the database. Returns (received, sent).
    pub fn sync(&self) -> Result<(u32, u32)> {
        let mut st = self.state.lock().unwrap();
        self.client(DIRECTORY_DB).pull(&st.directory_store)?;
        let directory = Directory::load(&st.directory_store.lock().unwrap(), None, &self.keys, &self.root_admin_pem)?;
        st.directory = directory;
        let c = self.client(&self.db);
        let got = c.pull(&st.store)?.transferred;
        Ok((got as u32, c.push(&st.store)?.transferred as u32))
    }
    fn load(&self, st: &State, id: &str) -> Result<Document> {
        Document::load(&st.store.lock().unwrap(), &self.keys, id, Some(Trust { directory: &st.directory, db_id: &self.db }))
    }
    /// Entries of a document that were left out, as JSON `[[id, reason], …]`.
    pub fn refused_json(&self, id: &str) -> Result<String> {
        Ok(serde_json::to_string(&self.load(&self.state.lock().unwrap(), id)?.refused)?)
    }
    pub fn doc_ids(&self, after: &str, limit: u32) -> Result<Vec<String>> {
        self.state.lock().unwrap().store.lock().unwrap().doc_ids(after, limit as usize)
    }
    pub fn doc_json(&self, id: &str) -> Result<String> {
        Ok(self.load(&self.state.lock().unwrap(), id)?.to_json()?.to_string())
    }
    pub fn create_doc(&self, title: &str) -> Result<String> {
        let (doc, entry) = Document::create(&self.keys, &self.who, &[("title", json!(title))])?;
        self.state.lock().unwrap().store.lock().unwrap().put(&[entry])?;
        Ok(doc.id)
    }
    pub fn set_title(&self, id: &str, title: &str) -> Result<()> {
        let st = self.state.lock().unwrap();
        let entry = self.load(&st, id)?.change(&self.keys, &self.who, &[("title", json!(title))])?;
        st.store.lock().unwrap().put(&[entry])?;
        Ok(())
    }
}
