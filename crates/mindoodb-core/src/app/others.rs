//! Which tenants are open in this process, for views that show databases of several.
use crate::lock::Mutex;
use crate::tenant::Tenant;
use anyhow::{ensure, Context, Result};
use std::sync::{Arc, Weak};

static OPEN: Mutex<Vec<Weak<Tenant>>> = Mutex::new(vec![]);

pub(super) fn opened(t: Tenant) -> Arc<Tenant> {
    let (t, mut open) = (Arc::new(t), OPEN.lock().unwrap());
    open.retain(|t| t.strong_count() > 0);
    open.push(Arc::downgrade(&t));
    t
}
/// The one with this id. It stays open as long as somebody has the result.
pub(super) fn find(id: &str) -> Result<Arc<Tenant>> {
    let mut found: Vec<_> = OPEN.lock().unwrap().iter().filter_map(Weak::upgrade).collect();
    found.retain(|t| t.id() == id);
    let t = found.pop().with_context(|| format!("tenant {id} is not open here"))?;
    // They may see different documents.
    ensure!(found.iter().all(|f| f.user().username == t.user().username), "tenant {id} is open here for several persons");
    Ok(t)
}
