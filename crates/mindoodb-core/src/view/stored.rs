//! Keeps the views of a tenant over restarts, in one encrypted SQLite file.
use super::Views;
use crate::Tenant;
use anyhow::Result;

/// In the directory of the tenant.
const FILE: &str = "views.cache";

impl Tenant {
    /// The stored views of this tenant. What an update changes is on disk at once.
    pub fn views(&self) -> Result<Views> {
        let mut views = self.views.lock().unwrap();
        if let Some(v) = &*views {
            return Ok(v.clone());
        }
        if let Some(dir) = &self.dir {
            return Ok(views.insert(Views::open(&dir.join(FILE), &self.cache_file_key(FILE))?).clone());
        }
        Ok(views.insert(Views::in_memory()?).clone())
    }
    pub(crate) fn save_views(&self) -> Result<()> {
        if let Some(views) = &*self.views.lock().unwrap() {
            views.settle()?;
        }
        Ok(())
    }
    pub(crate) fn wipe_views(&self) -> Result<()> {
        let views = self.views.lock().unwrap().take();
        {
            views.map_or(Ok(()), |v| v.leave_file())?;
            if let Some(dir) = &self.dir {
                crate::sqlite::delete(&dir.join(FILE))?;
            }
        }
        Ok(())
    }
}
