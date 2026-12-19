use super::Store;
use crate::model::Host;
use anyhow::{Context, Result, ensure};
use rusqlite::params;
use std::path::Path;

impl Store {
    pub fn edit_host(&mut self, host: &Host) -> Result<()> {
        self.ensure_writable()?;
        let tx = self.db.transaction()?;
        ensure!(
            tx.execute(
                "UPDATE host SET label=?1,role=?2,location=?3,note=?4 WHERE id=?5",
                params![
                    host.label,
                    host.role,
                    host.location,
                    host.note,
                    host.id.to_string()
                ]
            )? == 1,
            "Host nie istnieje."
        );
        super::save_manual(&tx, std::slice::from_ref(host))?;
        tx.commit()?;
        self.persist()
    }

    pub fn set_site(&mut self, site: &str) -> Result<()> {
        self.set_meta("site", site.trim())
    }

    pub fn meta(&self, key: &str) -> Result<Option<String>> {
        use rusqlite::OptionalExtension;
        Ok(self
            .db
            .query_row("SELECT value FROM meta WHERE key=?1", [key], |r| r.get(0))
            .optional()?)
    }

    /// Wszystkie wpisy meta o kluczach zaczynających się od `prefix` (bez znaków GLOB).
    pub fn meta_prefix(&self, prefix: &str) -> Result<Vec<(String, String)>> {
        let mut stmt = self
            .db
            .prepare("SELECT key,value FROM meta WHERE substr(key,1,length(?1))=?1 ORDER BY key")?;
        let rows = stmt
            .query_map([prefix], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    pub fn delete_meta(&mut self, key: &str) -> Result<()> {
        self.ensure_writable()?;
        self.db
            .execute("DELETE FROM meta WHERE key=?1", params![key])?;
        self.persist()
    }

    pub fn set_meta(&mut self, key: &str, value: &str) -> Result<()> {
        self.ensure_writable()?;
        self.db.execute(
            "INSERT INTO meta(key,value) VALUES (?1,?2) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            params![key, value],
        )?;
        self.persist()
    }

    pub fn copy_to(&self, path: &Path) -> Result<Self> {
        ensure!(!self.encrypted(), "Kopia wymaga hasła.");
        crate::system::check_local_input(path.parent().context("Brak folderu.")?)?;
        std::fs::File::create_new(path).context("Wybierz nową nazwę pliku.")?;
        self.db.backup(
            rusqlite::MAIN_DB,
            path,
            None::<fn(rusqlite::backup::Progress)>,
        )?;
        let db = rusqlite::Connection::open(path)?;
        db.pragma_update(None, "journal_mode", "WAL")?;
        drop(db);
        Self::open(path)
    }
}

#[test]
fn edits_and_copy_preserve_classification() -> Result<()> {
    use crate::model::*;
    let d = tempfile::tempdir()?;
    let mut db = Store::create(&d.path().join("a.nexora"), "A")?;
    let mut h = Host::new(uuid::Uuid::new_v4(), 1);
    db.save_scan(&Scan::new(1, ScanStatus::Import), &[h.clone()])?;
    h.class = HostClass::Ot;
    h.role = "Rola".into();
    db.edit_host(&h)?;
    let copy = db.copy_to(&d.path().join("b.nexora"))?;
    let saved = &copy.hosts()?[0];
    assert_eq!(saved.role, "Rola");
    assert_eq!(saved.class, HostClass::Unknown);
    Ok(())
}
