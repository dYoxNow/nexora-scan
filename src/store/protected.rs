use super::*;
use crate::system::project_crypto::{Key, MAGIC};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use std::{
    io::{Read, Write},
    path::PathBuf,
};

pub(super) struct FileState {
    path: PathBuf,
    key: Arc<Key>,
    fingerprint: [u8; 32],
}

fn memory() -> Result<Connection> {
    let db = Connection::open_in_memory()?;
    db.set_db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true)?;
    db.execute_batch(
        "PRAGMA temp_store=MEMORY; PRAGMA trusted_schema=OFF; PRAGMA foreign_keys=ON;",
    )?;
    Ok(db)
}

fn restore(bytes: &[u8], read_only: bool) -> Result<Connection> {
    let mut db = memory()?;
    db.deserialize_read_exact(rusqlite::MAIN_DB, bytes, bytes.len(), read_only)?;
    check_schema(&db, true)?;
    Ok(db)
}

fn write(path: &Path, bytes: &[u8], expected: Option<[u8; 32]>) -> Result<()> {
    let parent = path.parent().context("Brak folderu.")?;
    system::check_local_input(parent)?;
    let tmp = path.with_extension("nexora.tmp");
    let mut out = fs::File::create_new(&tmp)
        .context("Projekt jest zapisywany lub istnieje plik tymczasowy.")?;
    let result = (|| -> Result<()> {
        if let Some(expected) = expected {
            system::check_local_input(path)?;
            let mut file = system::open_shared_read(path)?;
            let mut hash = Sha256::new();
            std::io::copy(&mut file, &mut hash)?;
            ensure!(
                hash.finalize()[..] == expected,
                "Plik zmienił się na dysku. Zapisz kopię."
            );
        }
        out.write_all(bytes)?;
        out.sync_all()?;
        drop(out);
        if expected.is_some() {
            fs::rename(&tmp, path)?;
        } else {
            system::move_new(&tmp, path)?;
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(tmp);
    }
    result
}

impl Store {
    pub fn requires_password(path: &Path) -> Result<bool> {
        system::check_local_input(path)?;
        let mut prefix = [0; 8];
        system::open_shared_read(path)?.read_exact(&mut prefix)?;
        Ok(&prefix == MAGIC)
    }
    pub fn encrypted(&self) -> bool {
        self.protected.is_some()
    }
    pub(crate) fn relocate(&mut self, path: &Path) {
        if let Some(file) = &mut self.protected {
            file.path = path.to_owned();
        }
    }
    pub(crate) fn make_read_only(&mut self) {
        self.read_only = true;
    }

    pub(crate) fn draft(site: &str) -> Result<Self> {
        Self::initialize(memory()?, site)
    }
    pub(crate) fn duplicate(&self) -> Result<Self> {
        let mut db = memory()?;
        let backup = rusqlite::backup::Backup::new(&self.db, &mut db)?;
        backup.run_to_completion(128, std::time::Duration::from_millis(5), None)?;
        drop(backup);
        // WAL projects carry the journal format in bytes 18 and 19. A deserialized
        // connection has no WAL sidecars. Normalize the private snapshot only.
        let mut snapshot = zeroize::Zeroizing::new(
            db.serialize(rusqlite::MAIN_DB)
                .context("Odczyt kopii projektu")?
                .to_vec(),
        );
        snapshot[18..20].copy_from_slice(&[1, 1]);
        let db = restore(&snapshot, false).context("Otwieranie kopii w pamięci")?;
        Ok(Self {
            db,
            read_only: false,
            protected: None,
        })
    }
    pub(crate) fn protect(self, path: &Path, password: &str) -> Result<Self> {
        let path = std::path::absolute(path)?;
        ensure!(!path.try_exists()?, "Wybierz nową nazwę pliku.");
        self.publish_import(path, password, None)
    }

    pub(crate) fn file_digest(path: &Path) -> Result<[u8; 32]> {
        system::check_local_input(path)?;
        let mut file = system::open_shared_read(path)?;
        let mut hash = Sha256::new();
        std::io::copy(&mut file, &mut hash)?;
        Ok(hash.finalize().into())
    }

    /// Wywoływane po sprawdzeniu obu projektów. Oryginał pozostaje w kopii .bak.
    pub(crate) fn publish_import(
        mut self,
        path: PathBuf,
        password: &str,
        expected: Option<[u8; 32]>,
    ) -> Result<Self> {
        let path = std::path::absolute(path)?;
        let key = Arc::new(Key::new(password)?);
        let mut data = self.db.serialize(rusqlite::MAIN_DB)?;
        let bytes = key.seal(&data)?;
        if let rusqlite::serialize::Data::Owned(ref mut owned) = data {
            use zeroize::Zeroize;
            owned[..].zeroize();
        }
        drop(data);
        let fingerprint = Sha256::digest(&bytes).into();
        if let Some(digest) = expected {
            system::check_local_input(&path)?;
            let mut input = system::open_shared_read(&path)?;
            ensure!(
                !input.metadata()?.permissions().readonly(),
                "Projekt jest tylko do odczytu."
            );
            let backup =
                path.with_extension(format!("nexora.{}.bak", uuid::Uuid::new_v4().simple()));
            let mut out = fs::File::create_new(&backup)
                .context("Nie można utworzyć kopii bezpieczeństwa.")?;
            let result = (|| -> Result<()> {
                std::io::copy(&mut input, &mut out)?;
                out.sync_all()?;
                drop(out);
                ensure!(
                    Self::file_digest(&backup)? == digest,
                    "Projekt zmienił się na dysku. Rozpocznij import ponownie."
                );
                Ok(())
            })();
            if result.is_err() {
                let _ = fs::remove_file(&backup);
            }
            result?;
        }
        write(&path, &bytes, expected)?;
        self.protected = Some(FileState {
            path,
            key,
            fingerprint,
        });
        Ok(self)
    }
    pub(crate) fn session_key(&self) -> Option<Arc<Key>> {
        self.protected.as_ref().map(|file| file.key.clone())
    }
    pub fn unlock(path: &Path, password: &str) -> Result<Self> {
        Self::read_encrypted(path, |data| {
            let (key, plain) = Key::unlock(data, password)?;
            Ok((Arc::new(key), plain))
        })
    }
    pub(crate) fn resume(path: &Path, key: Arc<Key>) -> Result<Self> {
        Self::read_encrypted(path, |data| {
            let plain = key.decode(data)?;
            Ok((key, plain))
        })
    }
    fn read_encrypted(
        path: &Path,
        decrypt: impl FnOnce(&mut [u8]) -> Result<(Arc<Key>, zeroize::Zeroizing<Vec<u8>>)>,
    ) -> Result<Self> {
        let path = std::path::absolute(path)?;
        system::check_local_input(&path)?;
        let mut f = system::open_shared_read(&path)?;
        let meta = f.metadata()?;
        ensure!(meta.len() <= u32::MAX as u64, "Za duży plik projektu.");
        let mut bytes = Vec::new();
        f.read_to_end(&mut bytes)?;
        let fingerprint = Sha256::digest(&bytes).into();
        let (key, plain) = decrypt(&mut bytes)?;
        let read_only = meta.permissions().readonly();
        let db = restore(&plain, read_only)?;
        Ok(Self {
            db,
            read_only,
            protected: Some(FileState {
                path,
                key,
                fingerprint,
            }),
        })
    }
    pub(crate) fn change_password(
        path: &Path,
        old: &str,
        new: &str,
        active: Option<&mut Self>,
    ) -> Result<Arc<Key>> {
        let path = std::path::absolute(path)?;
        system::check_local_input(&path)?;
        let mut f = system::open_shared_read(&path)?;
        let meta = f.metadata()?;
        ensure!(
            !meta.permissions().readonly(),
            "Projekt jest tylko do odczytu."
        );
        ensure!(meta.len() <= u32::MAX as u64, "Za duży plik projektu.");
        let mut bytes = Vec::new();
        f.read_to_end(&mut bytes)?;
        drop(f);
        let fingerprint = Sha256::digest(&bytes).into();
        let current = active
            .map(|db| -> Result<_> {
                ensure!(!db.read_only, "Projekt jest tylko do odczytu.");
                let state = db
                    .protected
                    .as_mut()
                    .context("Projekt nie jest zaszyfrowany.")?;
                ensure!(
                    state.fingerprint == fingerprint,
                    "Plik zmienił się na dysku. Zapisz kopię."
                );
                Ok(state)
            })
            .transpose()?;
        let (_, plain) = Key::unlock(&mut bytes, old)?;
        let key = Arc::new(Key::new(new)?);
        let sealed = key.seal(&plain)?;
        write(&path, &sealed, Some(fingerprint))?;
        if let Some(state) = current {
            state.key = key.clone();
            state.fingerprint = Sha256::digest(&sealed).into();
        }
        Ok(key)
    }

    pub(super) fn persist(&mut self) -> Result<()> {
        let Some(file) = &mut self.protected else {
            return Ok(());
        };
        let result = (|| -> Result<()> {
            let data = self.db.serialize(rusqlite::MAIN_DB)?;
            let bytes = file.key.seal(&data)?;
            write(&file.path, &bytes, Some(file.fingerprint))?;
            file.fingerprint = Sha256::digest(&bytes).into();
            Ok(())
        })();
        if result.is_err() {
            // Revert a failed publish only to our own previously authenticated snapshot.
            if let Ok(mut previous) = fs::read(&file.path)
                && Sha256::digest(&previous)[..] == file.fingerprint
                && let Ok(plain) = file.key.decode(&mut previous)
                && let Ok(db) = restore(&plain, false)
            {
                self.db = db;
            }
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const PASSWORD: &str = "Test • żółta sieć 928";
    #[test]
    fn protected_round_trip_and_integrity() -> Result<()> {
        let d = tempfile::tempdir()?;
        let path = d.path().join("Test.nexora");
        let mut db = Store::draft("Prywatna nazwa")?.protect(&path, PASSWORD)?;
        let first = fs::read(&path)?;
        assert!(Store::requires_password(&path)?);
        assert!(!first.windows(8).any(|s| s == b"Prywatna"));
        assert!(!first.starts_with(b"SQLite"));
        db.set_meta("ui.filters", "sekret")?;
        assert_ne!(&first[24..36], &fs::read(&path)?[24..36]);
        let moved = d.path().join("Kopia.nexora");
        fs::copy(&path, &moved)?;
        assert!(Store::unlock(&moved, "inne hasło").is_err());
        let mut second = Store::unlock(&moved, PASSWORD)?;
        assert_eq!(second.site()?, "Prywatna nazwa");
        assert_eq!(second.meta("ui.filters")?.as_deref(), Some("sekret"));
        second.set_site("Hala")?;
        assert_eq!(Store::unlock(&moved, PASSWORD)?.site()?, "Hala");
        let mut bad = fs::read(&moved)?;
        *bad.last_mut().unwrap() ^= 1;
        fs::write(&moved, &bad)?;
        assert!(Store::unlock(&moved, PASSWORD).is_err());
        assert!(second.set_site("Inne").is_err());
        assert_eq!(fs::read(&moved)?, bad);
        assert_eq!(fs::read_dir(d.path())?.count(), 2);
        Ok(())
    }
    #[test]
    fn protected_copy_from_wal_remains_readable_after_edit() -> Result<()> {
        let d = tempfile::tempdir()?;
        let src = d.path().join("Old.nexora");
        let dst = d.path().join("New.nexora");
        let original = Store::create(&src, "Stary")?;
        let mut copy = original
            .duplicate()
            .context("Duplikat")?
            .protect(&dst, PASSWORD)
            .context("Zapis kopii")?;
        copy.set_site("Nowy")?;
        assert_eq!(original.site()?, "Stary");
        assert_eq!(Store::unlock(&dst, PASSWORD)?.site()?, "Nowy");
        Ok(())
    }
}
