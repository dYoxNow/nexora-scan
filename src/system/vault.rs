//! Lokalny magazyn. Warstwa DPAPI jest związana z użytkownikiem Windows.
//! Hasła pozostają zaszyfrowane również w odblokowanym spisie projektów.
use super::project_crypto::Key;
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::{
    fs,
    io::Write,
    os::windows::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    ptr,
};
use windows_sys::Win32::{Foundation::LocalFree, Security::Cryptography::*};
use zeroize::{Zeroize, Zeroizing};

const CHECK: &[u8] = b"Nexora Scan local vault v1";
const LIMIT: u8 = 5;
const DELAY: i64 = 900_000;
pub(crate) const TIMEOUTS: [u32; 5] = [1, 5, 10, 15, 30];

fn dpapi(input: &[u8], protect: bool) -> Result<Zeroizing<Vec<u8>>> {
    let data = CRYPT_INTEGER_BLOB {
        cbData: input.len().try_into()?,
        pbData: input.as_ptr().cast_mut(),
    };
    let mut out = CRYPT_INTEGER_BLOB::default();
    // SAFETY: wejście pozostaje ważne na czas wywołania. Bez flagi LOCAL_MACHINE.
    let ok = unsafe {
        if protect {
            CryptProtectData(
                &data,
                ptr::null(),
                ptr::null(),
                ptr::null(),
                ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out,
            )
        } else {
            CryptUnprotectData(
                &data,
                ptr::null_mut(),
                ptr::null(),
                ptr::null(),
                ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out,
            )
        }
    };
    if ok == 0 {
        return Err(std::io::Error::last_os_error())
            .context("Windows nie może zabezpieczyć lub odczytać magazynu.");
    }
    ensure!(!out.pbData.is_null(), "Brak danych z DPAPI.");
    // SAFETY: bufor o rozmiarze cbData należy do wywołującego i wymaga LocalFree.
    unsafe {
        let bytes = std::slice::from_raw_parts_mut(out.pbData, out.cbData as usize);
        let copy = Zeroizing::new(bytes.to_vec());
        bytes.zeroize();
        LocalFree(out.pbData.cast());
        Ok(copy)
    }
}

#[derive(Serialize, Deserialize, Clone)]
struct Data {
    version: u8,
    digits: usize,
    check: Vec<u8>,
    failed: u8,
    until: i64,
    minutes: u32,
    remember: bool,
    entries: BTreeMap<PathBuf, Vec<u8>>,
}

pub(crate) struct Vault {
    dir: PathBuf,
    data: Option<Data>,
    key: Option<Key>,
}

fn secret(key: &Key, bytes: &[u8]) -> Result<Zeroizing<String>> {
    let plain = key.decode(&mut bytes.to_vec())?;
    Ok(Zeroizing::new(std::str::from_utf8(&plain)?.to_owned()))
}
fn validate(pin: &str) -> Result<()> {
    ensure!(
        matches!(pin.len(), 4 | 6) && pin.bytes().all(|b| b.is_ascii_digit()),
        "Wpisz 4 lub 6 cyfr."
    );
    let b = pin.as_bytes();
    ensure!(
        !b.iter().all(|d| *d == b[0])
            && !b.windows(2).all(|p| p[0] + 1 == p[1])
            && !b.windows(2).all(|p| p[1] + 1 == p[0])
            && !matches!(
                pin,
                "1212"
                    | "2580"
                    | "123123"
                    | "121212"
                    | "112233"
                    | "123321"
                    | "654321"
                    | "1234"
                    | "123456"
                    | "1230"
                    | "0852"
                    | "0007"
            ),
        "Wybierz mniej przewidywalny PIN."
    );
    Ok(())
}
pub(crate) struct Confirmation(Vec<u8>);
impl Confirmation {
    pub fn new(pin: &str) -> Result<Self> {
        validate(pin)?;
        Ok(Self(Key::for_vault(pin, None)?.seal(CHECK)?))
    }
    pub fn verify(&self, pin: &str) -> Result<()> {
        let key = Key::for_vault(pin, Some(self.0[8..24].try_into()?))?;
        ensure!(
            key.decode(&mut self.0.clone())
                .is_ok_and(|v| v.as_slice() == CHECK),
            "Kody różnią się. Ustaw PIN ponownie."
        );
        Ok(())
    }
}
impl Vault {
    pub fn local() -> Result<Self> {
        let dir = PathBuf::from(
            std::env::var_os("LOCALAPPDATA").context("Brak folderu profilu Windows.")?,
        )
        .join("nexora-scan");
        Self::at(dir)
    }
    pub fn at(dir: PathBuf) -> Result<Self> {
        fs::create_dir_all(&dir)?;
        super::check_local_input(&dir)?;
        let mut v = Self {
            dir,
            data: None,
            key: None,
        };
        let _hold = v.guard()?;
        v.data = v.read()?;
        Ok(v)
    }
    fn guard(&self) -> Result<fs::File> {
        let path = self.dir.join("vault.lock");
        if path.try_exists()? {
            super::check_local_input(&path)?;
        }
        fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .share_mode(0)
            .open(path)
            .context("Magazyn jest zajęty. Spróbuj ponownie.")
    }
    fn read(&self) -> Result<Option<Data>> {
        let file = self.dir.join("vault.dat");
        if !file.try_exists()? {
            ensure!(
                !self.dir.join("vault.initialized").try_exists()? && self.data.is_none(),
                "Brak istniejącego magazynu PIN. Przywróć magazyn z kopii."
            );
            return Ok(None);
        }
        super::check_local_input(&file)?;
        ensure!(
            file.metadata()?.len() <= 32 * 1024 * 1024,
            "Za duży magazyn."
        );
        let d: Data = serde_json::from_slice(&dpapi(&fs::read(file)?, false)?)?;
        ensure!(
            d.version == 1
                && matches!(d.digits, 4 | 6)
                && d.check.len() == 52 + CHECK.len()
                && d.failed <= LIMIT
                && TIMEOUTS.contains(&d.minutes),
            "Nieprawidłowy magazyn."
        );
        Ok(Some(d))
    }
    fn save(&mut self, d: Data) -> Result<()> {
        let bytes = dpapi(&serde_json::to_vec(&d)?, true)?;
        ensure!(bytes.len() <= 32 * 1024 * 1024, "Za duży magazyn.");
        let dest = self.dir.join("vault.dat");
        let tmp = self.dir.join(format!("{}.tmp", uuid::Uuid::new_v4()));
        let mut file = fs::File::create_new(&tmp)?;
        let result = (|| -> Result<()> {
            file.write_all(&bytes)?;
            file.sync_all()?;
            drop(file);
            if self.data.is_none() {
                super::move_new(&tmp, &dest)?;
            } else {
                fs::rename(&tmp, &dest)?;
            }
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(tmp);
        }
        result?;
        self.data = Some(d);
        let marker = self.dir.join("vault.initialized");
        if !marker.try_exists()? {
            fs::File::create_new(marker)?.sync_all()?;
        }
        Ok(())
    }
    pub fn configured(&self) -> bool {
        self.data.is_some()
    }
    pub fn active(&self) -> bool {
        self.key.is_some()
    }
    pub fn lock(&mut self) {
        self.key = None;
    }
    pub fn digits(&self) -> usize {
        self.data.as_ref().map_or(6, |d| d.digits)
    }
    pub fn minutes(&self) -> u32 {
        self.data.as_ref().map_or(15, |d| d.minutes)
    }
    pub fn remember(&self) -> bool {
        self.data.as_ref().is_some_and(|d| d.remember)
    }
    pub fn remaining(&self, now: i64) -> i64 {
        self.data
            .as_ref()
            .map_or(0, |d| d.until.saturating_sub(now).max(0))
    }
    fn current(&self) -> Result<Data> {
        let d = self.read()?.context("Brak magazynu.")?;
        ensure!(
            self.key.is_some() && self.data.as_ref().is_some_and(|old| old.check == d.check),
            "Sesja wygasła. Zaloguj się ponownie."
        );
        Ok(d)
    }
    pub fn set_pin(&mut self, pin: &str) -> Result<()> {
        validate(pin)?;
        let _hold = self.guard()?;
        let key = Key::for_vault(pin, None)?;
        let mut d = if self.configured() {
            let mut d = self.current()?;
            let old = self.key.as_ref().context("Zablokowano.")?;
            for entry in d.entries.values_mut() {
                let pass = secret(old, entry)?;
                *entry = key.seal(pass.as_bytes())?;
            }
            d
        } else {
            ensure!(
                self.read()?.is_none(),
                "PIN już ustawiono. Uruchom aplikację ponownie."
            );
            Data {
                version: 1,
                digits: pin.len(),
                check: Vec::new(),
                failed: 0,
                until: 0,
                minutes: 15,
                remember: true,
                entries: BTreeMap::new(),
            }
        };
        d.digits = pin.len();
        d.check = key.seal(CHECK)?;
        self.save(d)?;
        self.key = Some(key);
        Ok(())
    }
    pub fn unlock(&mut self, pin: &str, now: i64) -> Result<()> {
        self.lock();
        let _hold = self.guard()?;
        let mut d = self.read()?.context("Brak magazynu.")?;
        self.data = Some(d.clone());
        ensure!(d.until <= now, "Logowanie tymczasowo zablokowane.");
        if d.until != 0 {
            d.failed = 0;
            d.until = 0;
        }
        ensure!(
            pin.len() == d.digits && pin.bytes().all(|b| b.is_ascii_digit()),
            "Sprawdź długość PIN-u."
        );
        // Persist the attempt before verification so an interrupted login counts.
        d.failed = d.failed.saturating_add(1);
        let left = LIMIT.saturating_sub(d.failed);
        if left == 0 {
            d.until = now.saturating_add(DELAY);
        }
        self.save(d.clone())?;
        let key = Key::for_vault(pin, Some(d.check[8..24].try_into()?))?;
        let valid = key
            .decode(&mut d.check.clone())
            .is_ok_and(|v| v.as_slice() == CHECK);
        ensure!(valid, "Nieprawidłowy PIN. Pozostałe próby: {left}.");
        d.failed = 0;
        d.until = 0;
        self.save(d)?;
        self.key = Some(key);
        Ok(())
    }
    fn update(&mut self, change: impl FnOnce(&mut Data, &Key) -> Result<()>) -> Result<()> {
        let _hold = self.guard()?;
        let mut d = self.current()?;
        change(&mut d, self.key.as_ref().context("Zablokowano.")?)?;
        self.save(d)
    }
    pub fn configure(&mut self, minutes: u32, remember: bool) -> Result<()> {
        ensure!(TIMEOUTS.contains(&minutes), "Nieprawidłowy czas blokady.");
        self.update(|d, _| {
            d.minutes = minutes;
            d.remember = remember;
            Ok(())
        })
    }
    pub fn contains(&self, path: &Path) -> bool {
        self.active()
            && self
                .data
                .as_ref()
                .is_some_and(|d| d.entries.contains_key(path))
    }
    pub fn paths(&self) -> Vec<PathBuf> {
        if self.active()
            && let Some(d) = &self.data
        {
            return d.entries.keys().cloned().collect();
        }
        Vec::new()
    }
    pub fn get(&self, path: &Path) -> Result<Option<Zeroizing<String>>> {
        let key = self.key.as_ref().context("Magazyn jest zablokowany.")?;
        self.data
            .as_ref()
            .and_then(|d| d.entries.get(path))
            .map(|bytes| secret(key, bytes))
            .transpose()
    }
    pub fn put(&mut self, path: &Path, password: &str) -> Result<()> {
        self.update(|d, key| {
            if d.remember || d.entries.contains_key(path) {
                d.entries
                    .insert(path.to_owned(), key.seal(password.as_bytes())?);
            }
            Ok(())
        })
    }
    pub fn relocate(&mut self, from: &Path, to: Option<&Path>) -> Result<()> {
        self.update(|d, _| {
            let moved = d
                .entries
                .keys()
                .filter(|p| p.starts_with(from))
                .cloned()
                .collect::<Vec<_>>();
            for path in moved {
                if let Some(value) = d.entries.remove(&path)
                    && let Some(to) = to
                {
                    let tail = path.strip_prefix(from)?;
                    let next = if tail.as_os_str().is_empty() {
                        to.to_owned()
                    } else {
                        to.join(tail)
                    };
                    d.entries.insert(next, value);
                }
            }
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const PIN: &str = "695128";
    const PASS: &str = "Własne Hasło!734";
    #[test]
    fn protected_local_roundtrip_and_rotation() -> Result<()> {
        let d = tempfile::tempdir()?;
        let root = d.path().to_owned();
        let mut v = Vault::at(root.clone())?;
        assert!(!v.configured());
        assert!(v.set_pin("1111").is_err());
        assert!(v.set_pin("123456").is_err());
        assert!(v.set_pin("78a2").is_err());
        v.set_pin(PIN)?;
        assert_eq!(v.minutes(), 15);
        let path = root.join("Obiekt.nexora");
        v.put(&path, PASS)?;
        let file = fs::read(root.join("vault.dat"))?;
        let raw = dpapi(&file, false)?;
        for s in [PIN, PASS] {
            assert!(!file.windows(s.len()).any(|x| x == s.as_bytes()));
            assert!(!raw.windows(s.len()).any(|x| x == s.as_bytes()));
        }
        let mut other = Vault::at(root.clone())?;
        assert!(other.paths().is_empty() && other.get(&path).is_err());
        other.unlock(PIN, 1000)?;
        assert_eq!(other.get(&path)?.unwrap().as_str(), PASS);
        other.set_pin("5168")?;
        assert!(v.put(&path, "Changed1!").is_err());
        let mut fresh = Vault::at(root.clone())?;
        assert_eq!(fresh.digits(), 4);
        assert!(fresh.unlock("6951", 2000).is_err());
        fresh.unlock("5168", 3000)?;
        assert_eq!(fresh.get(&path)?.unwrap().as_str(), PASS);
        let to = root.join("Drugi.nexora");
        fresh.relocate(&path, Some(&to))?;
        assert!(fresh.get(&path)?.is_none());
        assert_eq!(fresh.get(&to)?.unwrap().as_str(), PASS);
        fresh.configure(1, false)?;
        fresh.relocate(&to, None)?;
        fresh.put(&to, PASS)?;
        assert!(fresh.paths().is_empty());
        fresh.lock();
        assert!(fresh.set_pin("6821").is_err());
        assert!(fresh.get(&path).is_err());
        Ok(())
    }
    #[test]
    fn lockout_survives_restarts_and_damaged_vault_fails_closed() -> Result<()> {
        let d = tempfile::tempdir()?;
        let root = d.path().to_owned();
        let mut v = Vault::at(root.clone())?;
        v.set_pin(PIN)?;
        for n in 1..=5 {
            let mut other = Vault::at(root.clone())?;
            assert!(other.unlock("593761", 0).is_err());
            assert_eq!(other.remaining(0), if n == 5 { 900_000 } else { 0 });
        }
        let mut other = Vault::at(root.clone())?;
        assert!(other.unlock(PIN, 899_999).is_err());
        assert!(!other.active());
        other.unlock(PIN, 900_000)?;
        assert!(other.active());
        assert_eq!(other.data.as_ref().unwrap().failed, 0);
        let file = root.join("vault.dat");
        fs::write(&file, b"broken")?;
        assert!(Vault::at(root.clone()).is_err());
        fs::remove_file(file)?;
        assert!(Vault::at(root).is_err());
        Ok(())
    }
}
