//! Profile skanu: wbudowane OT i IT (niezmienne) oraz profile użytkownika zapisane pod
//! nazwą w „%APPDATA%\nexora-scan\profile\<id>.json”.
//!
//! Profil nigdy nie zawiera community SNMP ani haseł SNMPv3. Zapytania OT zapisują
//! wyłącznie listy portów; same przełączniki zapytań po wczytaniu są zawsze wyłączone.

use super::plan::{Profile, SnmpVersion};
use super::rate::Limits;
use super::tcp;
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub const OT: &str = "ot";
pub const IT: &str = "it";
/// Profil „Własny (niezapisany)”: bufor edycji bez pliku.
pub const UNSAVED: &str = "custom";
pub const MAX_UDP: usize = 256;
pub const MAX_TCP: usize = 4096;

fn one() -> u32 {
    1
}
fn yes() -> bool {
    true
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanProfile {
    #[serde(default = "one")]
    pub v: u32,
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub builtin: bool,
    pub limits: Limits,
    pub tcp_ports: Vec<u16>,
    #[serde(default)]
    pub udp_ports: Vec<u16>,
    #[serde(default = "yes")]
    pub identify: bool,
    #[serde(default)]
    pub assume_up: bool,
    #[serde(default = "yes")]
    pub tcp_ping: bool,
    #[serde(default = "yes")]
    pub dns_names: bool,
    #[serde(default)]
    pub legacy_tls: bool,
    #[serde(default = "yes")]
    pub snmp: bool,
    #[serde(default = "default_versions")]
    pub snmp_versions: Vec<SnmpVersion>,
    /// Porty zapytań OT według klucza (`modbus`, `s7`…). Same zapytania nie są zapisywane.
    #[serde(default)]
    pub ot_ports: BTreeMap<String, Vec<u16>>,
    #[serde(default)]
    pub egress: bool,
    #[serde(default)]
    pub separation: bool,
}

fn default_versions() -> Vec<SnmpVersion> {
    vec![SnmpVersion::V2c]
}

impl ScanProfile {
    fn base(id: &str, name: &str, profile: Profile) -> Self {
        Self {
            v: 1,
            id: id.into(),
            name: name.into(),
            builtin: true,
            limits: profile.limits(),
            tcp_ports: tcp::default_ports(profile),
            udp_ports: Vec::new(),
            identify: true,
            assume_up: false,
            tcp_ping: true,
            dns_names: true,
            legacy_tls: profile == Profile::ItStandard,
            snmp: true,
            snmp_versions: default_versions(),
            ot_ports: BTreeMap::new(),
            egress: false,
            separation: profile == Profile::ItStandard,
        }
    }

    /// Profil limitów dla silnika: OT i IT jak dotąd, pozostałe jako `Custom`.
    pub fn engine(&self) -> Profile {
        match (self.builtin, self.id.as_str()) {
            (true, OT) => Profile::OtSafe,
            (true, IT) => Profile::ItStandard,
            _ => Profile::Custom(self.limits),
        }
    }

    /// Kopia do edycji: nowy identyfikator, nie wbudowany.
    pub fn duplicate(&self, name: &str) -> Self {
        Self {
            id: new_id(name),
            name: name.trim().into(),
            builtin: false,
            ..self.clone()
        }
    }

    /// Sprawdza wartości jak pola profilu „Własny”. Import spoza zakresu jest odrzucany.
    pub fn validate(&self) -> Result<()> {
        ensure!(self.v == 1, "Nieobsługiwana wersja profilu ({}).", self.v);
        let name = self.name.trim();
        ensure!(
            !name.is_empty() && name.chars().count() <= 60,
            "Nazwa profilu musi mieć od 1 do 60 znaków."
        );
        ensure!(
            !self.id.is_empty()
                && self.id.len() <= 80
                && self
                    .id
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-'),
            "Nieprawidłowy identyfikator profilu."
        );
        let l = self.limits;
        if !self.builtin {
            ensure!(
                l.bounded() == l,
                "Limity poza zakresem profilu Własny: {} pakietów/s (1–100), {} hostów (1–32), {} połączeń na host (1–4).",
                l.per_second,
                l.hosts,
                l.per_host
            );
        }
        ensure!(
            (1..=MAX_TCP).contains(&self.tcp_ports.len()) && !self.tcp_ports.contains(&0),
            "Wybierz od 1 do {MAX_TCP} portów TCP."
        );
        ensure!(
            self.udp_ports.len() <= MAX_UDP && !self.udp_ports.contains(&0),
            "Najwyżej {MAX_UDP} portów UDP."
        );
        for (key, ports) in &self.ot_ports {
            ensure!(
                super::plan::OtOptions::default_port(key).is_some(),
                "Nieznane zapytanie OT „{key}”."
            );
            ensure!(
                ports.len() <= 16 && !ports.contains(&0),
                "Za dużo portów zapytania „{key}”."
            );
        }
        Ok(())
    }

    pub fn to_json(&self) -> Result<String> {
        Ok(serde_json::to_string_pretty(self)?)
    }

    /// Odczyt pliku profilu użytkownika. Pola nieznane (np. community) są ignorowane
    /// i nie trafiają do pamięci; profil zawsze jest niewbudowany.
    pub fn from_json(text: &str) -> Result<Self> {
        let mut p: Self = serde_json::from_str(text).context("Plik nie jest profilem skanu.")?;
        p.builtin = false;
        p.name = p.name.trim().into();
        p.tcp_ports.sort_unstable();
        p.tcp_ports.dedup();
        p.udp_ports.sort_unstable();
        p.udp_ports.dedup();
        p.validate()?;
        Ok(p)
    }
}

pub fn builtin_profiles() -> [ScanProfile; 2] {
    [
        ScanProfile::base(OT, "OT", Profile::OtSafe),
        ScanProfile::base(IT, "IT", Profile::ItStandard),
    ]
}

pub fn builtin(id: &str) -> Option<ScanProfile> {
    builtin_profiles().into_iter().find(|p| p.id == id)
}

/// Identyfikator: nazwa bez znaków diakrytycznych, małymi literami, i 6 znaków losowych.
pub fn new_id(name: &str) -> String {
    let mut slug = String::new();
    for c in name.trim().chars().flat_map(char::to_lowercase) {
        let c = match c {
            'ą' => 'a',
            'ć' => 'c',
            'ę' => 'e',
            'ł' => 'l',
            'ń' => 'n',
            'ó' => 'o',
            'ś' => 's',
            'ź' | 'ż' => 'z',
            c => c,
        };
        if c.is_ascii_alphanumeric() {
            slug.push(c);
        } else if !slug.ends_with('-') && !slug.is_empty() {
            slug.push('-');
        }
        if slug.len() >= 40 {
            break;
        }
    }
    let slug = slug.trim_end_matches('-');
    let random = uuid::Uuid::new_v4().simple().to_string();
    if slug.is_empty() {
        format!("profil-{}", &random[..6])
    } else {
        format!("{slug}-{}", &random[..6])
    }
}

/// Katalog profili użytkownika w „%APPDATA%\nexora-scan\profile”.
pub fn dir() -> Option<PathBuf> {
    let base = std::env::var_os("APPDATA").filter(|v| !v.is_empty())?;
    Some(PathBuf::from(base).join("nexora-scan").join("profile"))
}

/// Magazyn profili w danym katalogu (w testach: katalog tymczasowy).
pub struct Library {
    dir: PathBuf,
}

impl Library {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    pub fn user() -> Option<Self> {
        dir().map(Self::new)
    }

    fn path(&self, id: &str) -> PathBuf {
        self.dir.join(format!("{id}.json"))
    }

    pub fn save(&self, profile: &ScanProfile) -> Result<()> {
        if profile.builtin || builtin(&profile.id).is_some() {
            bail!("Profilu wbudowanego nie można zmienić. Użyj „Duplikuj jako własny”.");
        }
        profile.validate()?;
        std::fs::create_dir_all(&self.dir)?;
        let path = self.path(&profile.id);
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, profile.to_json()?)?;
        std::fs::rename(&tmp, &path).context("Nie można zapisać profilu.")?;
        Ok(())
    }

    pub fn delete(&self, id: &str) -> Result<()> {
        ensure!(
            builtin(id).is_none(),
            "Profilu wbudowanego nie można usunąć."
        );
        let path = self.path(id);
        if path.exists() {
            std::fs::remove_file(path)?;
        }
        Ok(())
    }

    /// Profile użytkownika posortowane po nazwie. Uszkodzone pliki są pomijane.
    pub fn load(&self) -> Vec<ScanProfile> {
        let Ok(entries) = std::fs::read_dir(&self.dir) else {
            return Vec::new();
        };
        let mut out: Vec<ScanProfile> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|e| e == "json"))
            .filter_map(|p| std::fs::read_to_string(p).ok())
            .filter_map(|t| ScanProfile::from_json(&t).ok())
            .filter(|p| builtin(&p.id).is_none())
            .collect();
        out.sort_by_key(|p| p.name.to_lowercase());
        out
    }

    /// Import pliku: nowy identyfikator, aby nie nadpisać istniejącego profilu.
    pub fn import(&self, file: &Path) -> Result<ScanProfile> {
        let meta = std::fs::metadata(file)?;
        ensure!(meta.len() <= 256 * 1024, "Plik profilu jest za duży.");
        let text = std::fs::read_to_string(file)?;
        let mut profile = ScanProfile::from_json(&text)?;
        profile.id = new_id(&profile.name);
        self.save(&profile)?;
        Ok(profile)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn custom(name: &str) -> ScanProfile {
        builtin(OT).unwrap().duplicate(name)
    }

    #[test]
    fn builtin_profiles_keep_todays_ports_and_limits() {
        let [ot, it] = builtin_profiles();
        assert_eq!(ot.tcp_ports, tcp::default_ports(Profile::OtSafe));
        assert_eq!(it.tcp_ports, tcp::default_ports(Profile::ItStandard));
        assert_eq!(ot.limits, Profile::OtSafe.limits());
        assert_eq!(it.limits, Profile::ItStandard.limits());
        assert_eq!(ot.engine(), Profile::OtSafe);
        assert_eq!(it.engine(), Profile::ItStandard);
        assert!(ot.validate().is_ok() && it.validate().is_ok());
        let d = tempfile::tempdir().unwrap();
        let lib = Library::new(d.path());
        assert!(lib.save(&ot).is_err());
        let mut fake = custom("x");
        fake.id = OT.into();
        assert!(lib.save(&fake).is_err());
        assert!(lib.delete(IT).is_err());
    }

    #[test]
    fn user_profile_round_trip_has_no_secrets() -> Result<()> {
        let d = tempfile::tempdir()?;
        let lib = Library::new(d.path());
        let mut p = custom("Farma PV – Północ");
        p.ot_ports.insert("modbus".into(), vec![502, 1502]);
        p.udp_ports = vec![161, 47808];
        p.snmp_versions = vec![SnmpVersion::V1, SnmpVersion::V3];
        lib.save(&p)?;
        assert!(p.id.starts_with("farma-pv-polnoc-"), "{}", p.id);
        let loaded = lib.load();
        assert_eq!(loaded, vec![p.clone()]);
        let text = std::fs::read_to_string(d.path().join(format!("{}.json", p.id)))?;
        for secret in [
            "community",
            "public",
            "password",
            "haslo",
            "\"modbus\": true",
        ] {
            assert!(!text.contains(secret), "{secret} w pliku profilu");
        }
        // Pole community w pliku jest ignorowane i nie wraca przy zapisie.
        let injected = text.replacen('{', "{\"community\":\"tajne\",\"modbus\":true,", 1);
        let again = ScanProfile::from_json(&injected)?;
        assert!(!again.to_json()?.contains("tajne"));
        lib.delete(&p.id)?;
        assert!(lib.load().is_empty());
        Ok(())
    }

    #[test]
    fn import_rejects_out_of_range_values() -> Result<()> {
        let d = tempfile::tempdir()?;
        let lib = Library::new(d.path().join("profile"));
        let mut p = custom("Szybki");
        p.limits.per_second = 500;
        let file = d.path().join("szybki.json");
        std::fs::write(&file, serde_json::to_string(&p)?)?;
        let err = lib.import(&file).unwrap_err().to_string();
        assert!(err.contains("500"), "{err}");
        p.limits.per_second = 50;
        p.tcp_ports = vec![];
        std::fs::write(&file, serde_json::to_string(&p)?)?;
        assert!(lib.import(&file).is_err());
        p.tcp_ports = vec![22, 22, 80];
        std::fs::write(&file, serde_json::to_string(&p)?)?;
        let imported = lib.import(&file)?;
        assert_ne!(imported.id, p.id);
        assert_eq!(imported.tcp_ports, [22, 80]);
        assert!(ScanProfile::from_json("{}").is_err());
        assert!(ScanProfile::from_json("nie json").is_err());
        Ok(())
    }

    #[test]
    fn ids_are_slugs_with_random_suffix() {
        let a = new_id("Zakład Łódź / hala 2");
        assert!(a.starts_with("zaklad-lodz-hala-2-"), "{a}");
        assert_eq!(a.len(), "zaklad-lodz-hala-2-".len() + 6);
        assert_ne!(new_id("x"), new_id("x"));
        assert!(new_id("???").starts_with("profil-"));
    }
}
