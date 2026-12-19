//! Znane podatności z bazy offline (`assets/vulns.tsv`, C5). Aplikacja nie łączy się z
//! Internetem po bazę: plik buduje wydawca skryptem `scripts/build-vulns.ps1`.
//! Dopasowanie po producencie, modelu i wersji oprogramowania jest tylko wskazówką.
use std::cmp::Ordering;
use std::sync::OnceLock;

use regex::Regex;
use uuid::Uuid;

use crate::findings::{Severity, raise_for_kev};
use crate::model::{Host, ObservationKey, Scan};

pub struct Entry {
    vendor: Regex,
    model: Option<Regex>,
    from: String,
    to: String,
    pub cve: String,
    pub cvss: f32,
    pub kev: bool,
    pub title: String,
}

pub fn parse(text: &str) -> Vec<Entry> {
    text.lines()
        .skip(1)
        .filter_map(|line| {
            let c: Vec<&str> = line.split('\t').collect();
            let [vendor, model, from, to, cve, cvss, kev, title] = c[..] else {
                return None;
            };
            Some(Entry {
                vendor: Regex::new(vendor).ok()?,
                model: (!model.is_empty())
                    .then(|| Regex::new(model).ok())
                    .flatten(),
                from: from.to_owned(),
                to: to.to_owned(),
                cve: cve.to_owned(),
                cvss: cvss.parse().ok()?,
                kev: kev == "1",
                title: title.to_owned(),
            })
        })
        .collect()
}

pub fn catalog() -> &'static [Entry] {
    static CATALOG: OnceLock<Vec<Entry>> = OnceLock::new();
    CATALOG.get_or_init(|| parse(include_str!("../assets/vulns.tsv")))
}

fn segments(version: &str) -> Vec<u64> {
    version
        .split(|c: char| !c.is_ascii_digit())
        .filter(|p| !p.is_empty())
        .map(|p| p.parse().unwrap_or(u64::MAX))
        .collect()
}

/// Porównanie wersji po segmentach liczbowych (4.5.2 < 4.10), brakujące segmenty to 0.
pub fn compare_versions(a: &str, b: &str) -> Ordering {
    let (x, y) = (segments(a), segments(b));
    (0..x.len().max(y.len()))
        .map(|i| {
            x.get(i)
                .copied()
                .unwrap_or(0)
                .cmp(&y.get(i).copied().unwrap_or(0))
        })
        .find(|o| *o != Ordering::Equal)
        .unwrap_or(Ordering::Equal)
}

impl Entry {
    pub fn matches(&self, vendor: &str, model: &str, version: &str) -> bool {
        if vendor.trim().is_empty() || !self.vendor.is_match(vendor) {
            return false;
        }
        if let Some(m) = &self.model
            && !m.is_match(model)
        {
            return false;
        }
        if self.from.is_empty() && self.to.is_empty() {
            return true;
        }
        if segments(version).is_empty() {
            return false;
        }
        (self.from.is_empty() || compare_versions(version, &self.from) != Ordering::Less)
            && (self.to.is_empty() || compare_versions(version, &self.to) != Ordering::Greater)
    }

    pub fn severity(&self) -> Severity {
        let base = match self.cvss {
            c if c >= 9.0 => Severity::Critical,
            c if c >= 7.0 => Severity::High,
            c if c >= 4.0 => Severity::Medium,
            _ => Severity::Low,
        };
        raise_for_kev(base, self.kev && base != Severity::Critical)
    }
}

/// Wartość ręczna ma pierwszeństwo przed wykrytą.
fn value(scan: &Scan, host: &Host, manual: &str, key: ObservationKey) -> String {
    if !manual.trim().is_empty() {
        return manual.trim().to_owned();
    }
    scan.observations
        .iter()
        .find(|o| o.host_id == host.id && o.key == key && !o.value.trim().is_empty())
        .map(|o| o.value.trim().to_owned())
        .unwrap_or_default()
}

/// Podatności hostów: (host, CVE, tytuł z dopiskiem, ważność).
pub fn scan(scan: &Scan, hosts: &[Host]) -> Vec<(Uuid, String, String, Severity)> {
    let mut out = Vec::new();
    for host in hosts {
        let vendor = value(scan, host, &host.vendor, ObservationKey::Vendor);
        let model = value(scan, host, &host.model, ObservationKey::Model);
        let version = value(scan, host, &host.firmware, ObservationKey::Firmware);
        for e in catalog() {
            if e.matches(&vendor, &model, &version) {
                out.push((
                    host.id,
                    e.cve.clone(),
                    format!(
                        "{} (CVSS {:.1}{}). Wskazówka: wersja nie potwierdza podatności.",
                        e.title,
                        e.cvss,
                        if e.kev { ", znane nadużycia" } else { "" }
                    ),
                    e.severity(),
                ));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Observation, ScanStatus, Source};

    #[test]
    fn versions_compare_by_numeric_segments() {
        assert_eq!(compare_versions("4.5.2", "4.10"), Ordering::Less);
        assert_eq!(compare_versions("4.10", "4.10.0"), Ordering::Equal);
        assert_eq!(
            compare_versions("V2.0.1-build7", "2.0.1"),
            Ordering::Greater
        );
        assert_eq!(compare_versions("10", "9.9.9"), Ordering::Greater);
    }

    #[test]
    fn the_shipped_catalog_has_ten_valid_sample_entries() {
        assert_eq!(catalog().len(), 10);
        assert!(catalog().iter().all(|e| e.cve.starts_with("TEST-")));
    }

    #[test]
    fn matching_uses_vendor_model_and_version_range() {
        let e = &catalog()[0];
        assert!(e.matches("Przykładowy Producent Sp. z o.o.", "PX-100A", "1.5"));
        assert!(e.matches("przykładowy producent", "PX-100", "1.9.9"));
        assert!(!e.matches("Przykładowy Producent", "PX-100", "2.0"));
        assert!(!e.matches("Przykładowy Producent", "PX-300", "1.5"));
        assert!(!e.matches("Inny", "PX-100", "1.5"));
        assert!(
            !e.matches("Przykładowy Producent", "PX-100", ""),
            "bez wersji brak dopasowania"
        );
    }

    #[test]
    fn open_ended_ranges_and_model_only_entries() {
        let all = catalog().iter().find(|e| e.cve == "TEST-0009").unwrap();
        assert!(all.matches("Testowy", "T-PLC 5", ""));
        let from = catalog().iter().find(|e| e.cve == "TEST-0004").unwrap();
        assert!(from.matches("Przykładowy Producent", "x", "4.10.1"));
        assert!(!from.matches("Przykładowy Producent", "x", "4.9"));
    }

    #[test]
    fn severity_follows_cvss_and_known_exploitation() {
        let sev = |cve: &str| catalog().iter().find(|e| e.cve == cve).unwrap().severity();
        assert_eq!(sev("TEST-0001"), Severity::Critical);
        assert_eq!(sev("TEST-0002"), Severity::High);
        assert_eq!(sev("TEST-0003"), Severity::Medium);
        assert_eq!(sev("TEST-0005"), Severity::Low);
        assert_eq!(sev("TEST-0006"), Severity::Critical, "CVSS 9.0");
    }

    #[test]
    fn scan_prefers_manual_values_and_adds_the_caveat() {
        let mut s = Scan::new(0, ScanStatus::Complete);
        let mut h = Host::new(Uuid::new_v4(), 0);
        for (key, value) in [
            (ObservationKey::Vendor, "Przykładowy Producent"),
            (ObservationKey::Model, "PX-100"),
            (ObservationKey::Firmware, "3.0"),
        ] {
            s.observations.push(Observation {
                host_id: h.id,
                source: Source::Snmp,
                key,
                value: value.into(),
                at: 0,
            });
        }
        assert!(scan(&s, std::slice::from_ref(&h)).is_empty());
        h.firmware = "1.2".into();
        let found = scan(&s, std::slice::from_ref(&h));
        assert_eq!(found.len(), 1);
        assert!(found[0].2.contains("nie potwierdza"));
    }
}
