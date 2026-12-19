//! Szablony obiektów (E1): zestaw segmentów, profil, wymagane pola rejestru zasobów,
//! zmiany ważności reguł i sekcje raportu. Wbudowane są w `assets/templates`, własne
//! w „%APPDATA%\nexora-scan\szablony”. Szablon nie zawiera haseł ani community SNMP.

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::OnceLock,
};

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};

use crate::{
    findings::{self, Severity},
    scan::profiles,
    segments::SegmentKind,
};

pub const META: &str = "template";
const MAX_FILE: u64 = 256 * 1024;
const FIELDS: [&str; 5] = ["owner", "criticality", "function", "eol", "asset_id"];
const SECTIONS: [&str; 5] = ["ustalenia", "plan", "aktywa", "separacja", "zmiany"];

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SegmentPlan {
    pub name: String,
    #[serde(default)]
    pub kind: SegmentKind,
    #[serde(default)]
    pub vlan: Option<u16>,
    #[serde(default)]
    pub ranges_hint: Vec<String>,
    #[serde(default)]
    pub expected_dhcp: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Template {
    pub v: u8,
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub builtin: bool,
    pub profile_id: String,
    #[serde(default)]
    pub segments: Vec<SegmentPlan>,
    #[serde(default)]
    pub separation_test: bool,
    #[serde(default)]
    pub required_asset_fields: Vec<String>,
    /// Reguła → ważność (`critical`…`info`) albo `off`.
    #[serde(default)]
    pub rule_overrides: BTreeMap<String, String>,
    #[serde(default)]
    pub report_sections: Vec<String>,
    #[serde(default)]
    pub extra_tcp_ports: Vec<u16>,
}

impl Template {
    pub fn validate(&self) -> Result<()> {
        ensure!(self.v == 1, "Nieznana wersja szablonu: {}.", self.v);
        ensure!(
            !self.name.trim().is_empty() && self.name.chars().count() <= 80,
            "Nazwa szablonu ma mieć od 1 do 80 znaków."
        );
        ensure!(
            !self.id.is_empty()
                && self
                    .id
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'),
            "Identyfikator szablonu może zawierać tylko litery, cyfry, „-” i „_”."
        );
        ensure!(self.segments.len() <= 32, "Szablon ma za dużo segmentów.");
        for s in &self.segments {
            ensure!(!s.name.trim().is_empty(), "Segment szablonu bez nazwy.");
            ensure!(
                s.vlan.is_none_or(|v| (1..=4094).contains(&v)),
                "VLAN w szablonie poza zakresem 1–4094."
            );
            ensure!(s.ranges_hint.len() <= 16, "Za dużo podpowiedzi zakresów.");
        }
        for f in &self.required_asset_fields {
            ensure!(FIELDS.contains(&f.as_str()), "Nieznane pole rejestru: {f}.");
        }
        for s in &self.report_sections {
            ensure!(
                SECTIONS.contains(&s.as_str()),
                "Nieznana sekcja raportu: {s}."
            );
        }
        for (rule, value) in &self.rule_overrides {
            ensure!(
                findings::rules().contains_key(rule),
                "Nieznana reguła: {rule}."
            );
            ensure!(
                value == "off" || Severity::parse(value).is_some(),
                "Nieznana ważność reguły {rule}: {value}."
            );
        }
        ensure!(
            self.extra_tcp_ports.len() <= 64 && self.extra_tcp_ports.iter().all(|p| *p != 0),
            "Lista dodatkowych portów TCP jest niepoprawna."
        );
        Ok(())
    }

    /// Profil istnieje wśród wbudowanych albo w podanej liście profili użytkownika.
    pub fn profile_exists(&self, user: &[profiles::ScanProfile]) -> bool {
        profiles::builtin(&self.profile_id).is_some()
            || user.iter().any(|p| p.id == self.profile_id)
    }

    /// Zmiany ważności w postaci dla `findings::Context`: `None` wyłącza regułę.
    pub fn overrides(&self) -> BTreeMap<String, Option<Severity>> {
        self.rule_overrides
            .iter()
            .filter_map(|(rule, v)| {
                if v == "off" {
                    Some((rule.clone(), None))
                } else {
                    Some((rule.clone(), Some(Severity::parse(v)?)))
                }
            })
            .collect()
    }

    pub fn from_json(text: &str) -> Result<Self> {
        let t: Self = serde_json::from_str(text).context("To nie jest poprawny szablon.")?;
        t.validate()?;
        Ok(t)
    }

    pub fn to_json(&self) -> Result<String> {
        Ok(serde_json::to_string_pretty(self)?)
    }
}

const BUILTIN: [&str; 7] = [
    include_str!("../assets/templates/zaklad-przemyslowy.json"),
    include_str!("../assets/templates/farma-pv.json"),
    include_str!("../assets/templates/farma-wiatrowa.json"),
    include_str!("../assets/templates/energetyka-podstacja.json"),
    include_str!("../assets/templates/biuro.json"),
    include_str!("../assets/templates/serwerownia-dc.json"),
    include_str!("../assets/templates/siec-domowa.json"),
];

pub fn builtin() -> &'static [Template] {
    static ALL: OnceLock<Vec<Template>> = OnceLock::new();
    ALL.get_or_init(|| {
        BUILTIN
            .iter()
            .filter_map(|t| {
                let mut t = Template::from_json(t).ok()?;
                t.builtin = true;
                Some(t)
            })
            .collect()
    })
}

pub fn find(id: &str, user: &[Template]) -> Option<Template> {
    builtin().iter().chain(user).find(|t| t.id == id).cloned()
}

/// Projekt pamięta kopię szablonu, z którego wystartował.
pub fn project_copy(text: Option<&str>) -> Option<Template> {
    Template::from_json(text?).ok()
}

/// Szablon z bieżącego projektu (E1): segmenty, profil i test separacji. Reguły, pola
/// rejestru i sekcje raportu przechodzą z szablonu, od którego projekt wystartował.
/// Zakresy adresów są tylko podpowiedzią; hasła i community nigdy nie trafiają do szablonu.
pub fn from_project(
    name: &str,
    profile_id: &str,
    segments: &[crate::segments::Segment],
    separation: bool,
    base: Option<&Template>,
) -> Template {
    let name: String = name.trim().chars().take(80).collect();
    Template {
        v: 1,
        id: new_id(&name),
        description: base.map(|b| b.description.clone()).unwrap_or_default(),
        builtin: false,
        profile_id: profile_id.to_owned(),
        segments: segments
            .iter()
            .filter(|s| !s.name.trim().is_empty())
            .take(32)
            .map(|s| SegmentPlan {
                name: s.name.trim().to_owned(),
                kind: s.kind,
                vlan: s.vlan.filter(|v| (1..=4094).contains(v)),
                ranges_hint: s.ranges.iter().take(16).cloned().collect(),
                expected_dhcp: s.expected_dhcp.is_some(),
            })
            .collect(),
        separation_test: separation,
        required_asset_fields: base
            .map(|b| b.required_asset_fields.clone())
            .unwrap_or_default(),
        rule_overrides: base.map(|b| b.rule_overrides.clone()).unwrap_or_default(),
        report_sections: base.map(|b| b.report_sections.clone()).unwrap_or_default(),
        extra_tcp_ports: base.map(|b| b.extra_tcp_ports.clone()).unwrap_or_default(),
        name,
    }
}

pub fn new_id(name: &str) -> String {
    let slug: String = name
        .chars()
        .map(|c| match c.to_lowercase().next().unwrap_or(c) {
            'ą' => 'a',
            'ć' => 'c',
            'ę' => 'e',
            'ł' => 'l',
            'ń' => 'n',
            'ó' => 'o',
            'ś' => 's',
            'ź' | 'ż' => 'z',
            other => other,
        })
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    let slug = slug.trim_matches('-');
    let random = uuid::Uuid::new_v4().simple().to_string();
    if slug.is_empty() {
        format!("szablon-{}", &random[..6])
    } else {
        format!("{slug}-{}", &random[..6])
    }
}

/// „%APPDATA%\nexora-scan\szablony”.
pub fn dir() -> Option<PathBuf> {
    let base = std::env::var_os("APPDATA").filter(|v| !v.is_empty())?;
    Some(PathBuf::from(base).join("nexora-scan").join("szablony"))
}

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

    pub fn save(&self, t: &Template) -> Result<()> {
        if t.builtin || builtin().iter().any(|b| b.id == t.id) {
            bail!("Szablonu wbudowanego nie można zmienić. Zapisz go pod inną nazwą.");
        }
        t.validate()?;
        std::fs::create_dir_all(&self.dir)?;
        let path = self.path(&t.id);
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, t.to_json()?)?;
        std::fs::rename(&tmp, &path).context("Nie można zapisać szablonu.")?;
        Ok(())
    }

    pub fn delete(&self, id: &str) -> Result<()> {
        ensure!(
            !builtin().iter().any(|b| b.id == id),
            "Szablonu wbudowanego nie można usunąć."
        );
        let path = self.path(id);
        if path.exists() {
            std::fs::remove_file(path)?;
        }
        Ok(())
    }

    /// Szablony użytkownika po nazwie. Uszkodzone pliki są pomijane.
    pub fn load(&self) -> Vec<Template> {
        let Ok(entries) = std::fs::read_dir(&self.dir) else {
            return Vec::new();
        };
        let mut out: Vec<Template> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|e| e == "json"))
            .filter_map(|p| std::fs::read_to_string(p).ok())
            .filter_map(|t| Template::from_json(&t).ok())
            .filter(|t| !builtin().iter().any(|b| b.id == t.id))
            .collect();
        out.sort_by_key(|t| t.name.to_lowercase());
        out
    }

    /// Import pliku: nowy identyfikator i znacznik „własny”.
    pub fn import(&self, file: &Path) -> Result<Template> {
        let meta = std::fs::metadata(file)?;
        ensure!(meta.len() <= MAX_FILE, "Plik szablonu jest za duży.");
        let mut t = Template::from_json(&std::fs::read_to_string(file)?)?;
        t.id = new_id(&t.name);
        t.builtin = false;
        self.save(&t)?;
        Ok(t)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_builtin_template_parses_and_points_at_an_existing_profile() {
        assert_eq!(builtin().len(), BUILTIN.len());
        let mut ids = std::collections::BTreeSet::new();
        for t in builtin() {
            assert!(t.builtin);
            assert!(ids.insert(t.id.clone()), "{}", t.id);
            assert!(t.profile_exists(&[]), "{}", t.id);
            assert!(!t.segments.is_empty(), "{}", t.id);
            assert!(t.validate().is_ok());
        }
        let names: Vec<&str> = builtin().iter().map(|t| t.name.as_str()).collect();
        for n in [
            "Zakład przemysłowy",
            "Farma PV",
            "Farma wiatrowa",
            "Energetyka i podstacja",
            "Biuro",
            "Serwerownia i DC",
            "Sieć domowa",
        ] {
            assert!(names.contains(&n), "{n}");
        }
    }

    #[test]
    fn import_rejects_broken_files_and_keeps_good_ones_as_user_templates() -> Result<()> {
        let d = tempfile::tempdir()?;
        let lib = Library::new(d.path().join("szablony"));
        let good = builtin()[0].clone();
        let file = d.path().join("dobry.json");
        std::fs::write(&file, good.to_json()?)?;
        let imported = lib.import(&file)?;
        assert!(!imported.builtin);
        assert_ne!(imported.id, good.id);
        assert_eq!(lib.load().len(), 1);
        for (name, text) in [
            ("smieci.json", "to nie json".to_owned()),
            (
                "regula.json",
                good.to_json()?.replace(
                    "\"rule_overrides\": {}",
                    "\"rule_overrides\": {\"nie_ma\": \"off\"}",
                ),
            ),
            (
                "pole.json",
                good.to_json()?.replace("\"owner\"", "\"hasło\""),
            ),
            (
                "wersja.json",
                good.to_json()?.replace("\"v\": 1", "\"v\": 9"),
            ),
        ] {
            let p = d.path().join(name);
            std::fs::write(&p, text)?;
            assert!(lib.import(&p).is_err(), "{name}");
        }
        assert_eq!(lib.load().len(), 1);
        Ok(())
    }

    #[test]
    fn builtin_templates_are_read_only_and_overrides_translate() -> Result<()> {
        let d = tempfile::tempdir()?;
        let lib = Library::new(d.path());
        assert!(lib.save(&builtin()[0]).is_err());
        assert!(lib.delete(&builtin()[0].id).is_err());
        let home = find("siec-domowa", &[]).context("brak szablonu")?;
        let o = home.overrides();
        assert_eq!(o.get("no_separation"), Some(&None));
        let energy = find("energetyka-podstacja", &[]).context("brak")?;
        assert_eq!(
            energy.overrides().get("remote_tool"),
            Some(&Some(Severity::Critical))
        );
        assert!(find("nie-ma", &[]).is_none());
        Ok(())
    }

    #[test]
    fn project_copy_survives_a_round_trip_and_ignores_garbage() -> Result<()> {
        let t = builtin()[4].clone();
        assert_eq!(project_copy(Some(&t.to_json()?)), Some(t));
        assert!(project_copy(Some("{")).is_none());
        assert!(project_copy(None).is_none());
        Ok(())
    }

    #[test]
    fn project_becomes_a_template_without_secrets() -> Result<()> {
        use crate::segments::Segment;
        let mut ot = Segment::new("OT hala", SegmentKind::Vlan);
        ot.vlan = Some(20);
        ot.ranges = vec!["10.20.0.0/24".into()];
        ot.expected_dhcp = Some("10.20.0.1".into());
        let base = find("farma-pv", &[]).context("brak szablonu")?;
        let t = from_project(
            "  Mój zakład  ",
            profiles::OT,
            &[ot, Segment::new(" ", SegmentKind::Lan)],
            true,
            Some(&base),
        );
        t.validate()?;
        assert_eq!(t.name, "Mój zakład");
        assert!(!t.builtin && t.id.starts_with("moj-zaklad-"));
        assert_eq!(t.segments.len(), 1);
        assert_eq!(t.segments[0].vlan, Some(20));
        assert!(t.segments[0].expected_dhcp);
        assert!(t.separation_test);
        assert_eq!(t.rule_overrides, base.rule_overrides);
        let json = t.to_json()?;
        assert!(!json.contains("community") && !json.contains("password"));
        let dir = tempfile::tempdir()?;
        let lib = Library::new(dir.path());
        lib.save(&t)?;
        assert_eq!(lib.load(), vec![t]);
        Ok(())
    }
}
