//! Ustawienia aplikacji zapamiętywane między uruchomieniami w
//! „%APPDATA%\nexora-scan\ustawienia.json” (dawniej „%APPDATA%\Nexora”, przenoszony).
//!
//! Zapytania do sterowników OT i community SNMP nie są
//! zapisywane: po każdym uruchomieniu wracają do bezpiecznych wartości domyślnych.

use super::*;

pub(super) fn path() -> Option<PathBuf> {
    let base = std::env::var_os("APPDATA").filter(|v| !v.is_empty())?;
    let base = PathBuf::from(base);
    let dir = super::state::migrate(&base.join("Nexora"), &base.join("nexora-scan"));
    Some(dir.join("ustawienia.json"))
}

impl App {
    pub(super) fn prefs_json(&self) -> String {
        let mode = match self.mode {
            Mode::Dark => "dark",
            Mode::Light => "light",
            Mode::Contrast => "contrast",
        };
        let scan: serde_json::Value =
            serde_json::from_str(&self.settings_json()).unwrap_or_default();
        serde_json::json!({
            "mode": mode,
            "shell": 3,
            "backup_off":self.backup.off,
            "pinned":self.workspace.pinned,
            "recent":self.workspace.recent,
            "operator": self.operator,
            "wide": self.wide,
            "wizard_off": self.wizard.off,
            "intro_seen": self.intro.seen,
            "notify": !self.audit.notify_off,
            "lang": crate::i18n::current().code(),
            "adapter_widths":self.adapter_widths,
            "root": self.workspace.root,
            "verbose":self.term.verbose,"columns2": self.table_state.widths,"columns3": self.table_state.columns,
            "last_dir": self.last_dir.as_ref().map(|d| d.to_string_lossy().into_owned()),
            "card_name":self.cards.get(self.card).map(|c|c.name.clone()).or_else(||self.adapters.last_name.clone()),
            "card": self.cards.get(self.card).map(|c| c.guid.clone()).or_else(|| self.preferred_card.clone()),
            "scan": scan,
        })
        .to_string()
    }

    /// Wczytuje zapisane ustawienia. Brak pliku albo uszkodzony plik zostawia wartości domyślne.
    pub(super) fn restore_prefs(&mut self, json: &str) {
        let Ok(v) = serde_json::from_str::<serde_json::Value>(json) else {
            return;
        };
        self.mode = match v["mode"].as_str() {
            Some("light") if v["shell"] == 3 => Mode::Light,
            Some("contrast") => Mode::Contrast,
            _ => Mode::Dark,
        };
        self.p = self.mode.palette();
        self.backup.off = v["backup_off"].as_bool().unwrap_or(false);
        self.term.verbose = v["verbose"].as_bool().unwrap_or_default();
        self.adapter_widths = serde_json::from_value::<[f32; 4]>(v["adapter_widths"].clone())
            .ok()
            .filter(|w| {
                w.iter().all(|n| n.is_finite() && *n >= 0. && *n <= 1.)
                    && (w.iter().sum::<f32>() - 1.).abs() < 0.001
            });
        let widths = serde_json::from_value::<[f32; 5]>(v["columns2"].clone())
            .or_else(|_| {
                serde_json::from_value::<[f32; 7]>(v["columns2"].clone())
                    .map(|w| [w[0], w[1], w[2], w[3], w[4]])
            })
            .or_else(|_| {
                serde_json::from_value::<[f32; 7]>(v["columns"].clone())
                    .map(|w| [w[1], w[2], w[3], w[4], w[5]])
            });
        if let Ok(widths) = widths {
            self.table_state.widths = widths.map(|w| w.clamp(super::hosts::MIN_COLUMN, 4096.));
        }
        self.wizard.off = v["wizard_off"].as_bool().unwrap_or(false);
        self.intro.seen = v["intro_seen"].as_bool().unwrap_or(false);
        self.audit.notify_off = !v["notify"].as_bool().unwrap_or(true);
        if let Some(lang) = v["lang"].as_str().and_then(crate::i18n::Lang::parse) {
            crate::i18n::set(lang);
        }
        if let Ok(columns) = serde_json::from_value::<[usize; 5]>(v["columns3"].clone()) {
            let unique: std::collections::BTreeSet<usize> = columns.iter().copied().collect();
            if unique.len() == 5 && columns.iter().all(|c| *c < super::hosts::CATALOG.len()) {
                self.table_state.columns = columns;
            }
        }
        if let Some(o) = v["operator"].as_str() {
            self.operator = o.to_owned();
        }
        self.workspace.pinned = serde_json::from_value(v["pinned"].clone()).unwrap_or_default();
        self.workspace.recent = serde_json::from_value(v["recent"].clone()).unwrap_or_default();
        self.workspace.recent.truncate(workspace::PROJECT_LIMIT);
        self.workspace.root = v["root"].as_str().map(PathBuf::from);
        self.wide = v["shell"] != 3 || v["wide"].as_bool().unwrap_or(true);
        self.last_dir = v["last_dir"]
            .as_str()
            .map(PathBuf::from)
            .filter(|d| d.is_dir());
        self.adapters.last_name = v["card_name"].as_str().map(str::to_owned);
        self.preferred_card = v["card"].as_str().map(str::to_owned);
        if v["scan"].is_object() {
            self.restore_settings(&v["scan"].to_string());
        }
        self.saved_prefs = self.prefs_json();
    }

    pub(super) fn load_prefs(&mut self) {
        let json = path().and_then(|p| std::fs::read_to_string(p).ok());
        let saved_lang = json.as_deref().is_some_and(|j| j.contains("\"lang\""));
        if !saved_lang {
            crate::i18n::set(crate::i18n::system());
        }
        if let Some(json) = json {
            self.restore_prefs(&json);
        }
        self.intro.open = !self.intro.seen;
    }

    /// Zapisuje ustawienia, gdy coś się zmieniło. Wywoływane co klatkę; zapis tylko po zmianie.
    pub(super) fn save_prefs(&mut self) {
        if cfg!(test) {
            return;
        }
        let json = self.prefs_json();
        if json == self.saved_prefs {
            return;
        }
        self.saved_prefs = json;
        let Some(path) = path() else {
            return;
        };
        if let Some(dir) = path.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        // Zapis przez plik tymczasowy, żeby przerwany zapis nie zostawił połowy pliku.
        let tmp = path.with_extension("json.tmp");
        if std::fs::write(&tmp, &self.saved_prefs).is_ok() {
            let _ = std::fs::rename(&tmp, &path);
        }
    }
}
