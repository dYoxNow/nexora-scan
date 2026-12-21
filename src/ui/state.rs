use super::password::Intent;
use super::*;
#[cfg(test)]
use crate::{
    correlate::correlate,
    scan::{Fixture, ScanEvent, replay},
};
use crate::{diff::diff, store::LegacyProject};
use std::fs::OpenOptions;
use std::io::Write;
use std::path::Path;

/// Domyślny folder plików Nexora Scan: „Dokumenty\nexora-scan” bieżącego użytkownika.
/// Folder „Dokumenty\Nexora” z wersji sprzed zmiany nazwy jest przenoszony pod nową nazwę,
/// a gdy przeniesienie się nie uda, program dalej z niego korzysta.
pub(super) fn home_dir() -> Option<PathBuf> {
    let docs = crate::system::documents_dir()?;
    let dir = migrate(&docs.join("Nexora"), &docs.join("nexora-scan"));
    std::fs::create_dir_all(&dir).ok()?;
    Some(dir)
}

/// Przenosi folder pod nową nazwę, jeśli nowego jeszcze nie ma. Zwraca folder do użycia.
pub(super) fn migrate(old: &Path, new: &Path) -> PathBuf {
    if !new.exists() && old.is_dir() && std::fs::rename(old, new).is_err() {
        return old.to_path_buf();
    }
    new.to_path_buf()
}

/// „Review_Hala A_2026-12-17_1627”: czas bez dwukropków, nazwa projektu bez znaków
/// zabronionych w Windows.
pub(super) fn export_file_name(kind: &str, project: &str, time: &str) -> String {
    let stamp: String = time
        .chars()
        .filter_map(|c| match c {
            ' ' | 'T' => Some('_'),
            ':' => None,
            c if c.is_ascii_digit() || c == '-' => Some(c),
            _ => None,
        })
        .collect();
    let project = file_name(project);
    if stamp.is_empty() {
        format!("{kind}_{project}")
    } else {
        format!("{kind}_{project}_{stamp}")
    }
}

/// Logo firmy do raportów: plik „logo-raportu.png” albo „.jpg” w Dokumenty\nexora-scan.
pub(super) fn logo_path() -> Option<PathBuf> {
    let dir = home_dir()?;
    ["png", "jpg"]
        .iter()
        .map(|e| dir.join(format!("logo-raportu.{e}")))
        .find(|p| p.is_file())
}

pub(super) fn load_logo() -> Option<Arc<crate::reports::image::Image>> {
    let bytes = std::fs::read(logo_path()?).ok()?;
    crate::reports::image::Image::decode(&bytes)
        .ok()
        .map(Arc::new)
}

/// Ograniczenia dla nowych nazw w archiwach i na lokalnym dysku.
pub(super) fn check_name(name: &str) -> Result<()> {
    ensure!(
        !name.is_empty() && name.encode_utf16().count() <= 80,
        "Nazwa musi mieć od 1 do 80 znaków."
    );
    ensure!(
        !name.starts_with([' ', '.'])
            && !name.ends_with([' ', '.'])
            && name
                .chars()
                .all(|c| c.is_alphanumeric() || " -_.()[]".contains(c)),
        "Użyj liter, cyfr, spacji i znaków - _ . ( ) [ ]. Nie zaczynaj ani nie kończ spacją lub kropką."
    );
    let stem = name
        .split('.')
        .next()
        .unwrap_or("")
        .trim_end()
        .to_ascii_uppercase();
    let port = stem
        .strip_prefix("COM")
        .or_else(|| stem.strip_prefix("LPT"));
    ensure!(
        !matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
            && !port.is_some_and(|s| s.chars().count() == 1 && "0123456789¹²³".contains(s)),
        "Nazwa zarezerwowana przez Windows."
    );
    Ok(())
}

pub(super) fn check_length(path: &Path) -> Result<()> {
    use std::os::windows::ffi::OsStrExt;
    ensure!(
        std::path::absolute(path)?.as_os_str().encode_wide().count() <= 240,
        "Za długa ścieżka. Skróć nazwę lub wybierz płytszy folder (limit 240 znaków)."
    );
    Ok(())
}

pub(super) fn check_project_name(path: &Path) -> Result<()> {
    check_length(path)?;
    check_name(
        path.file_stem()
            .and_then(|s| s.to_str())
            .context("Nieprawidłowa nazwa projektu.")?,
    )
}

pub(super) fn file_name(text: &str) -> String {
    let clean: String = text
        .chars()
        .map(|c| {
            if c.is_control() || r#"<>:"/\|?*"#.contains(c) {
                ' '
            } else {
                c
            }
        })
        .collect();
    let clean = clean
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .trim_matches(['.', ' '])
        .chars()
        .take(80)
        .collect::<String>();
    let upper = clean.to_uppercase();
    let reserved = matches!(upper.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || (upper.len() == 4
            && (upper.starts_with("COM") || upper.starts_with("LPT"))
            && upper.as_bytes()[3].is_ascii_digit());
    if clean.is_empty() || reserved {
        "nexora-scan".into()
    } else {
        clean
    }
}

/// Dopisuje rozszerzenie, gdy użytkownik go nie podał albo podał inne.
pub(super) fn with_extension(path: PathBuf, ext: &str) -> (PathBuf, bool) {
    if path
        .extension()
        .is_some_and(|e| e.to_string_lossy().eq_ignore_ascii_case(ext))
    {
        return (path, false);
    }
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(".");
    name.push(ext);
    (path.with_file_name(name), true)
}

pub(super) fn filter_label(ext: &str) -> &'static str {
    match ext {
        "nexora" => "Projekt Nexora Scan",
        "pdf" => "Dokument PDF",
        "csv" => "Arkusz CSV",
        "json" => "Dane JSON",
        "zip" => "Archiwum ZIP",
        _ => "Plik",
    }
}

/// Zapis przez plik tymczasowy i zamianę, aby przerwany zapis nie zostawił uszkodzonego pliku.
pub(super) fn write_file(path: &Path, bytes: &[u8], replace: bool) -> Result<()> {
    let parent = path.parent().context("Wybierz folder lokalny.")?;
    crate::system::check_local_input(parent)?;
    ensure!(
        replace || !path.exists(),
        "Plik {} już istnieje. Wybierz inną nazwę.",
        path.display()
    );
    let mut tmp = path.as_os_str().to_os_string();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    let result = (|| -> Result<()> {
        let mut output = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .context("Nie można utworzyć pliku w wybranym folderze.")?;
        output.write_all(bytes)?;
        output.sync_all()?;
        drop(output);
        std::fs::rename(&tmp, path)
            .context("Nie można zastąpić pliku. Czy jest otwarty w innym programie?")?;
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

#[cfg(test)]
pub(super) fn sample(stop: &AtomicBool) -> Result<Vec<Review>> {
    let mut reviews = vec![];
    for f in [Fixture::First, Fixture::Second] {
        let mut rows = vec![];
        let mut services = vec![];
        let mut links = vec![];
        for event in replay(f, stop)? {
            match event {
                ScanEvent::Host(_, o, s) => {
                    rows.extend(o);
                    services.extend(s);
                }
                ScanEvent::Link(l) => links.push(l),
                ScanEvent::Finished(mut scan) => {
                    scan.observations = std::mem::take(&mut rows);
                    scan.services = std::mem::take(&mut services);
                    scan.links = std::mem::take(&mut links);
                    reviews.push(correlate(scan, &reviews, &[]));
                }
            }
        }
        if stop.load(Ordering::Acquire) {
            anyhow::bail!("Anulowano.")
        }
    }
    Ok(reviews)
}

impl Project {
    pub(super) fn read(db: Store, path: PathBuf) -> Result<Self> {
        let site = db.site()?;
        let known = db.hosts()?;
        let mut scans = vec![];
        let mut scan_segments = BTreeMap::new();
        for id in db.scans()? {
            scans.push(Review::new(db.load_scan(id)?, &known));
            let segment =
                crate::segments::of_scan(db.meta(&crate::segments::scan_key(id))?.as_deref());
            scan_segments.insert(id, segment);
        }
        let versions = db.baselines()?;
        let segments = crate::segments::parse(db.meta(crate::segments::META)?.as_deref());
        let visits = crate::visits::parse(db.meta(crate::visits::META)?.as_deref());
        let decisions = db
            .meta_prefix("finding.")?
            .into_iter()
            .filter_map(|(k, v)| {
                Some((
                    k.strip_prefix("finding.")?.to_owned(),
                    serde_json::from_str(&v).ok()?,
                ))
            })
            .collect();
        let actions = crate::actions::Actions::parse(db.meta(crate::actions::META)?.as_deref());
        let template = crate::templates::project_copy(db.meta(crate::templates::META)?.as_deref());
        let removed_hosts = db
            .meta("ui.removed_hosts.v1")?
            .map(|s| serde_json::from_str(&s))
            .transpose()?
            .unwrap_or_default();
        let mut project = Self {
            removed_hosts,
            site,
            path,
            decisions,
            actions,
            db: Some(db),
            scans,
            versions,
            segments,
            visits,
            scan_segments,
            template,
            ..Default::default()
        };
        project.rebuild();
        Ok(project)
    }

    /// Projekt zbudowany z gotowych przeglądów (testy): każdy przegląd jest skanem.
    pub(super) fn normalize(&mut self) {
        if self.scans.is_empty() && !self.reviews.is_empty() {
            self.scans = std::mem::take(&mut self.reviews);
        }
        self.rebuild();
    }

    pub(super) fn segment_of(&self, scan: Uuid) -> Uuid {
        self.scan_segments
            .get(&scan)
            .copied()
            .unwrap_or(crate::segments::MAIN)
    }

    /// Odtwarza wizyty i przeglądy złożone po zmianie skanów lub wizyt.
    pub(super) fn rebuild(&mut self) {
        self.visits = crate::visits::assign(&self.scans, std::mem::take(&mut self.visits));
        let pairs: Vec<(&crate::model::Scan, Uuid)> = self
            .scans
            .iter()
            .map(|r| (&r.scan, self.segment_of(r.scan.id)))
            .collect();
        crate::segments::ensure_main(&mut self.segments, &pairs);
        let mut reviews = Vec::new();
        let mut ids = Vec::new();
        for v in self.visits.iter().filter(|v| !v.scans.is_empty()) {
            let parts: Vec<&Review> = v
                .scans
                .iter()
                .filter_map(|id| self.scans.iter().find(|r| r.scan.id == *id))
                .collect();
            let mut review = crate::visits::merged(v, &parts, |id| self.segment_of(id));
            if let Some(ids) = self.removed_hosts.get(&v.id) {
                review.hosts.retain(|h| !ids.contains(&h.id));
                review
                    .scan
                    .observations
                    .retain(|o| !ids.contains(&o.host_id));
                review
                    .scan
                    .services
                    .retain(|svc| !ids.contains(&svc.host_id));
                review
                    .scan
                    .links
                    .retain(|link| !ids.contains(&link.a_host) && !ids.contains(&link.b_host));
            }
            reviews.push(review);
            ids.push(v.id);
        }
        self.reviews = reviews;
        self.review_visits = ids;
    }

    pub(super) fn visit_at(&self, review: usize) -> Option<&crate::visits::Visit> {
        let id = self.review_visits.get(review)?;
        self.visits.iter().find(|v| v.id == *id)
    }

    /// Zapisuje segmenty, wizyty i przypisania skanów w tabeli meta.
    pub(super) fn save_structure(&mut self) -> Result<()> {
        let Some(db) = self.db.as_mut() else {
            return Ok(());
        };
        if db.is_read_only() {
            return Ok(());
        }
        db.set_meta(
            crate::segments::META,
            &crate::segments::to_json(&self.segments),
        )?;
        db.set_meta(crate::visits::META, &crate::visits::to_json(&self.visits))?;
        if let Some(t) = &self.template {
            db.set_meta(crate::templates::META, &t.to_json()?)?;
        }
        for (scan, segment) in &self.scan_segments {
            if *segment != crate::segments::MAIN {
                let key = crate::segments::scan_key(*scan);
                if db.meta(&key)?.as_deref() != Some(segment.to_string().as_str()) {
                    db.set_meta(&key, &segment.to_string())?;
                }
            }
        }
        Ok(())
    }
    #[cfg(test)]
    pub(super) fn sample() -> Result<Self> {
        Ok(Self {
            site: "Zakład testowy".into(),
            path: PathBuf::new(),
            db: None,
            reviews: sample(&AtomicBool::new(false))?,
            versions: vec![],
            ..Default::default()
        })
    }
    pub(super) fn locked(&self) -> bool {
        self.db.as_ref().is_some_and(Store::is_read_only)
    }
    #[cfg(test)]
    pub(super) fn simulated(&self) -> bool {
        self.reviews
            .first()
            .is_some_and(|r| r.scan.iface_guid == "TEST")
    }
}

impl App {
    pub(super) fn replace(&mut self, project: Project) {
        if let Some(key) = project.db.as_ref().and_then(Store::session_key) {
            self.workspace.keys.insert(project.path.clone(), key);
        } else {
            self.workspace.keys.remove(&project.path);
        }
        self.project = project;
        self.project.normalize();
        self.ot = OtOptions::default();
        self.ot_ports.clear();
        self.history.clear();
        self.legacy = None;
        self.current = self.project.reviews.len().saturating_sub(1);
        self.previous = self.current.checked_sub(1);
        self.reversed = false;
        self.workspace
            .project(&self.project.path, !self.project.reviews.is_empty());
        self.last = None;
        let filters = self
            .project
            .db
            .as_ref()
            .and_then(|db| db.meta("ui.filters").ok().flatten())
            .unwrap_or_default();
        self.filters.restore(&filters);
        self.reset_board();
        let terminal = self
            .project
            .db
            .as_ref()
            .and_then(|db| db.meta("ui.terminal").ok().flatten());
        self.term.restore(terminal.as_deref());
        self.table_state.removal = None;
        self.table_state.collapse();
        self.view = View::L3;
        self.pending = None;
        self.message.clear();
        self.dirty = Dirty::default();
        self.host_edits.clear();

        self.edited = None;
        self.saved_at = None;
        if let Some(db) = &self.project.db {
            self.autosave = db.meta("ui.autosave").ok().flatten().as_deref() != Some("0");
            if let Some(json) = db.meta("ui.scan").ok().flatten() {
                self.restore_settings(&json);
            }
        }
        if let Some(json) = self
            .project
            .db
            .as_ref()
            .and_then(|db| db.meta("ui.compare").ok().flatten())
        {
            self.restore_pair(&json);
        }
        if let Some(dir) = self.project.path.parent().filter(|d| d.is_dir()) {
            self.last_dir = Some(dir.to_path_buf());
        }
        self.refresh();
    }
    pub(super) fn refresh(&mut self) {
        if let Some(search) = &mut self.search {
            search.dirty = true;
        }
        self.workspace.host_width = None;
        self.rows.clear();
        self.map = Map::default();
        self.delta = Changes::default();
        for pair in self.project.reviews.windows(2).skip(self.history.len()) {
            self.history.push(diff(&pair[0], &pair[1]));
        }
        self.deviations = Changes::default();
        let Some(now) = self.project.reviews.get(self.current) else {
            return;
        };
        if let Some(b) = self.project.versions.last() {
            match b.compare(now) {
                Ok(d) => self.deviations = d,
                Err(err) => self.message = err.to_string(),
            }
        }
        let mut historical = Vec::new();
        let mut occupied = BTreeSet::new();
        if let Some(prev) = self.previous.and_then(|i| self.project.reviews.get(i)) {
            self.delta = if self.previous == self.current.checked_sub(1) {
                self.history[self.current - 1].clone()
            } else {
                diff(prev, now)
            };
            if let Some(removed) = self
                .project
                .review_visits
                .get(self.current)
                .and_then(|v| self.project.removed_hosts.get(v))
            {
                // A manual removal must not bring an older occupant of the same address back.
                if let Some(visit) = self.project.visit_at(self.current) {
                    for r in self
                        .project
                        .scans
                        .iter()
                        .filter(|r| visit.scans.contains(&r.scan.id))
                    {
                        let segment = self.project.segment_of(r.scan.id);
                        for o in &r.scan.observations {
                            if o.key == crate::model::ObservationKey::Ip
                                && removed.contains(&o.host_id)
                                && let Ok(ip) = o.value.parse::<std::net::IpAddr>()
                            {
                                occupied.insert((segment, ip));
                            }
                        }
                    }
                }
                self.delta.missing.retain(|id| !removed.contains(id));
                self.delta.unchecked.retain(|id| !removed.contains(id));
            }
            let mut gone = hosts::rows(prev, &self.delta);
            gone.retain(|row| {
                self.delta.missing.contains(&row.h.id) || self.delta.unchecked.contains(&row.h.id)
            });
            historical = gone;
        }
        self.map = Map::from_review(now);
        self.rows = hosts::rows(now, &self.delta);
        hosts::append_history(&mut self.rows, historical, occupied);
        self.fill_audit_columns();
        self.table_state.sort(&mut self.rows);
    }

    pub(super) fn open(&mut self, path: PathBuf) -> Result<()> {
        match Store::open(&path) {
            Ok(db) => self.replace(Project::read(db, path)?),
            Err(err) => {
                if err
                    .downcast_ref::<LegacyProject>()
                    .is_some_and(LegacyProject::can_import)
                {
                    self.legacy = Some(path);
                }
                return Err(err);
            }
        }
        Ok(())
    }

    pub(super) fn create(&mut self, legacy: Option<PathBuf>) -> Result<()> {
        ensure!(
            self.project.db.is_some() || self.project.reviews.is_empty(),
            "Najpierw zapisz bieżące wyniki (Ctrl+S)."
        );
        self.flush()?;
        if self.workspace.root.is_some() {
            return self.begin_local("Nowy obiekt".into(), Intent::New(legacy));
        }
        let Some((path, _)) = self.ask_save("Nowy obiekt", "nexora") else {
            return Ok(());
        };
        self.prompt(path, Intent::New(legacy))
    }
    pub(super) fn create_protected(
        &mut self,
        path: PathBuf,
        legacy: Option<PathBuf>,
        password: &str,
    ) -> Result<()> {
        let site = path
            .file_stem()
            .unwrap_or_default()
            .to_string_lossy()
            .to_string();
        let mut db = Store::draft(&site)?;
        if let Some(source) = legacy {
            db.import_legacy(&source)?;
        }
        self.replace(Project::read(db.protect(&path, password)?, path)?);
        self.legacy = None;
        self.wizard.start(0);
        Ok(())
    }

    pub(super) fn copy_project(&mut self) -> Result<()> {
        if self.project.db.is_none() {
            return Ok(());
        };
        self.flush()?;
        let name = format!("{} - kopia", self.project.site);
        if self.workspace.root.is_some() {
            return self.begin_local(name, Intent::Copy);
        }
        let Some((path, _)) = self.ask_save(&name, "nexora") else {
            return Ok(());
        };
        self.prompt(path, Intent::Copy)
    }
    pub(super) fn copy_protected(&mut self, path: PathBuf, password: &str) -> Result<()> {
        let mut copy = self
            .project
            .db
            .as_ref()
            .context("Brak projektu.")?
            .duplicate()?;
        if let Some(r) = &self.pending {
            copy.save_scan(&r.scan, &r.hosts)?;
        }
        self.replace(Project::read(copy.protect(&path, password)?, path)?);
        Ok(())
    }

    pub(super) fn switch_project(&mut self, path: PathBuf) -> Result<()> {
        ensure!(
            self.project.db.is_some() || self.project.reviews.is_empty(),
            "Najpierw zapisz bieżące wyniki (Ctrl+S)."
        );
        self.flush()?;
        let external = self.external_project(&path)?;
        if Store::requires_password(&path)? {
            if external {
                return self.prompt(path, Intent::Open);
            }
            if let Some(key) = self.workspace.keys.get(&path).cloned() {
                if let Ok(db) = Store::resume(&path, key) {
                    self.replace(Project::read(db, path)?);
                    return Ok(());
                }
                self.workspace.keys.remove(&path);
            }
            if let Some(v) = &self.security.vault
                && v.contains(&path)
            {
                if let Ok(Some(pass)) = v.get(&path)
                    && let Ok(db) = Store::unlock(&path, &pass)
                {
                    self.security.rejected.remove(&path);
                    self.replace(Project::read(db, path)?);
                    return Ok(());
                }
                self.security.rejected.insert(path.clone());
            }
            return self.prompt(path, Intent::Open);
        }
        if external {
            let db = match Store::open(&path) {
                Ok(db) => db,
                Err(err)
                    if err
                        .downcast_ref::<LegacyProject>()
                        .is_some_and(LegacyProject::can_import) =>
                {
                    let mut db =
                        Store::draft(&path.file_stem().unwrap_or_default().to_string_lossy())?;
                    db.import_legacy(&path)?;
                    db
                }
                Err(err) => return Err(err),
            };
            return self.begin_import(path, db, "", None);
        }
        self.open(path)?;
        if let Some(db) = self.project.db.as_mut() {
            db.make_read_only();
        }
        self.message =
            "Starszy projekt bez szyfrowania. Wybierz „Zapisz kopię”, aby zabezpieczyć go hasłem."
                .into();
        Ok(())
    }

    pub(super) fn open_dialog(&mut self) -> Result<()> {
        if let Some(path) = self.ask_open("Projekt Nexora Scan", &["nexora"]) {
            self.switch_project(path)?;
        }
        Ok(())
    }

    /// Okno zapisu: domyślnie „Dokumenty\nexora-scan”, filtr i rozszerzenie zgodne z formatem.
    /// Drugi element mówi, czy wolno zastąpić istniejący plik (użytkownik potwierdził go w oknie).
    pub(super) fn ask_save(&mut self, name: &str, ext: &str) -> Option<(PathBuf, bool)> {
        let mut suggested = file_name(name);
        if ext == "nexora" {
            suggested.retain(|c| c.is_alphanumeric() || " -_.()[]".contains(c));
            suggested = suggested.trim_matches([' ', '.']).to_owned();
            if check_name(&suggested).is_err() {
                suggested = "Projekt".into();
            }
        }
        let mut dialog = rfd::FileDialog::new()
            .set_title("Zapisz jako")
            .add_filter(filter_label(ext), &[ext])
            .set_file_name(format!("{suggested}.{ext}"));
        let dir = if ext == "nexora" {
            self.workspace.destination().or_else(|| self.start_dir())
        } else {
            self.start_dir()
        };
        if let Some(dir) = dir {
            dialog = dialog.set_directory(dir);
        }
        let path = dialog.save_file()?;
        if let Some(dir) = path.parent() {
            self.last_dir = Some(dir.to_path_buf());
        }
        let (path, changed) = with_extension(path, ext);
        Some((path, !changed))
    }

    pub(super) fn ask_open(&mut self, label: &str, exts: &[&str]) -> Option<PathBuf> {
        let mut dialog = rfd::FileDialog::new().add_filter(label, exts);
        let dir = if exts == ["nexora"] {
            self.workspace.destination().or_else(|| self.start_dir())
        } else {
            self.start_dir()
        };
        if let Some(dir) = dir {
            dialog = dialog.set_directory(dir);
        }
        let path = dialog.pick_file()?;
        if let Some(dir) = path.parent() {
            self.last_dir = Some(dir.to_path_buf());
        }
        Some(path)
    }

    pub(super) fn pick_logo(&mut self) -> Result<()> {
        let Some(path) = self.ask_open("Obraz PNG lub JPEG", &["png", "jpg", "jpeg"]) else {
            return Ok(());
        };
        let bytes = std::fs::read(&path)?;
        ensure!(
            bytes.len() <= 8 * 1024 * 1024,
            "Logo może mieć najwyżej 8 MB."
        );
        let image = crate::reports::image::Image::decode(&bytes)?;
        let ext = match image {
            crate::reports::image::Image::Jpeg { .. } => "jpg",
            crate::reports::image::Image::Raw { .. } => "png",
        };
        let dir = home_dir().context("Brak folderu Dokumenty\\nexora-scan.")?;
        self.remove_logo()?;
        write_file(&dir.join(format!("logo-raportu.{ext}")), &bytes, true)?;
        let (w, h) = image.size();
        self.message = format!("Logo raportu: {w}×{h} px.");
        Ok(())
    }

    pub(super) fn remove_logo(&mut self) -> Result<()> {
        while let Some(path) = logo_path() {
            std::fs::remove_file(path)?;
        }
        self.message = "Usunięto logo raportu.".into();
        Ok(())
    }

    fn start_dir(&self) -> Option<PathBuf> {
        self.last_dir
            .clone()
            .filter(|d| d.is_dir())
            .or_else(home_dir)
    }

    /// Domyślna nazwa eksportu: „Obiekt - rodzaj RRRR-MM-DD”.
    /// Nazwa eksportu: „{Rodzaj}_{Projekt}_{rrrr-mm-dd_ggmm}” z czasem przeglądu.
    pub(super) fn export_name(&self, kind: &str) -> String {
        let project = self
            .project
            .path
            .file_stem()
            .map(|s| s.to_string_lossy().to_string())
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| self.project.site.clone());
        let time = self
            .project
            .reviews
            .get(self.current)
            .map(|r| crate::domain::local(r.scan.started))
            .unwrap_or_default();
        let project = if kind == "Hosts" {
            format!("{}_{}", project, self.filters.export_label())
        } else {
            project
        };
        export_file_name(kind, &project, &time)
    }

    /// Eksporty są dostępne dopiero po zapisaniu projektu na dysk.
    pub(super) fn can_export(&self) -> bool {
        self.project.db.is_some()
    }

    pub(super) fn export(&mut self, name: &str, ext: &str, bytes: &[u8]) -> Result<()> {
        let Some((path, replace)) = self.ask_save(name, ext) else {
            self.message = "Anulowano zapis.".into();
            return Ok(());
        };
        write_file(&path, bytes, replace)?;
        self.message = format!("Zapisano {}", path.display());
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn show_sample(&mut self) -> Result<()> {
        self.replace(Project::sample()?);
        Ok(())
    }
    /// Ctrl+S: pierwszy zapis tworzy plik projektu, kolejne zapisują zmiany opisu i ustawień.
    pub(super) fn save_project(&mut self) -> Result<()> {
        if self.project.locked() {
            return self.copy_project();
        }
        if self.project.db.is_some() {
            self.flush()?;
            self.message = "Zapisano zmiany projektu.".into();
            return Ok(());
        }
        let name = if self.project.site.trim().is_empty() {
            "Obiekt".to_owned()
        } else {
            self.project.site.trim().to_owned()
        };
        if self.workspace.root.is_some() {
            return self.begin_local(name, Intent::Save);
        }
        let Some((path, _)) = self.ask_save(&name, "nexora") else {
            return Ok(());
        };
        self.prompt(path, Intent::Save)
    }
    pub(super) fn save_protected(&mut self, path: PathBuf, password: &str) -> Result<()> {
        let site = if self.project.site.trim().is_empty() {
            path.file_stem()
                .unwrap_or_default()
                .to_string_lossy()
                .to_string()
        } else {
            self.project.site.trim().to_owned()
        };
        let mut db = Store::draft(&site)?;
        for r in &self.project.reviews {
            db.save_scan(&r.scan, &r.hosts)?;
        }
        let mut parent = None;
        for b in &self.project.versions {
            db.save_baseline(b, parent)?;
            parent = Some(b.id);
        }
        db.set_meta("ui.scan", &self.settings_json())?;
        db.set_meta("ui.filters", &self.filters.json()?)?;
        if let Some(data) = self.pair_json() {
            db.set_meta("ui.compare", &data)?;
        }
        for (key, json) in self.board.entries()? {
            db.set_meta(&key, &json)?;
        }
        db.set_meta("ui.terminal", &self.term.json())?;
        let page = self.active_section();
        let selected = self.table_state.selected;
        self.replace(Project::read(db.protect(&path, password)?, path)?);

        self.jump(page);
        self.table_state.selected = selected;
        self.refresh();
        self.message = format!("Zapisano projekt „{site}”. Autozapis jest teraz dostępny.");
        Ok(())
    }

    /// Zapisuje oczekujące zmiany (nazwa obiektu, opis hosta, ustawienia skanu) w pliku projektu.
    pub(super) fn flush(&mut self) -> Result<()> {
        self.edited = None;
        if !self.dirty.any() || self.project.db.is_none() || self.project.locked() {
            return Ok(());
        }
        let dirty = self.dirty;
        let settings = self.settings_json();
        let db = self.project.db.as_mut().context("Brak projektu.")?;
        if dirty.site {
            let site = self.project.site.trim();
            if !site.is_empty() {
                db.set_site(site)?;
            }
        }
        if dirty.settings {
            db.set_meta("ui.scan", &settings)?;
        }
        if dirty.terminal {
            db.set_meta("ui.terminal", &self.term.json())?;
        }
        if dirty.host {
            self.save_host_edits()?;
        }
        if dirty.map {
            self.save_maps(false)?;
        }
        self.dirty = Dirty::default();
        self.saved_at = Some(crate::domain::local(crate::domain::now()));
        Ok(())
    }

    /// Autozapis: 1,5 s po ostatniej zmianie albo przy zamykaniu okna.
    pub(super) fn autosave_tick(&mut self, ctx: &egui::Context) {
        if !self.autosave || self.project.db.is_none() || !self.dirty.any() {
            return;
        }
        let closing = ctx.input(|i| i.viewport().close_requested());
        let due = self
            .edited
            .is_none_or(|t| t.elapsed() >= std::time::Duration::from_millis(1500));
        let typing = ctx.memory(|m| m.focused().is_some()) && !closing;
        if closing || (due && !typing) || self.edited.is_some_and(|t| t.elapsed().as_secs() >= 10) {
            self.action(Self::flush);
        } else {
            ctx.request_repaint_after(std::time::Duration::from_millis(500));
        }
    }

    pub(super) fn touch(&mut self, what: impl FnOnce(&mut Dirty)) {
        what(&mut self.dirty);
        self.edited = Some(std::time::Instant::now());
    }

    pub(super) fn set_autosave(&mut self, on: bool) {
        self.autosave = on;
        if let Some(db) = self.project.db.as_mut()
            && !db.is_read_only()
        {
            let _ = db.set_meta("ui.autosave", if on { "1" } else { "0" });
        }
        if on {
            self.action(Self::flush);
        }
    }

    /// Zapisuje opisy hostów zmienione w panelu szczegółów.
    pub(super) fn save_host_edits(&mut self) -> Result<()> {
        if let Some(db) = &mut self.project.db {
            for host in self.host_edits.values() {
                db.edit_host(host)?;
            }
        }
        self.host_edits.clear();
        self.dirty.host = false;
        if self.project.db.is_none() {
            self.message =
                "Zapisano opis hosta w wynikach. Zapisz projekt, aby zachować go na dysku.".into();
        }
        Ok(())
    }

    /// Odświeża widoki także wtedy, gdy autozapis jest wyłączony.
    pub(super) fn apply_host(&mut self, h: &Host) {
        if let Some(search) = &mut self.search {
            search.dirty = true;
        }
        for r in self
            .project
            .reviews
            .iter_mut()
            .chain(&mut self.project.scans)
        {
            if let Some(old) = r.hosts.iter_mut().find(|old| old.id == h.id) {
                old.copy_description(h);
            }
        }
        self.refresh();
    }
}
