use super::*;
use crate::{domain::now, scan::profiles as scan_profiles, system, templates};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io::{Read, Write},
    path::Path,
    time::{Duration, Instant},
};
use time::{Date, OffsetDateTime, UtcOffset};
const MAGIC: &[u8; 8] = b"NXBAK\x01\r\n";
const MAX_META: u64 = 16 * 1024 * 1024;
const MAX_LOGO: u64 = 8 * 1024 * 1024;
#[derive(Serialize, Deserialize)]
struct Snapshot {
    created: i64,
    prefs: Value,
    folders: Vec<PathBuf>,
    projects: Vec<PathBuf>,
    profiles: Vec<String>,
    templates: Vec<String>,
}
struct Source {
    root: PathBuf,
    prefs: Value,
    logo: Option<PathBuf>,
    data: PathBuf,
}
fn relative(path: &Path, file: bool) -> Result<()> {
    let raw = path.to_str().context("Nieprawidłowa ścieżka.")?;
    ensure!(
        !raw.is_empty() && raw.len() <= 1024,
        "Błędna długość ścieżki."
    );
    let mut parts = raw.split(['\\', '/']).peekable();
    while let Some(part) = parts.next() {
        if file && parts.peek().is_none() {
            let name = part
                .strip_suffix(".nexora")
                .or_else(|| {
                    part.get(..part.len().saturating_sub(7))
                        .filter(|_| part.to_ascii_lowercase().ends_with(".nexora"))
                })
                .context("Nieprawidłowe rozszerzenie.")?;
            state::check_name(name)?;
        } else {
            state::check_name(part)?;
        }
    }
    Ok(())
}
impl Snapshot {
    fn validate(&self) -> Result<()> {
        ensure!(
            self.prefs["shell"] == 3 && self.prefs["scan"].is_object(),
            "Nieobsługiwana wersja ustawień."
        );
        ensure!(
            self.projects.len() + self.folders.len() <= 50000,
            "Za dużo pozycji w kopii."
        );
        let mut names = BTreeSet::new();
        for path in &self.folders {
            relative(path, false)?;
        }
        for path in &self.projects {
            relative(path, true)?;
            ensure!(
                names.insert(path.file_stem().unwrap().to_string_lossy().to_lowercase()),
                "Powtórzona nazwa projektu w kopii."
            );
        }
        for item in &self.profiles {
            let v = scan_profiles::ScanProfile::from_json(item)?;
            state::check_name(&v.id)?;
            ensure!(
                scan_profiles::builtin(&v.id).is_none(),
                "Nieprawidłowy profil."
            );
        }
        for item in &self.templates {
            let v = templates::Template::from_json(item)?;
            state::check_name(&v.id)?;
            ensure!(
                !templates::builtin().iter().any(|t| t.id == v.id),
                "Nieprawidłowy szablon."
            );
        }
        Ok(())
    }
    fn capture(src: &Source) -> Result<Self> {
        system::check_local_input(&src.root)?;
        let mut dirs = vec![src.root.clone()];
        let mut folders = vec![];
        let mut projects = vec![];
        while let Some(dir) = dirs.pop() {
            for (path, is_dir) in workspace::children(&dir)? {
                let rel = path.strip_prefix(&src.root)?.to_owned();
                if is_dir {
                    dirs.push(path);
                    folders.push(rel);
                } else {
                    projects.push(rel);
                }
            }
        }
        let mut prefs = src.prefs.clone();
        for k in ["root", "last_dir", "card", "card_name", "backup_off"] {
            prefs.as_object_mut().unwrap().remove(k);
        }
        for k in ["recent", "pinned"] {
            let list: Vec<PathBuf> = serde_json::from_value(prefs[k].take()).unwrap_or_default();
            prefs[k] = serde_json::to_value(
                list.iter()
                    .filter_map(|x| x.strip_prefix(&src.root).ok())
                    .collect::<Vec<_>>(),
            )?;
        }
        let snap = Self {
            created: now(),
            prefs,
            folders,
            projects,
            profiles: scan_profiles::Library::new(src.data.join("profile"))
                .load()
                .iter()
                .map(|x| x.to_json())
                .collect::<Result<_>>()?,
            templates: templates::Library::new(src.data.join("szablony"))
                .load()
                .iter()
                .map(|x| x.to_json())
                .collect::<Result<_>>()?,
        };
        snap.validate()?;
        Ok(snap)
    }
}
fn number(input: &mut impl Read) -> Result<u64> {
    let mut b = [0; 8];
    input.read_exact(&mut b)?;
    Ok(u64::from_le_bytes(b))
}
fn chunk(input: &mut impl Read, max: u64) -> Result<Vec<u8>> {
    let size = number(input)?;
    ensure!(size <= max, "Zbyt duża sekcja archiwum.");
    let mut bytes = vec![0; size as usize];
    input.read_exact(&mut bytes)?;
    Ok(bytes)
}
fn header(input: &mut impl Read) -> Result<Snapshot> {
    let mut prefix = [0; 8];
    input.read_exact(&mut prefix)?;
    ensure!(
        &prefix == MAGIC,
        "To nie jest obsługiwana kopia Nexora Scan."
    );
    let s: Snapshot = serde_json::from_slice(&chunk(input, MAX_META)?)?;
    s.validate()?;
    Ok(s)
}
fn digest(file: &mut File, size: u64) -> Result<[u8; 32]> {
    use std::io::Seek;
    file.rewind()?;
    let mut h = Sha256::new();
    ensure!(
        std::io::copy(&mut file.take(size), &mut h)? == size,
        "Niepełna kopia."
    );
    Ok(h.finalize().into())
}
fn create(src: &Source, out: &Path) -> Result<usize> {
    system::check_local_input(out.parent().context("Brak folderu.")?)?;
    ensure!(!out.try_exists()?, "Wybierz nową nazwę pliku kopii.");
    let snap = Snapshot::capture(src)?;
    let meta = serde_json::to_vec(&snap)?;
    ensure!(meta.len() as u64 <= MAX_META, "Zbyt duży zestaw ustawień.");
    let logo = if let Some(path) = &src.logo {
        system::check_local_input(path)?;
        ensure!(path.metadata()?.len() <= MAX_LOGO, "Zbyt duże logo.");
        fs::read(path)?
    } else {
        vec![]
    };
    if !logo.is_empty() {
        crate::reports::image::Image::decode(&logo)?;
    }
    let tmp = out.with_extension(format!("{}.tmp", Uuid::new_v4()));
    let mut file = File::options()
        .read(true)
        .write(true)
        .create_new(true)
        .open(&tmp)?;
    let result = (|| -> Result<usize> {
        file.write_all(MAGIC)?;
        for data in [&meta, &logo] {
            file.write_all(&(data.len() as u64).to_le_bytes())?;
            file.write_all(data)?;
        }
        for path in &snap.projects {
            let full = src.root.join(path);
            system::check_local_input(&full)?;
            // Allow the application to atomically replace a project while we read its old version.
            use std::io::Seek;
            use std::os::windows::fs::OpenOptionsExt;
            use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_DELETE, FILE_SHARE_READ};
            let mut input = File::options()
                .read(true)
                .share_mode(FILE_SHARE_READ | FILE_SHARE_DELETE)
                .open(&full)?;
            let mut prefix = [0; 8];
            input.read_exact(&mut prefix)?;
            input.rewind()?;
            let len = input.metadata()?.len();
            ensure!(
                len > 52 && &prefix == system::project_crypto::MAGIC,
                "Zabezpiecz hasłem projekt {} przed wykonaniem kopii.",
                path.display()
            );
            file.write_all(&len.to_le_bytes())?;
            ensure!(
                std::io::copy(&mut input, &mut file)? == len,
                "Projekt zmienił się w czasie zapisu."
            );
        }
        let size = file.metadata()?.len();
        let sum = digest(&mut file, size)?;
        file.write_all(&sum)?;
        file.sync_all()?;
        drop(file);
        system::move_new(&tmp, out)?;
        Ok(snap.projects.len())
    })();
    if result.is_err() {
        let _ = fs::remove_file(tmp);
    }
    result
}
struct Restored {
    snap: Snapshot,
    root: PathBuf,
    logo: Vec<u8>,
}
fn extract(path: &Path, parent: &Path) -> Result<Restored> {
    use std::io::Seek;
    system::check_local_input(path)?;
    system::check_local_input(parent)?;
    let mut file = system::open_shared_read(path)?;
    let len = file
        .metadata()?
        .len()
        .checked_sub(32)
        .context("Kopia jest niepełna.")?;
    let sum = digest(&mut file, len)?;
    let mut expected = [0; 32];
    file.read_exact(&mut expected)?;
    ensure!(expected == sum, "Suma kontrolna kopii jest niepoprawna.");
    file.rewind()?;
    let snap = header(&mut file)?;
    let logo = chunk(&mut file, MAX_LOGO)?;
    if !logo.is_empty() {
        crate::reports::image::Image::decode(&logo)?;
    }
    let id = Uuid::new_v4();
    let tmp = parent.join(format!(".nexora-{id}"));
    let root = parent.join(format!(
        "Nexora-{}-{}",
        crate::domain::day(now()),
        &id.to_string()[..8]
    ));
    fs::create_dir(&tmp)?;
    let result = (|| -> Result<Restored> {
        for dir in &snap.folders {
            fs::create_dir_all(tmp.join(dir))?;
        }
        for rel in &snap.projects {
            let dest = tmp.join(rel);
            state::check_project_name(&root.join(rel))?;
            fs::create_dir_all(dest.parent().unwrap())?;
            let n = number(&mut file)?;
            ensure!(
                n > 52 && n <= len.saturating_sub(file.stream_position()?),
                "Uszkodzony projekt w kopii."
            );
            let mut target = File::create_new(&dest)?;
            ensure!(
                std::io::copy(&mut (&mut file).take(n), &mut target)? == n,
                "Brak danych projektu."
            );
            target.sync_all()?;
            drop(target);
            ensure!(
                Store::requires_password(&dest)?,
                "Projekt bez zabezpieczenia."
            );
        }
        ensure!(
            file.stream_position()? == len,
            "Nieoczekiwane dane w kopii."
        );
        system::move_new(&tmp, &root)?;
        Ok(Restored { snap, root, logo })
    })();
    if result.is_err() {
        let _ = fs::remove_dir_all(&tmp);
    }
    result
}

fn clock_day() -> Date {
    let offset =
        UtcOffset::from_whole_seconds(system::utc_offset_seconds()).unwrap_or(UtcOffset::UTC);
    OffsetDateTime::now_utc().to_offset(offset).date()
}
fn directory() -> Result<PathBuf> {
    Ok(
        PathBuf::from(std::env::var_os("LOCALAPPDATA").context("Brak folderu użytkownika.")?)
            .join("nexora-scan")
            .join("Kopie"),
    )
}
fn periods(day: Date) -> [(&'static str, Date); 2] {
    [
        ("Dzienna", day),
        (
            "Tygodniowa",
            day - time::Duration::days(day.weekday().number_days_from_monday() as i64),
        ),
    ]
}
fn history(dir: &Path, kind: &str) -> Result<Vec<PathBuf>> {
    if !dir.try_exists()? {
        return Ok(vec![]);
    }
    system::check_local_input(dir)?;
    let mut list = vec![];
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(stamp) = name
            .to_str()
            .and_then(|s| s.strip_prefix(kind))
            .and_then(|s| s.strip_prefix('-'))
            .and_then(|s| s.strip_suffix(".nxbak"))
        else {
            continue;
        };
        if stamp.len() != 10
            || Date::parse(
                stamp,
                time::macros::format_description!("[year]-[month]-[day]"),
            )
            .is_err()
        {
            continue;
        }
        let path = entry.path();
        system::check_local_input(&path)?;
        let mut prefix = [0; 8];
        if entry.file_type()?.is_file()
            && File::open(&path)?.read_exact(&mut prefix).is_ok()
            && &prefix == MAGIC
        {
            list.push(path);
        }
    }
    list.sort();
    list.reverse();
    Ok(list)
}
fn automatic(src: &Source, dir: &Path, day: Date) -> Result<Vec<PathBuf>> {
    fs::create_dir_all(dir)?;
    system::check_local_input(dir)?;
    let mut all = vec![];
    for (kind, date) in periods(day) {
        let dest = dir.join(format!("{kind}-{date}.nxbak"));
        if !dest.try_exists()? {
            create(src, &dest)?;
        }
        let list = history(dir, kind)?;
        ensure!(list.contains(&dest), "Sprawdź plik {}.", dest.display());
        let mut kept = 0;
        for path in list {
            if path <= dest {
                kept += 1;
                if kept > 2 {
                    fs::remove_file(path)?;
                    continue;
                }
            }
            all.push(path);
        }
    }
    Ok(all)
}
enum Outcome {
    Rotated(Vec<PathBuf>),
    Exported(PathBuf, usize),
    Extracted(Restored),
}
type Job = std::thread::JoinHandle<Result<Outcome>>;
#[derive(Default)]
pub(super) struct Backup {
    pub off: bool,
    listed: bool,
    next: Option<Instant>,
    day: Option<Date>,
    job: Option<Job>,
    history: Vec<PathBuf>,
    status: String,
    error: bool,
    pending: Option<(PathBuf, Snapshot)>,
    ready: Option<Restored>,
}
impl Backup {
    fn start(
        &mut self,
        ctx: &egui::Context,
        task: impl FnOnce() -> Result<Outcome> + Send + 'static,
    ) {
        self.status = "Trwa przetwarzanie kopii…".into();
        self.error = false;
        let repaint = ctx.clone();
        self.job = Some(std::thread::spawn(move || {
            let result = task();
            repaint.request_repaint();
            result
        }));
        ctx.request_repaint_after(Duration::from_millis(300));
    }
    fn error(&mut self, e: anyhow::Error) {
        self.error = true;
        self.status = format!("Nie udało się dokończyć operacji. {e:#}");
    }
    fn inspect(&mut self, path: PathBuf) -> Result<()> {
        system::check_local_input(&path)?;
        let snap = header(&mut system::open_shared_read(&path)?)?;
        self.pending = Some((path, snap));
        self.error = false;
        self.status.clear();
        Ok(())
    }
}
impl App {
    fn source(&self) -> Result<Source> {
        Ok(Source {
            root: self
                .workspace
                .root
                .clone()
                .context("Najpierw wybierz folder projektów.")?,
            prefs: serde_json::from_str(&self.prefs_json())?,
            logo: state::logo_path(),
            data: prefs::path()
                .and_then(|p| p.parent().map(Path::to_owned))
                .context("Brak folderu ustawień.")?,
        })
    }
    pub(super) fn backup_tick(&mut self, ctx: &egui::Context) {
        if cfg!(test) {
            return;
        }
        if let Some(job) = &self.backup.job {
            if !job.is_finished() {
                ctx.request_repaint_after(Duration::from_secs(1));
                return;
            }
            let job = self.backup.job.take().unwrap();
            let b = &mut self.backup;
            match job
                .join()
                .unwrap_or_else(|_| Err(anyhow::anyhow!("Przerwano zadanie.")))
            {
                Err(e) => {
                    b.error(e);
                    b.day = None;
                    b.next = Some(Instant::now() + Duration::from_secs(300));
                    self.message = b.status.clone();
                }
                Ok(Outcome::Rotated(files)) => {
                    b.history = files;
                    b.status = "Kopie automatyczne są aktualne.".into();
                }
                Ok(Outcome::Exported(path, n)) => {
                    b.status = format!(
                        "Wyeksportowano projekty ({n}) i ustawienia do {}.",
                        path.display()
                    )
                }
                Ok(Outcome::Extracted(result)) => {
                    b.status = format!("Pliki odtworzono w {}.", result.root.display());
                    b.ready = Some(result);
                }
            }
        }
        if !self.backup.listed {
            self.backup.listed = true;
            match directory().and_then(|dir| {
                let mut files = history(&dir, "Dzienna")?;
                files.extend(history(&dir, "Tygodniowa")?);
                Ok(files)
            }) {
                Ok(files) => self.backup.history = files,
                Err(e) => self.backup.error(e),
            }
        }
        if self.backup.off {
            return;
        }
        if let Some(next) = self.backup.next
            && next > Instant::now()
        {
            ctx.request_repaint_after(next.saturating_duration_since(Instant::now()));
            return;
        }
        self.backup.next = Some(Instant::now() + Duration::from_secs(60));
        ctx.request_repaint_after(Duration::from_secs(60));
        let day = clock_day();
        if self.backup.day == Some(day) {
            return;
        }
        match self.source() {
            Ok(src) => {
                self.backup.day = Some(day);
                self.backup.start(ctx, move || {
                    automatic(&src, &directory()?, day).map(Outcome::Rotated)
                });
            }
            Err(e) => self.backup.error(e),
        }
    }
    fn activate_backup(&mut self, ctx: &egui::Context, result: &Restored) -> Result<()> {
        ensure!(
            !self.busy()
                && self.audit.separation.is_none()
                && self.pending.is_none()
                && !self.dirty.any()
                && (!self.project.path.as_os_str().is_empty()
                    || self.project.db.is_none() && self.project.reviews.is_empty()),
            "Najpierw zapisz projekt i zakończ bieżące operacje."
        );
        let root = &result.root;
        system::check_local_input(root)?;
        let mut prefs = result.snap.prefs.clone();
        let old: Value = serde_json::from_str(&self.prefs_json())?;
        for key in ["last_dir", "card", "card_name", "backup_off"] {
            prefs[key] = old[key].clone();
        }
        prefs["root"] = serde_json::to_value(root)?;
        for k in ["pinned", "recent"] {
            let paths: Vec<PathBuf> = serde_json::from_value(prefs[k].take()).unwrap_or_default();
            prefs[k] = serde_json::to_value(
                paths
                    .iter()
                    .filter(|x| result.snap.projects.contains(x))
                    .map(|p| root.join(p))
                    .collect::<Vec<_>>(),
            )?;
        }
        let lib = scan_profiles::Library::user().context("Brak katalogu profili.")?;
        let profiles = lib.load();
        for item in &result.snap.profiles {
            let mut profile = scan_profiles::ScanProfile::from_json(item)?;
            if let Some(other) = profiles.iter().find(|x| x.id == profile.id) {
                if other.to_json()? == *item {
                    continue;
                }
                let id = Uuid::new_v4().to_string();
                if prefs["scan"]["profile_id"] == profile.id {
                    prefs["scan"]["profile_id"] = Value::String(id.clone());
                }
                profile.id = id;
            }
            state::check_name(&profile.id)?;
            lib.save(&profile)?;
        }
        let lib = templates::Library::user().context("Brak katalogu szablonów.")?;
        let templates = lib.load();
        for item in &result.snap.templates {
            let mut t = templates::Template::from_json(item)?;
            if let Some(other) = templates.iter().find(|x| x.id == t.id) {
                if other.to_json()? == *item {
                    continue;
                }
                t.id = Uuid::new_v4().to_string();
            }
            state::check_name(&t.id)?;
            lib.save(&t)?;
        }
        if !result.logo.is_empty() {
            let ext = match crate::reports::image::Image::decode(&result.logo)? {
                crate::reports::image::Image::Jpeg { .. } => "jpg",
                _ => "png",
            };
            let dest = state::home_dir()
                .context("Brak folderu Dokumenty.")?
                .join(format!("logo-raportu.{ext}"));
            let previous = state::logo_path();
            state::write_file(&dest, &result.logo, true)?;
            if let Some(path) = previous
                && path != dest
            {
                fs::remove_file(path)?;
            }
        }
        self.workspace = Default::default();
        self.replace(Project::default());
        self.load_profiles();
        self.wizard.user = lib.load();
        self.restore_prefs(&prefs.to_string());
        self.workspace.init();
        self.saved_prefs.clear();
        self.save_prefs();
        theme::configure(ctx, self.mode);
        Ok(())
    }

    pub(super) fn backup_free(&self) -> bool {
        self.backup.job.is_none() && self.backup.pending.is_none() && self.backup.ready.is_none()
    }
    pub(super) fn backup_dialog(&mut self, ctx: &egui::Context, export: bool) {
        if !self.backup_free() {
            return;
        }
        if export {
            if let Some(mut out) = rfd::FileDialog::new()
                .add_filter("Kopia Nexora", &["nxbak"])
                .set_file_name(format!("Nexora-{}.nxbak", clock_day()))
                .save_file()
            {
                out.set_extension("nxbak");
                if directory()
                    .ok()
                    .and_then(|d| d.canonicalize().ok())
                    .is_some_and(|d| {
                        out.parent().and_then(|p| p.canonicalize().ok()).as_ref() == Some(&d)
                    })
                {
                    self.backup.error(anyhow::anyhow!(
                        "Wybierz miejsce poza folderem rotacji automatycznej."
                    ));
                    return;
                }
                match self.source() {
                    Ok(src) => self.backup.start(ctx, move || {
                        let n = create(&src, &out)?;
                        Ok(Outcome::Exported(out, n))
                    }),
                    Err(e) => self.backup.error(e),
                }
            }
        } else if let Some(path) = rfd::FileDialog::new()
            .add_filter("Kopia Nexora", &["nxbak"])
            .pick_file()
            && let Err(e) = self.backup.inspect(path)
        {
            self.backup.error(e);
        }
    }
    pub(super) fn backup_page(&mut self, ui: &mut Ui) {
        let p = self.p;
        let ctx = ui.ctx().clone();
        let mut on = !self.backup.off;
        settings::row(
            ui,
            p,
            "Automatyczne kopie",
            "Codziennie oraz w poniedziałek według zegara Windows. Jeśli aplikacja była zamknięta, zapis nastąpi po odblokowaniu.",
            52.,
            |ui| {
                theme::toggle(&p, ui, &mut on);
            },
        );
        if on == self.backup.off {
            self.backup.off = !on;
            self.backup.next = None;
            self.backup.day = None;
            ctx.request_repaint();
        }
        ui.add_space(8.);
        ui.label(Text::new("Archiwum zawiera zapisane projekty z folderu głównego, ustawienia, profile, szablony i logo. Projekty zachowują szyfrowanie. Pozostałe dane w kopii są jawne. PIN i magazyn haseł pozostają na komputerze.").size(theme::UI_TEXT).color(p.muted));
        ui.add_space(6.);
        let busy = self.backup.job.is_some();
        let free = self.backup_free();
        ui.horizontal_wrapped(|ui| {
            if ui
                .add_enabled(free, primary(&p, "Eksportuj kopię…"))
                .clicked()
            {
                self.backup_dialog(&ctx, true);
            }
            if ui.add_enabled(free, ghost(&p, "Importuj kopię…")).clicked() {
                self.backup_dialog(&ctx, false);
            }
            if busy {
                ui.spinner();
            }
        });
        if !self.backup.status.is_empty() {
            ui.label(
                Text::new(&self.backup.status)
                    .size(theme::UI_TEXT)
                    .color(if self.backup.error { p.bad } else { p.accent2 }),
            );
        }
        if let Some((path, snap)) = &self.backup.pending {
            let path = path.clone();
            ui.separator();
            ui.label(
                Text::new(format!(
                    "Kopia z {}  ·  {} projektów",
                    local(snap.created),
                    snap.projects.len()
                ))
                .font(bold(15.)),
            );
            ui.label(path.display().to_string());
            ui.label("Wybierz lokalizację nowego folderu. Po sprawdzeniu kopii zdecydujesz, czy użyć przywróconych ustawień.");
            ui.horizontal_wrapped(|ui| {
                if ui
                    .add_enabled(!busy, primary(&p, "Odtwórz w nowym folderze…"))
                    .clicked()
                    && let Some(parent) = rfd::FileDialog::new().pick_folder()
                {
                    if self.workspace.root.as_ref().is_some_and(|root| {
                        parent.starts_with(root)
                            || parent
                                .canonicalize()
                                .ok()
                                .zip(root.canonicalize().ok())
                                .is_some_and(|(a, b)| a.starts_with(b))
                    }) {
                        self.backup.error(anyhow::anyhow!(
                            "Wybierz miejsce poza obecną biblioteką, aby uniknąć duplikatów."
                        ));
                        return;
                    }
                    self.backup.pending = None;
                    self.backup.start(&ctx, move || {
                        extract(&path, &parent).map(Outcome::Extracted)
                    });
                }
                if ui.add(ghost(&p, "Anuluj")).clicked() {
                    self.backup.pending = None;
                }
            });
        }
        if self.backup.ready.is_some() {
            ui.separator();
            ui.label("Zastosowanie kopii przełączy folder projektów, przywróci ustawienia i logo oraz doda profile i szablony. Poprzednie projekty pozostaną na dysku.");
            ui.horizontal_wrapped(|ui| {
                if ui
                    .add_enabled(!busy, primary(&p, "Zastosuj kopię"))
                    .clicked()
                {
                    let result = self.backup.ready.take().unwrap();
                    if let Err(e) = self.activate_backup(&ctx, &result) {
                        self.backup.error(e);
                        self.backup.ready = Some(result);
                    } else {
                        self.backup.status =
                            "Przywrócono ustawienia i bibliotekę projektów.".into();
                        self.backup.error = false;
                    }
                }
                if ui.add(ghost(&p, "Zachowaj tylko pliki")).clicked() {
                    self.backup.ready = None;
                }
            });
        }
        ui.add_space(12.);
        ui.separator();
        ui.add_space(8.);
        ui.label(Text::new("Ostatnie kopie automatyczne").font(bold(16.)));
        ui.label(Text::new("Zachowujemy 2 kopie dzienne i 2 tygodniowe. Data tygodniowa wskazuje poniedziałek danego tygodnia. Eksporty ręczne nie podlegają rotacji.").color(p.muted).size(theme::UI_TEXT));
        if let Ok(dir) = directory() {
            ui.label(
                Text::new(dir.display().to_string())
                    .size(theme::UI_TEXT)
                    .color(p.muted),
            );
        }
        if self.backup.history.is_empty() {
            ui.label("Brak kopii na liście.");
        }
        for path in self.backup.history.clone() {
            ui.separator();
            ui.horizontal(|ui| {
                let name = path
                    .file_stem()
                    .unwrap_or_default()
                    .to_string_lossy()
                    .replacen('-', "   ·   ", 1);
                ui.label(Text::new(name).font(bold(theme::UI_TEXT)));
                ui.with_layout(Flow::right_to_left(Align::Center), |ui| {
                    if ui.add_enabled(free, ghost(&p, "Przywróć…")).clicked()
                        && let Err(e) = self.backup.inspect(path)
                    {
                        self.backup.error(e);
                    }
                });
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn source(base: &Path) -> Result<Source> {
        let root = base.join("Projekty");
        fs::create_dir_all(root.join("Hala").join("Pusty"))?;
        let mut a = App::default();
        a.workspace.root = Some(root.clone());
        a.operator = "Tester".into();
        Ok(Source {
            root,
            prefs: serde_json::from_str(&a.prefs_json())?,
            logo: None,
            data: base.join("Dane"),
        })
    }
    #[test]
    fn roundtrip_and_damaged_copy() -> Result<()> {
        let d = tempfile::tempdir()?;
        let mut src = source(d.path())?;
        let path = src.root.join("Hala").join("Zakład.nexora");
        let password = "TestoweHaslo!647";
        Store::draft("Zakład")?.protect(&path, password)?;
        src.prefs["pinned"] = serde_json::json!([path]);
        let lib = scan_profiles::Library::new(src.data.join("profile"));
        lib.save(
            &scan_profiles::builtin(scan_profiles::OT)
                .unwrap()
                .duplicate("Test"),
        )?;
        let mut t = templates::builtin()[0].clone();
        t.id = "local-test".into();
        t.builtin = false;
        templates::Library::new(src.data.join("szablony")).save(&t)?;
        fs::write(src.root.join("vault.dat"), "nie kopiuj")?;
        let out = d.path().join("manual.nxbak");
        assert_eq!(create(&src, &out)?, 1);
        assert!(create(&src, &out).is_err());
        let saved = extract(&out, d.path())?;
        assert_eq!(saved.snap.prefs["operator"], "Tester");
        assert_eq!(saved.snap.profiles.len(), 1);
        assert_eq!(saved.snap.templates.len(), 1);
        assert!(saved.snap.prefs["root"].is_null());
        assert!(saved.root.join("Hala/Pusty").is_dir());
        let rel = &saved.snap.projects[0];
        assert_eq!(saved.snap.prefs["pinned"][0], serde_json::to_value(rel)?);
        Store::unlock(&saved.root.join(rel), password)?;
        assert_eq!(fs::read(path)?, fs::read(saved.root.join(rel))?);
        let mut bytes = fs::read(&out)?;
        for s in [password, "nie kopiuj"] {
            assert!(!bytes.windows(s.len()).any(|x| x == s.as_bytes()));
        }
        let i = bytes.len() - 33;
        bytes[i] ^= 1;
        fs::write(&out, &bytes)?;
        assert!(extract(&out, d.path()).is_err());
        Ok(())
    }
    #[test]
    fn calendar_rotation_and_failure() -> Result<()> {
        let d = tempfile::tempdir()?;
        let src = source(d.path())?;
        let dir = d.path().join("Kopie");
        let start = time::macros::date!(2026 - 12 - 20);
        assert_eq!(periods(start)[1].1, time::macros::date!(2026 - 12 - 14));
        for n in [0, 1, 7, 8, 15, 16] {
            let date = start + time::Duration::days(n);
            automatic(&src, &dir, date)?;
            let bytes = fs::read(dir.join(format!("Dzienna-{date}.nxbak")))?;
            automatic(&src, &dir, date)?;
            assert_eq!(fs::read(dir.join(format!("Dzienna-{date}.nxbak")))?, bytes);
        }
        let daily = history(&dir, "Dzienna")?;
        let weekly = history(&dir, "Tygodniowa")?;
        assert_eq!(daily.len(), 2);
        assert_eq!(weekly.len(), 2);
        assert!(daily[0].ends_with("Dzienna-2027-01-05.nxbak"));
        assert!(weekly[1].ends_with("Tygodniowa-2026-12-28.nxbak"));
        fs::write(src.root.join("Błąd.nexora"), "niekompletny")?;
        assert!(automatic(&src, &dir, start + time::Duration::days(17)).is_err());
        assert_eq!(daily, history(&dir, "Dzienna")?);
        assert_eq!(weekly, history(&dir, "Tygodniowa")?);
        Ok(())
    }
    #[test]
    fn reject_paths() {
        for name in [
            r"..\x.nexora",
            r"C:\x.nexora",
            r"\plik.nexora",
            "//sieć/test.nexora",
            "a:ads.nexora",
            "con.nexora",
            "a/../z.nexora",
            "a.exe",
        ] {
            assert!(relative(Path::new(name), true).is_err(), "{name}");
        }
    }
}
