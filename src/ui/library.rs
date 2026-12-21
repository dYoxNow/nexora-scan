use super::password::Intent;
use super::*;
use crate::system::project_crypto::Key;
use std::path::Path;
use zeroize::Zeroizing;

#[derive(Default)]
struct Catalog {
    folders: Vec<PathBuf>,
    names: BTreeMap<String, Vec<PathBuf>>,
}

impl Catalog {
    fn load(root: &Path) -> Result<Self> {
        crate::system::check_local_input(root)?;
        let mut index = Self::default();
        let mut pending = vec![root.to_owned()];
        while let Some(dir) = pending.pop() {
            for (p, is_dir) in workspace::children(&dir)
                .with_context(|| format!("Nie można sprawdzić nazw w {}", dir.display()))?
            {
                if is_dir {
                    pending.push(p);
                } else {
                    index
                        .names
                        .entry(stem(&p).to_lowercase())
                        .or_default()
                        .push(p);
                }
            }
            index.folders.push(dir);
        }
        index.folders.sort();
        Ok(index)
    }
    fn matches(&self, name: &str) -> &[PathBuf] {
        self.names
            .get(&name.to_lowercase())
            .map(Vec::as_slice)
            .unwrap_or_default()
    }
}
fn stem(p: &Path) -> String {
    p.file_stem()
        .unwrap_or_default()
        .to_string_lossy()
        .into_owned()
}

struct Update {
    path: PathBuf,
    digest: [u8; 32],
    different: bool,
    encrypted: bool,
}

pub(super) struct Transfer {
    id: Uuid,
    root: PathBuf,
    dir: PathBuf,
    index: Catalog,
    action: Intent,
    source: Option<(PathBuf, Store)>,
    source_digest: Option<[u8; 32]>,
    source_password: Zeroizing<String>,
    name: String,
    focus_name: bool,
    separate: bool,
    update: Option<Update>,
    old: Zeroizing<String>,
    change: bool,
    password: Zeroizing<String>,
    repeat: Zeroizing<String>,
    error: String,
    pub history: Option<bool>,
}
impl Transfer {
    fn new(root: PathBuf, name: String, action: Intent) -> Result<Self> {
        Ok(Self {
            id: Uuid::new_v4(),
            dir: root.clone(),
            index: Catalog::load(&root)?,
            root,
            name,
            action,
            source: None,
            source_digest: None,
            source_password: Default::default(),
            focus_name: true,
            separate: false,
            update: None,
            old: Default::default(),
            change: false,
            password: Default::default(),
            repeat: Default::default(),
            error: String::new(),
            history: None,
        })
    }
    fn destination(&self, index: &Catalog) -> Result<PathBuf> {
        let matches = index.matches(&self.name);
        if let Some(u) = &self.update {
            ensure!(
                matches == [u.path.clone()],
                "Zmieniła się lista projektów. Otwórz import ponownie."
            );
            return Ok(u.path.clone());
        }
        state::check_name(&self.name)?;
        ensure!(matches.is_empty(), "Ta nazwa jest już zajęta.");
        ensure!(
            !self.name.to_lowercase().ends_with(".nexora"),
            "Wpisz nazwę bez rozszerzenia .nexora."
        );
        ensure!(
            index.folders.contains(&self.dir),
            "Wybierz folder w katalogu projektów."
        );
        let path = self.dir.join(format!("{}.nexora", self.name));
        state::check_project_name(&path)?;
        Ok(path)
    }
    fn choose_update(&mut self, path: PathBuf) -> Result<()> {
        ensure!(
            self.source.is_some() && self.index.matches(&self.name) == [path.clone()],
            "Wybierz jednoznaczny projekt."
        );
        workspace::check_sidecars(&path)?;
        ensure!(
            !path.metadata()?.permissions().readonly(),
            "Projekt jest tylko do odczytu. Wybierz nową nazwę."
        );
        let digest = Store::file_digest(&path)?;
        let encrypted = Store::requires_password(&path)?;
        let different = if encrypted {
            self.source_password.is_empty() || Store::unlock(&path, &self.source_password).is_err()
        } else {
            drop(Store::open(&path)?);
            false
        };
        self.update = Some(Update {
            path,
            digest,
            different,
            encrypted,
        });
        Ok(())
    }
    fn needs_password(&self) -> bool {
        self.change
            || self.source_password.is_empty() && !self.update.as_ref().is_some_and(|u| u.encrypted)
    }
    fn final_password(&self) -> Result<&str> {
        if self.needs_password() {
            Key::validate_password(&self.password)?;
            ensure!(self.password == self.repeat, "Wpisane hasła różnią się.");
            Ok(&self.password)
        } else if self.update.as_ref().is_some_and(|u| u.different) {
            Ok(&self.old)
        } else {
            Ok(&self.source_password)
        }
    }
}

impl App {
    pub(super) fn external_project(&self, path: &Path) -> Result<bool> {
        let Some(root) = &self.workspace.root else {
            return Ok(false);
        };
        crate::system::check_local_input(path)?;
        Ok(!path.canonicalize()?.starts_with(
            root.canonicalize()
                .context("Sprawdź folder główny w ustawieniach.")?,
        ))
    }
    pub(super) fn ensure_unique_project(&self, name: &str, except: Option<&Path>) -> Result<()> {
        if let Some(root) = &self.workspace.root {
            let catalog = Catalog::load(root)?;
            ensure!(
                catalog
                    .matches(name)
                    .iter()
                    .all(|p| Some(p.as_path()) == except),
                "Projekt o tej nazwie już istnieje w bibliotece."
            );
        }
        Ok(())
    }
    pub(super) fn begin_local(&mut self, name: String, action: Intent) -> Result<()> {
        let root = self
            .workspace
            .root
            .clone()
            .context("Wybierz folder główny.")?;
        let mut t = Transfer::new(root, name, action)?;
        if let Some(dir) = self.workspace.destination()
            && t.index.folders.contains(&dir)
        {
            t.dir = dir;
        }
        self.transfer = Some(Box::new(t));
        Ok(())
    }
    pub(super) fn begin_import(
        &mut self,
        path: PathBuf,
        db: Store,
        password: &str,
        history: Option<bool>,
    ) -> Result<()> {
        let root = self
            .workspace
            .root
            .clone()
            .context("Wybierz folder główny.")?;
        let mut t = Transfer::new(root, stem(&path), Intent::Open)?;
        let snapshot = db.duplicate()?;
        // Zwolnij uchwyt SQLite przed sprawdzeniem pliku w trybie współdzielonego odczytu.
        drop(db);
        t.source_digest = Some(Store::file_digest(&path)?);
        t.source = Some((path, snapshot));
        t.source_password.push_str(password);
        t.history = history;
        self.transfer = Some(Box::new(t));
        Ok(())
    }
    fn commit_transfer(&mut self, t: &Transfer) -> Result<()> {
        ensure!(
            !self.busy() && (self.pending.is_none() || matches!(t.action, Intent::Copy)),
            "Poczekaj na zakończenie pracy."
        );
        ensure!(
            self.workspace.root.as_ref() == Some(&t.root),
            "Folder główny uległ zmianie."
        );
        let index = Catalog::load(&t.root)?;
        let path = t.destination(&index)?;
        let dir = path.parent().context("Brak folderu.")?;
        crate::system::check_local_input(dir)?;
        ensure!(
            dir.canonicalize()?.starts_with(t.root.canonicalize()?),
            "Wybierz folder wewnątrz katalogu projektów."
        );
        let password = t.final_password()?;
        match &t.action {
            Intent::Open => {
                self.flush()?;
                let (src, db) = t.source.as_ref().context("Brak danych importu.")?;
                ensure!(
                    self.external_project(src)?,
                    "Plik znajduje się już w bibliotece."
                );
                ensure!(
                    Some(Store::file_digest(src)?) == t.source_digest,
                    "Plik źródłowy zmienił się na dysku. Rozpocznij import ponownie."
                );
                if let Some(u) = &t.update {
                    workspace::check_sidecars(&path)?;
                    ensure!(
                        Store::file_digest(&path)? == u.digest,
                        "Projekt zmienił się na dysku. Rozpocznij import ponownie."
                    );
                    if u.encrypted {
                        let current = if u.different {
                            &t.old
                        } else {
                            &t.source_password
                        };
                        Store::unlock(&path, current)
                            .context("Nie udało się odblokować projektu docelowego.")?;
                    } else {
                        ensure!(
                            self.project.path != path,
                            "Zamknij najpierw projekt bez szyfrowania."
                        );
                        drop(Store::open(&path)?);
                        workspace::check_sidecars(&path)?;
                    }
                }
                let mut project = Project::read(db.duplicate()?, path.clone())?;
                let draft = project.db.take().context("Brak danych projektu.")?;
                project.db = Some(draft.publish_import(
                    path.clone(),
                    password,
                    t.update.as_ref().map(|u| u.digest),
                )?);
                self.unlocked(project, t.history);
                self.message = if t.update.is_some() {
                    format!(
                        "Zaktualizowano „{}”. Kopia .bak znajduje się obok projektu.",
                        t.name
                    )
                } else {
                    format!("Zaimportowano „{}”.", t.name)
                };
            }
            Intent::New(source) => self.create_protected(path.clone(), source.clone(), password)?,
            Intent::Save => self.save_protected(path.clone(), password)?,
            Intent::Copy => self.copy_protected(path.clone(), password)?,
            Intent::Remember | Intent::Change => anyhow::bail!("Nieprawidłowa operacja."),
        }
        self.remember_password(&path, password);
        self.workspace.reveal_project(path);
        Ok(())
    }
    pub(super) fn transfer_dialog(&mut self, ctx: &egui::Context) {
        let Some(mut t) = self.transfer.take() else {
            return;
        };
        let p = self.p;
        let mut submit = false;
        let mut cancel = false;
        let mut ids = Vec::new();
        let modal_id = egui::Id::unique(("project-transfer", t.id));
        let title = match t.action {
            Intent::New(_) => "Nowy projekt",
            Intent::Save => "Zapisz projekt",
            Intent::Copy => "Zapisz kopię",
            _ if t.update.is_some() => "Aktualizuj projekt",
            _ => "Import projektu",
        };
        let icon = if matches!(t.action, Intent::New(_)) {
            chrome::Icon::Compose
        } else {
            chrome::Icon::Project
        };
        let close = dialog::show(ctx, p, modal_id, icon, title, 480., |ui| {
            let mut enter_from = None;
            let mut inputs = Vec::new();
            let enter = ui.input(|i| i.key_pressed(egui::Key::Enter));
            let mut choice = false;
            let hint = |ui: &mut Ui, msg: &str| {
                ui.add(egui::Label::new(Text::new(msg).size(theme::UI_TEXT).color(p.muted)).wrap());
            };
            let mut ready = false;
            let fields = |ui: &mut Ui| {
                ui.set_width(ui.available_width());
                if let Some((path, _)) = &t.source {
                    hint(
                        ui,
                        &format!(
                            "Z pliku {}\nPlik źródłowy pozostanie bez zmian.",
                            path.display()
                        ),
                    );
                }
                let matches = t.index.matches(&t.name);
                if t.source
                    .as_ref()
                    .is_some_and(|(path, _)| stem(path) == t.name)
                    && !t.separate
                    && t.update.is_none()
                    && !matches.is_empty()
                {
                    ui.separator();
                    choice = true;
                    if let [path] = matches {
                        let path = path.clone();
                        ui.label(
                            Text::new(format!(
                                "Projekt „{}” już istnieje. Czy chcesz go zaktualizować?",
                                t.name
                            ))
                            .font(bold(15.)),
                        );
                        hint(ui, &path.display().to_string());
                        if ui
                            .add(ghost(&p, "Tak, zaktualizuj istniejący projekt"))
                            .clicked()
                        {
                            t.error.clear();
                            if let Err(e) = t.choose_update(path) {
                                t.error = format!("{e:#}");
                            }
                        }
                    } else {
                        ui.colored_label(p.warn,"Kilka projektów ma tę samą nazwę. Zmień ich nazwy w folderach lub zaimportuj pod nową nazwą.");
                    }
                    if ui.add(ghost(&p, "Nie, to jest nowy projekt")).clicked() {
                        t.separate = true;
                        t.focus_name = true;
                        t.name.clear();
                        t.error.clear();
                    }
                    return;
                }
                if let Some(u) = &t.update {
                    ui.label(Text::new(format!("Aktualizacja „{}”", t.name)).font(bold(15.)));
                    hint(ui, &u.path.display().to_string());
                    ui.add(egui::Label::new(Text::new("Zastąpisz całą zawartość, w tym przeglądy i ustawienia. Poprzednia wersja zostanie zapisana obok projektu jako plik .bak.").color(p.warn)).wrap());
                    if !u.encrypted {
                        hint(
                            ui,
                            "Poprzednia wersja w kopii .bak nie będzie zaszyfrowana.",
                        );
                    }
                    if ui.link("Wróć do wyboru projektu").clicked() {
                        t.update = None;
                        t.old = Default::default();
                        t.error.clear();
                        return;
                    }
                } else {
                    dialog::label(ui, p, "Nazwa projektu");
                    let name = ui.add(
                        dialog::input(&mut t.name, "Wpisz nazwę bez rozszerzenia").char_limit(80),
                    );
                    if std::mem::take(&mut t.focus_name) {
                        dialog::focus_name(ui, &name, &t.name);
                    }
                    inputs.push(name.id);
                    if enter && name.lost_focus() {
                        enter_from = Some(name.id);
                    }
                    if name.changed() {
                        t.error.clear();
                    }
                    match t.destination(&t.index) {
                        Ok(_) => {
                            ui.colored_label(p.good, "Nazwa jest dostępna.");
                        }
                        Err(e) => {
                            ui.colored_label(p.warn, e.to_string());
                        }
                    }
                    dialog::label(ui, p, "Folder docelowy");
                    let label = |dir: &Path| {
                        if dir == t.root {
                            "Folder główny".to_string()
                        } else {
                            dir.strip_prefix(&t.root)
                                .unwrap_or(dir)
                                .display()
                                .to_string()
                        }
                    };
                    egui::ComboBox::from_id_salt("destination")
                        .width(ui.available_width())
                        .truncate()
                        .selected_text(label(&t.dir))
                        .show_ui(ui, |ui| {
                            for dir in &t.index.folders {
                                ui.selectable_value(&mut t.dir, dir.clone(), label(dir));
                            }
                        });
                    ui.add(
                        egui::Label::new(Text::new(t.dir.display().to_string()).color(p.muted))
                            .truncate(),
                    )
                    .on_hover_text(t.dir.display().to_string());
                    if t.separate && ui.link("Wróć do aktualizacji").clicked() {
                        t.name = stem(&t.source.as_ref().unwrap().0);
                        t.separate = false;
                        t.error.clear();
                        return;
                    }
                }
                let mut password_changed = false;
                let mut field = |ui: &mut Ui, value: &mut String, label: &str| {
                    dialog::label(ui, p, label);
                    let r = ui.add(
                        dialog::input(value, "Wpisz hasło")
                            .id_salt(label)
                            .password(true),
                    );
                    password_changed |= r.changed();
                    if enter && r.lost_focus() {
                        enter_from = Some(r.id);
                    }
                    inputs.push(r.id);
                    ids.push(r.id);
                };
                let different = t.update.as_ref().is_some_and(|u| u.different);
                if different {
                    hint(
                        ui,
                        "Podaj hasło istniejącego projektu w folderze docelowym.",
                    );
                    field(ui, &mut t.old, "Hasło projektu docelowego");
                }
                if !t.source_password.is_empty() || t.update.as_ref().is_some_and(|u| u.encrypted) {
                    if theme::switch_row(&p, ui, &mut t.change, "Zmień hasło projektu").changed()
                    {
                        t.error.clear();
                    }
                    if !t.change {
                        hint(
                            ui,
                            if t.update.as_ref().is_some_and(|u| u.encrypted) {
                                "Zostanie zachowane hasło projektu docelowego."
                            } else {
                                "Zostanie zachowane hasło importowanego pliku."
                            },
                        );
                    }
                }
                if t.needs_password() {
                    field(ui, &mut t.password, "Nowe hasło");
                    field(ui, &mut t.repeat, "Powtórz hasło");
                    hint(
                        ui,
                        "Minimum 8 znaków, w tym litera, cyfra i znak specjalny.",
                    );
                    if !t.repeat.is_empty()
                        && let Err(e) = t.final_password()
                    {
                        ui.colored_label(p.warn, e.to_string());
                    }
                }
                if password_changed {
                    t.error.clear();
                }
                ready = t.destination(&t.index).is_ok()
                    && t.final_password().is_ok()
                    && (!different || !t.old.is_empty());
            };
            egui::ScrollArea::vertical()
                .max_height((ctx.content_rect().height() - 212.).max(130.))
                .auto_shrink([false, true])
                .show(ui, fields);
            dialog::error(ui, p, &t.error);
            let label = if choice {
                ""
            } else if t.update.is_some() {
                "Zastąp i zachowaj kopię"
            } else if t.source.is_some() {
                "Importuj projekt"
            } else if matches!(t.action, Intent::New(_)) {
                "Utwórz projekt"
            } else {
                "Zapisz i zaszyfruj"
            };
            (cancel, submit) = dialog::footer(ui, p, label, ready, false);
            if let Some(from) = enter_from
                && let Some(n) = inputs.iter().position(|id| *id == from)
            {
                if let Some(next) = inputs.get(n + 1) {
                    ctx.memory_mut(|m| m.request_focus(*next));
                } else if ready {
                    submit = true;
                } else {
                    ctx.memory_mut(|m| m.request_focus(from));
                }
            }
        });
        cancel |= close;
        if cancel || submit {
            ctx.data_mut(|d| {
                for id in ids {
                    d.remove::<egui::text_edit::TextEditState>(id);
                }
            });
        }
        if cancel {
            return;
        }
        if submit {
            match self.commit_transfer(&t) {
                Ok(()) => {
                    self.show_rail(ctx);
                    return;
                }
                Err(e) => {
                    t.error = format!("{e:#}");
                    t.old = Default::default();
                    if let Ok(index) = Catalog::load(&t.root) {
                        t.index = index;
                    }
                }
            }
        }
        self.transfer = Some(t);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    const INCOMING: &str = "Zrodlo-123";
    const LOCAL: &str = "Lokalne-456";
    const NEW: &str = "Zmiana-789";

    fn library() -> Result<(tempfile::TempDir, App, PathBuf, PathBuf)> {
        let d = tempfile::tempdir()?;
        let root = d.path().join("Biblioteka");
        fs::create_dir_all(root.join("Oddział"))?;
        let src = d.path().join("Próba.nexora");
        let mut app = App::default();
        app.workspace.root = Some(root.clone());
        app.workspace.init();
        Ok((d, app, root, src))
    }
    fn incoming(app: &mut App, src: &Path) -> Result<Box<Transfer>> {
        app.begin_import(
            src.to_owned(),
            Store::unlock(src, INCOMING)?,
            INCOMING,
            None,
        )?;
        Ok(app.transfer.take().unwrap())
    }
    #[test]
    fn nested_import_and_duplicate_recheck() -> Result<()> {
        let (_d, mut a, root, src) = library()?;
        Store::draft("A")?.protect(&src, INCOMING)?;
        let bytes = fs::read(&src)?;
        a.switch_project(src.clone())?;
        assert!(a.password.is_some() && a.transfer.is_none());
        a.password = None;
        let mut t = incoming(&mut a, &src)?;
        assert_eq!(t.dir, root);
        assert!(!a.prefs_json().contains(INCOMING));
        t.dir = root.join("Oddział");
        a.commit_transfer(&t)?;
        let target = t.dir.join("Próba.nexora");
        assert_eq!(a.project.path, target);
        assert_eq!(a.workspace.destination(), Some(t.dir.clone()));
        assert_eq!(Store::unlock(&target, INCOMING)?.site()?, "A");
        assert_eq!(fs::read(&src)?, bytes);
        assert!(a.ensure_unique_project("PRÓBA", None).is_err());
        t.dir = root.clone();
        t.name = "PRÓBA".into();
        assert!(a.commit_transfer(&t).is_err());
        t.name = "Drugi".into();
        t.dir = root.join("..");
        assert!(a.commit_transfer(&t).is_err());
        t.dir = root;
        t.separate = true;
        t.change = true;
        t.password.push_str(NEW);
        assert!(a.commit_transfer(&t).is_err());
        t.repeat.push_str(NEW);
        a.commit_transfer(&t)?;
        assert_eq!(Store::unlock(&a.project.path, NEW)?.site()?, "A");
        a.switch_project(target.clone())?;
        assert!(a.transfer.is_none() && a.password.is_none());
        Ok(())
    }
    #[test]
    fn update_authentication_backup_and_concurrent_edit() -> Result<()> {
        let (_d, mut a, root, src) = library()?;
        let dest = root.join("Oddział").join("próba.nexora");
        Store::draft("Po zmianie")?.protect(&src, INCOMING)?;
        Store::draft("Oryginał")?.protect(&dest, LOCAL)?;
        let before = fs::read(&dest)?;
        let mut t = incoming(&mut a, &src)?;
        t.choose_update(dest.clone())?;
        assert!(t.update.as_ref().unwrap().different);
        t.old.push_str("ZłeHasło-9");
        assert!(a.commit_transfer(&t).is_err());
        assert_eq!(fs::read(&dest)?, before);
        t.old = Zeroizing::new(LOCAL.into());
        a.commit_transfer(&t)?;
        assert_eq!(a.project.path, dest);
        assert_eq!(Store::unlock(&dest, LOCAL)?.site()?, "Po zmianie");
        assert!(Store::unlock(&dest, INCOMING).is_err());
        let backup = fs::read_dir(dest.parent().unwrap())?
            .flatten()
            .map(|e| e.path())
            .find(|p| p.extension().is_some_and(|s| s == "bak"))
            .unwrap();
        assert_eq!(fs::read(backup)?, before);
        assert!(a.commit_transfer(&t).is_err());
        t.choose_update(dest.clone())?;
        t.change = true;
        t.password.push_str(NEW);
        t.repeat.push_str(NEW);
        a.commit_transfer(&t)?;
        assert!(Store::unlock(&dest, LOCAL).is_err());
        assert_eq!(Store::unlock(&dest, NEW)?.site()?, "Po zmianie");
        Ok(())
    }
    #[test]
    fn matching_password_and_plain_import() -> Result<()> {
        let (_d, mut a, root, src) = library()?;
        let dest = root.join("Próba.nexora");
        Store::draft("B")?.protect(&dest, INCOMING)?;
        Store::draft("A")?.protect(&src, INCOMING)?;
        let mut t = incoming(&mut a, &src)?;
        t.choose_update(dest.clone())?;
        assert!(!t.update.as_ref().unwrap().different);
        a.commit_transfer(&t)?;
        assert_eq!(Store::unlock(&dest, INCOMING)?.site()?, "A");
        let plain = src.with_file_name("Starszy.nexora");
        drop(Store::create(&plain, "Starszy")?);
        a.switch_project(plain)?;
        let mut t = a.transfer.take().unwrap();
        assert!(t.needs_password());
        assert!(a.commit_transfer(&t).is_err());
        t.password.push_str(NEW);
        t.repeat.push_str(NEW);
        a.commit_transfer(&t)?;
        assert_eq!(Store::unlock(&a.project.path, NEW)?.site()?, "Starszy");
        Ok(())
    }
    #[test]
    fn new_project_dialog_and_cancel() -> Result<()> {
        let (_d, mut app, root, src) = library()?;
        app.create(None)?;
        let ctx = egui::Context::default();
        for _ in 0..3 {
            let mut out = ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        vec2(1040., 640.),
                    )),
                    ..Default::default()
                },
                |ui| app.shell(ui),
            );
            out.textures_delta.clear();
        }
        let mut t = app.transfer.take().unwrap();
        t.name = "Próba".into();
        t.password.push_str(LOCAL);
        t.repeat.push_str(LOCAL);
        app.commit_transfer(&t)?;
        Store::draft("Inny")?.protect(&src, INCOMING)?;
        let before = fs::read(&app.project.path)?;
        let mut t = incoming(&mut app, &src)?;
        t.choose_update(root.join("Próba.nexora"))?;
        drop(t);
        assert_eq!(fs::read(&app.project.path)?, before);
        assert!(app.project.path.starts_with(root));
        Ok(())
    }
}
