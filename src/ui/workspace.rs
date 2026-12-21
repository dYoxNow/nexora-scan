use super::*;
use std::path::Path;

pub(super) const PROJECT_LIMIT: usize = 10;
const PROJECT_ROW: f32 = 28.;
mod projects;
pub(super) const PROJECTS: usize = 3;
const SECTIONS: [&str; 4] = ["Skan", "Sieć", "Przeglądy", "Projekty"];

type Location = (usize, Option<Uuid>);
type Visit = (PathBuf, Location);

pub(super) struct Rename {
    path: PathBuf,
    dir: bool,
    name: String,
    focus: bool,
    error: String,
}

#[derive(Default)]
pub(super) struct Workspace {
    browser: projects::Browser,
    pub(super) rename: Option<Rename>,
    pub(super) keys: BTreeMap<PathBuf, std::sync::Arc<crate::system::project_crypto::Key>>,
    protection: BTreeMap<PathBuf, bool>,
    pub root: Option<PathBuf>,
    pub pinned: Vec<PathBuf>,
    pub recent: Vec<PathBuf>,
    folded: [bool; 2],

    folder: Option<PathBuf>,
    expanded: BTreeSet<PathBuf>,
    cache: BTreeMap<PathBuf, Vec<(PathBuf, bool)>>,
    draft: Option<String>,
    focus: bool,
    focus_draft: bool,
    reveal: Option<PathBuf>,
    feedback: Option<(bool, f64)>,
    host_cursor: usize,
    pub(super) host_width: Option<f32>,
    moving: Option<PathBuf>,
    pub deletion: Option<(PathBuf, bool)>,
    path: PathBuf,
    current: Location,
    back: Vec<Visit>,
    forward: Vec<Visit>,
    traveling: bool,
    pub reports: bool,
    pub review_tab: super::audit::ReviewTab,
}

impl Workspace {
    fn reload_tree(&mut self) -> Result<()> {
        let root = self.root.clone().context("Wybierz folder zapisów.")?;
        let mut stack = vec![root.clone()];
        let mut fresh = BTreeMap::new();
        while let Some(dir) = stack.pop() {
            let entries =
                children(&dir).with_context(|| format!("Nie można odczytać {}", dir.display()))?;
            for (p, folder) in &entries {
                if *folder && self.expanded.contains(p) {
                    stack.push(p.clone());
                }
            }
            fresh.insert(dir, entries);
        }
        self.cache = fresh;
        self.protection.clear();
        if self.folder.as_ref().is_some_and(|p| !p.is_dir()) {
            self.folder = Some(root);
        }
        Ok(())
    }
    fn toggle_pin(&mut self, path: &Path) {
        if self.pinned.iter().any(|p| p == path) {
            self.pinned.retain(|p| p != path);
        } else {
            self.pinned.push(path.to_owned());
        }
    }
    fn unlocked_icon(&mut self, path: &Path) -> Option<bool> {
        if self.keys.contains_key(path) {
            return Some(true);
        }
        let encrypted = *self
            .protection
            .entry(path.to_owned())
            .or_insert_with(|| Store::requires_password(path).unwrap_or(true));
        encrypted.then_some(false)
    }
    pub fn init(&mut self) {
        if self.root.is_none() {
            self.root = state::home_dir();
        }
        self.moving = None;
        self.feedback = None;
        self.folder = self.root.clone();
        self.expanded = self.root.iter().cloned().collect();
        self.cache.clear();
        self.browser.dirty = true;
        self.protection.clear();
        self.draft = None;
    }
    pub fn destination(&self) -> Option<PathBuf> {
        self.folder.clone().filter(|d| d.is_dir())
    }
    pub fn project(&mut self, path: &Path, results: bool) {
        self.cache.clear();
        self.browser.dirty = true;
        self.protection.clear();
        if let Some(root) = &self.root
            && path.starts_with(root)
        {
            self.folder = path.parent().map(Path::to_owned);
            self.expanded.extend(
                path.ancestors()
                    .take_while(|a| a.starts_with(root))
                    .map(Path::to_owned),
            );
        }
        if !self.traveling && self.path != path {
            if self.path.as_os_str().is_empty() {
                self.back.clear();
            } else {
                self.back.push((self.path.clone(), self.current));
            }
            self.forward.clear();
        }
        if !path.as_os_str().is_empty() {
            self.recent.retain(|p| p != path);
            self.recent.insert(0, path.to_owned());
            self.recent.truncate(PROJECT_LIMIT);
        }
        self.path = path.to_owned();

        self.current = (usize::from(results), None);

        self.host_cursor = 0;
    }
    pub(super) fn reveal_folder(&mut self, path: PathBuf) {
        if let Some(root) = &self.root {
            self.expanded.extend(
                path.ancestors()
                    .take_while(|p| p.starts_with(root))
                    .map(Path::to_owned),
            );
            self.folder = Some(path.clone());
            self.cache.clear();
            self.reveal = Some(path);
        }
    }
    pub(super) fn reveal_project(&mut self, path: PathBuf) {
        self.reveal = Some(path);
    }
    fn create_folder(&mut self, name: &str) -> Result<()> {
        state::check_name(name)?;
        let parent = self.destination().context("Wybierz folder zapisów.")?;
        let root = self.root.as_ref().context("Brak folderu zapisów.")?;
        ensure!(
            parent.canonicalize()?.starts_with(root.canonicalize()?),
            "Folder poza katalogiem zapisów."
        );
        let path = parent.join(name);
        state::check_length(&path)?;
        std::fs::create_dir(&path)?;
        self.cache.remove(&parent);
        self.browser.dirty = true;
        self.expanded.extend([parent, path.clone()]);
        self.folder = Some(path);
        self.draft = None;
        Ok(())
    }
}

impl App {
    pub(super) fn confirm_rename(&mut self, ctx: &egui::Context) {
        let Some(mut q) = self.workspace.rename.take() else {
            return;
        };
        let mut cancel = false;
        let mut submit = false;
        let title = if q.dir {
            "Zmień nazwę folderu"
        } else {
            "Zmień nazwę projektu"
        };
        let close = dialog::show(
            ctx,
            self.p,
            egui::Id::unique("rename-item"),
            chrome::Icon::Compose,
            title,
            420.,
            |ui| {
                dialog::label(ui, self.p, "Nowa nazwa");
                let input = ui.add(dialog::input(&mut q.name, "Wpisz nazwę"));
                if std::mem::take(&mut q.focus) {
                    dialog::focus_name(ui, &input, &q.name);
                }
                let enter = input.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter));
                if input.changed() {
                    q.error.clear();
                }
                let valid = state::check_name(&q.name);
                if let Err(e) = &valid {
                    dialog::note(ui, self.p, &e.to_string());
                }
                dialog::error(ui, self.p, &q.error);
                (cancel, submit) = dialog::footer(ui, self.p, "Zapisz", valid.is_ok(), false);
                submit |= enter && valid.is_ok();
            },
        );
        if cancel || close {
            return;
        }
        if submit {
            match self.rename_item(&q.path, q.dir, &q.name) {
                Ok(()) => return,
                Err(e) => {
                    q.error = format!("{e:#}");
                    q.focus = true;
                }
            }
        }
        self.workspace.rename = Some(q);
    }

    pub(super) fn confirm_deletion(&mut self, ctx: &egui::Context) {
        let Some((path, dir)) = self.workspace.deletion.clone() else {
            return;
        };
        let p = self.p;
        let name = path.file_stem().unwrap_or_default().to_string_lossy();
        let kind = if dir { "folder" } else { "projekt" };
        let title = format!(
            "Czy usunąć {kind} „{}”?",
            if dir {
                path.file_name().unwrap_or_default().to_string_lossy()
            } else {
                name
            }
        );
        let mut yes = false;
        let mut cancel = false;
        let close = dialog::show(
            ctx,
            p,
            egui::Id::unique("delete-confirmation"),
            chrome::Icon::Trash,
            &title,
            440.,
            |ui| {
                dialog::note(ui, p, &path.display().to_string());
                if dir {
                    ui.label("Folder zostanie usunięty wraz ze wszystkimi plikami, projektami i podfolderami.");
                }
                dialog::error(ui, p, "Tej operacji nie można cofnąć.");
                (cancel, yes) = dialog::footer(
                    ui,
                    p,
                    if dir { "Usuń folder" } else { "Usuń projekt" },
                    true,
                    true,
                );
            },
        );
        if cancel || close {
            self.workspace.deletion = None;
        } else if yes {
            self.workspace.deletion = None;
            self.action(|s| s.delete_item(&path, dir));
        }
    }

    fn delete_item(&mut self, path: &Path, dir: bool) -> Result<()> {
        ensure!(
            !self.busy() && self.pending.is_none(),
            "Poczekaj na zakończenie pracy."
        );
        let root = self
            .workspace
            .root
            .as_deref()
            .context("Brak folderu zapisów.")?;
        let base = root.canonicalize()?;
        let target = path.canonicalize()?;
        ensure!(
            path.starts_with(root) && target.starts_with(&base) && target != base,
            "Nie można usunąć tego katalogu."
        );
        crate::system::check_local_input(path)?;
        let meta = path.symlink_metadata()?;
        ensure!(
            if dir {
                meta.is_dir()
            } else {
                meta.is_file()
                    && path
                        .extension()
                        .is_some_and(|ext| ext.eq_ignore_ascii_case("nexora"))
            },
            "Element zmienił się. Odśwież folder."
        );
        let active = self.project.path.starts_with(path);
        let locked = self.project.locked();
        if active {
            self.flush()?;
            if !self.project.db.as_ref().is_some_and(Store::encrypted) {
                drop(self.project.db.take());
            }
        }
        let result = (|| -> Result<()> {
            if dir {
                std::fs::remove_dir_all(path)?;
            } else {
                check_sidecars(path)?;
                std::fs::remove_file(path)?;
            }
            Ok(())
        })();
        self.workspace.cache.clear();
        self.workspace.browser.dirty = true;
        self.workspace.protection.clear();
        if active {
            if result.is_err() && self.project.path.exists() {
                if self.project.db.is_none() {
                    let mut db = Store::open(&self.project.path)?;
                    if locked {
                        db.make_read_only();
                    }
                    self.project.db = Some(db);
                }
            } else {
                let stay = self.active_section() == PROJECTS;
                self.replace(Project::default());
                if stay {
                    self.navigate((PROJECTS, None), false);
                }
            }
        }
        result?;
        let w = &mut self.workspace;
        w.recent.retain(|p| !p.starts_with(path));
        w.pinned.retain(|p| !p.starts_with(path));
        w.keys.retain(|p, _| !p.starts_with(path));
        w.expanded.retain(|p| !p.starts_with(path));
        w.back.retain(|(p, _)| !p.starts_with(path));
        w.forward.retain(|(p, _)| !p.starts_with(path));
        if w.folder.as_ref().is_some_and(|p| p.starts_with(path)) {
            w.folder = path.parent().map(Path::to_owned);
        }
        if self.last_dir.as_ref().is_some_and(|p| p.starts_with(path)) {
            self.last_dir = w.folder.clone();
        }
        if self.legacy.as_ref().is_some_and(|p| p.starts_with(path)) {
            self.legacy = None;
        }
        w.moving = None;
        self.message = format!("Usunięto {}", path.display());
        self.move_passwords(path, None);
        Ok(())
    }

    fn rename_item(&mut self, from: &Path, dir: bool, name: &str) -> Result<()> {
        state::check_name(name)?;
        ensure!(from.is_dir() == dir, "Element zmienił się na dysku.");
        if !dir {
            self.ensure_unique_project(name, Some(from))?;
        }
        let file = if dir {
            name.to_owned()
        } else {
            format!("{name}.nexora")
        };
        self.relocate_item(
            from,
            from.parent().context("Brak folderu.")?,
            std::ffi::OsStr::new(&file),
        )?;
        self.message = format!("Zmieniono nazwę na „{file}”.");
        Ok(())
    }
    fn move_item(&mut self, from: &Path, destination: &Path) -> Result<()> {
        self.relocate_item(from, destination, from.file_name().context("Brak nazwy.")?)
    }
    fn relocate_item(
        &mut self,
        from: &Path,
        destination: &Path,
        file_name: &std::ffi::OsStr,
    ) -> Result<()> {
        ensure!(
            !self.busy() && self.pending.is_none(),
            "Poczekaj na zakończenie pracy."
        );
        let root = self
            .workspace
            .root
            .as_deref()
            .context("Brak folderu zapisów.")?;
        ensure!(
            from != root && from.starts_with(root) && destination.starts_with(root),
            "Wybierz element w folderze zapisów."
        );
        let base = root.canonicalize()?;
        let src = from.canonicalize()?;
        let dest = destination.canonicalize()?;
        ensure!(
            src != base
                && src.starts_with(&base)
                && dest.starts_with(&base)
                && destination.is_dir()
                && !dest.starts_with(&src),
            "Nie można przenieść elementu do tego folderu."
        );
        let meta = from.symlink_metadata()?;
        ensure!(
            !crate::system::is_reparse_point(&meta)
                && (meta.is_dir()
                    || meta.is_file()
                        && from
                            .extension()
                            .is_some_and(|x| x.eq_ignore_ascii_case("nexora"))),
            "Nieobsługiwany element."
        );
        let to = destination.join(file_name);
        if to == from {
            self.workspace.moving = None;
            return Ok(());
        }
        let mut pending = vec![(from.to_owned(), to.clone())];
        while let Some((old, new)) = pending.pop() {
            state::check_length(&new)?;
            let info = old.symlink_metadata()?;
            ensure!(
                !crate::system::is_reparse_point(&info),
                "Nie można przenosić dowiązań."
            );
            if info.is_dir() {
                state::check_name(
                    new.file_name()
                        .and_then(|n| n.to_str())
                        .context("Nieprawidłowa nazwa.")?,
                )?;
                for child in std::fs::read_dir(old)? {
                    let child = child?;
                    pending.push((child.path(), new.join(child.file_name())));
                }
            } else if new
                .extension()
                .is_some_and(|x| x.eq_ignore_ascii_case("nexora"))
            {
                state::check_project_name(&new)?;
            }
        }
        ensure!(
            !to.try_exists()? || to.canonicalize()? == src,
            "Element o tej nazwie już istnieje."
        );
        let locked = self.project.locked();
        let active = self.project.path.starts_with(from) && self.project.db.is_some();
        if active {
            self.flush()?;
            if !self.project.db.as_ref().is_some_and(Store::encrypted) {
                drop(self.project.db.take());
            }
        }
        let result = (|| -> Result<()> {
            if meta.is_file() {
                check_sidecars(from)?;
                check_sidecars(&to)?;
            }
            crate::system::move_new(from, &to)?;
            Ok(())
        })();
        if result.is_ok() {
            let remap = |path: &mut PathBuf| {
                if let Ok(tail) = path.strip_prefix(from) {
                    *path = if tail.as_os_str().is_empty() {
                        to.clone()
                    } else {
                        to.join(tail)
                    };
                }
            };
            let w = &mut self.workspace;
            remap(&mut self.project.path);
            remap(&mut w.path);
            for path in w
                .recent
                .iter_mut()
                .chain(&mut w.pinned)
                .chain(&mut w.folder)
                .chain(&mut self.last_dir)
                .chain(&mut self.legacy)
            {
                remap(path);
            }
            for (path, _) in w.back.iter_mut().chain(&mut w.forward) {
                remap(path);
            }
            w.expanded = std::mem::take(&mut w.expanded)
                .into_iter()
                .map(|mut p| {
                    remap(&mut p);
                    p
                })
                .collect();
            w.expanded.insert(destination.to_owned());
            w.cache.clear();
            w.browser.dirty = true;
            w.protection.clear();
            w.keys = std::mem::take(&mut w.keys)
                .into_iter()
                .map(|(mut p, k)| {
                    remap(&mut p);
                    (p, k)
                })
                .collect();
            w.moving = None;
            self.message = format!("Przeniesiono do {}", destination.display());
            self.move_passwords(from, Some(&to));
        }
        if active && let Some(db) = self.project.db.as_mut() {
            db.relocate(&self.project.path);
        } else if active {
            self.project.db = Some(
                Store::open(&self.project.path)
                    .with_context(|| format!("Otwórz ponownie {}", self.project.path.display()))?,
            );
        }
        if locked && let Some(db) = self.project.db.as_mut() {
            db.make_read_only();
        }
        result
    }

    pub(super) fn project_access(&mut self, path: &Path) -> Option<bool> {
        let open = self.workspace.unlocked_icon(path)?;
        let remembered = self
            .workspace
            .root
            .as_ref()
            .is_some_and(|root| path.starts_with(root))
            && !self.security.rejected.contains(path)
            && self
                .security
                .vault
                .as_ref()
                .is_some_and(|v| v.contains(path));
        Some(
            open || remembered
                || (self.project.path == path
                    && self.project.db.as_ref().is_some_and(Store::encrypted)),
        )
    }
    pub(super) fn start_folder(&mut self) {
        self.workspace.draft = Some(String::new());
        self.workspace.focus_draft = true;
    }
    pub(super) fn navigate(&mut self, target: Location, record: bool) {
        let w = &mut self.workspace;
        if record && w.current != target {
            w.back.push((w.path.clone(), w.current));
            w.forward.clear();
        }
        self.filters.panel = false;
        if target.0 == PROJECTS {
            w.browser.dirty = true;
        }
        w.current = target;

        if let Some(id) = target.1 {
            self.filters.clear();
            self.view = View::L3;
            self.table_state.focus(id);
        } else if target.0 == 1 {
            self.table_state.collapse();
        }
    }
    pub(super) fn jump(&mut self, n: usize) {
        self.navigate((n, None), true);
    }
    pub(super) fn unlocked(&mut self, project: Project, history: Option<bool>) {
        let previous = (self.workspace.path.clone(), self.workspace.current);
        self.workspace.traveling = history.is_some();
        self.replace(project);
        self.workspace.traveling = false;
        if let Some(back) = history {
            let w = &mut self.workspace;
            let (src, dst) = if back {
                (&mut w.back, &mut w.forward)
            } else {
                (&mut w.forward, &mut w.back)
            };
            if let Some((_, target)) = src.pop() {
                dst.push(previous);
                self.navigate(target, false);
            }
        }
    }
    fn travel(&mut self, back: bool) {
        let w = &mut self.workspace;
        let Some((path, target)) = (if back { &w.back } else { &w.forward }).last().cloned() else {
            return;
        };
        let previous = (w.path.clone(), w.current);
        if path != w.path {
            if self.busy() || self.pending.is_some() {
                return;
            }
            self.workspace.traveling = true;
            let result = self.switch_project(path);
            self.workspace.traveling = false;
            if let Some(dialog) = self.transfer.as_mut() {
                dialog.history = Some(back);
                return;
            }
            if let Some(dialog) = self.password.as_mut() {
                dialog.history = Some(back);
                return;
            }
            if let Err(e) = result {
                self.message = format!("{e:#}");
                return;
            }
        }
        let w = &mut self.workspace;
        if back {
            w.back.pop();
            w.forward.push(previous);
        } else {
            w.forward.pop();
            w.back.push(previous);
        }
        self.navigate(target, false);
    }
    pub(super) fn workspace_keys(&mut self, ctx: &egui::Context) {
        let key = |m, k| ctx.input_mut(|i| i.consume_key(m, k));
        use egui::Modifiers as M;
        if key(M::ALT, Key::ArrowLeft) {
            self.travel(true);
        }
        if key(M::ALT, Key::ArrowRight) {
            self.travel(false);
        }
        if self.panel_name().is_some() && key(M::COMMAND | M::SHIFT, Key::B) {
            self.toggle_panel();
        } else if key(M::COMMAND, Key::B) {
            self.toggle_rail(ctx);
        }
        if key(M::COMMAND, Key::Comma) {
            self.settings = true;
        }
        if key(M::NONE, Key::F1) {
            self.section = settings::Section::Guide;
            self.help = true;
        }
        if key(M::NONE, Key::F6) {
            self.show_rail(ctx);
            self.workspace.focus = true;
        }
        if self.active_section() == 2 && !self.project.reviews.is_empty() {
            let back = key(M::COMMAND | M::SHIFT, Key::Tab);
            if back || key(M::COMMAND, Key::Tab) {
                let now = if self.workspace.reports {
                    super::audit::ReviewTab::Reports
                } else {
                    self.workspace.review_tab
                };
                let next = now.step(!back);
                self.workspace.reports = next == super::audit::ReviewTab::Reports;
                if !self.workspace.reports {
                    self.workspace.review_tab = next;
                }
            }
        }
        if key(M::NONE, Key::Escape) {
            self.workspace.moving = None;
            self.workspace.draft = None;
        }
        if !self.busy() && self.pending.is_none() {
            if key(M::COMMAND, Key::O) {
                self.action(Self::open_dialog);
            }
            if key(M::COMMAND, Key::N) {
                self.action(|s| s.create(None));
            }
        }
    }
    pub(super) fn active_section(&self) -> usize {
        self.workspace.current.0
    }
    pub(super) fn history_buttons(&mut self, ui: &mut Ui) {
        use chrome::Icon::*;
        for (back, icon, title) in [
            (true, Back, "Wstecz  ·  Alt+←"),
            (false, Next, "Dalej  ·  Alt+→"),
        ] {
            let enabled = if back {
                !self.workspace.back.is_empty()
            } else {
                !self.workspace.forward.is_empty()
            };
            if chrome::tool(ui, self.p, icon, title, vec2(30., 30.), enabled).clicked() {
                self.travel(back);
            }
        }
    }
    pub(super) fn menus(&mut self, ui: &mut Ui) {
        fn setup(ui: &mut Ui) {
            ui.set_width(252.);
            ui.spacing_mut().interact_size.y = 29.;
            ui.spacing_mut().item_spacing.y = 2.;
            ui.spacing_mut().button_padding.x = 9.;
        }
        fn item(ui: &mut Ui, title: &str, key: &str, enabled: bool) -> bool {
            let button = Button::new(crate::i18n::tr(title))
                .shortcut_text(key)
                .min_size(vec2(ui.available_width(), 29.));
            if ui.add_enabled(enabled, button).clicked() {
                ui.close();
                true
            } else {
                false
            }
        }
        let idle = !self.busy() && self.pending.is_none();
        let data = !self.project.reviews.is_empty();
        let file = ui.menu_button(crate::i18n::tr("Plik"), |ui| {
            setup(ui);
            if item(ui, "Nowy projekt…", "Ctrl+N", idle) {
                self.action(|s| s.create(None));
            }
            if item(ui, "Nowy folder…", "", true) {
                self.show_rail(ui.ctx());
                self.start_folder();
            }
            if item(ui, "Otwórz…", "Ctrl+O", idle) {
                self.action(Self::open_dialog);
            }
            ui.separator();
            if item(ui, "Zapisz", "Ctrl+S", idle) {
                self.action(Self::save_project);
            }
            if item(
                ui,
                "Zapisz kopię…",
                "",
                !self.busy() && self.project.db.is_some(),
            ) {
                self.action(Self::copy_project);
            }
            ui.menu_button("Szablony", |ui| {
                setup(ui);
                let open = !self.busy() && self.project.db.is_some();
                if item(ui, "Zapisz projekt jako szablon…", "", open) {
                    self.profiles.dialog = Some(super::profiles::Dialog::SaveTemplate(
                        self.project.site.clone(),
                    ));
                }
                if item(ui, "Importuj szablon…", "", !self.busy()) {
                    self.action(Self::import_template);
                }
                if item(
                    ui,
                    "Eksportuj szablon projektu…",
                    "",
                    self.project.template.is_some(),
                ) {
                    self.action(Self::export_template);
                }
            });
            ui.separator();
            if item(
                ui,
                "Eksportuj hosty do CSV…",
                "Ctrl+E",
                data && self.can_export(),
            ) {
                self.action(Self::csv);
            }
            ui.separator();
            if item(ui, "Zamknij aplikację", "Alt+F4", true) {
                ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
            }
        });
        if ui.input(|i| i.key_pressed(Key::F10)) {
            file.response.request_focus();
        }
        ui.menu_button(crate::i18n::tr("Edytuj"), |ui| {
            setup(ui);
            if item(ui, "Szukaj w aplikacji", "Ctrl+F", true) {
                self.open_search();
            }
            if item(ui, "Szukaj hosta", "", data) {
                self.jump(1);
                self.view = View::L3;
                self.focus_search = true;
            }
            if item(ui, "Wyczyść filtry", "", data) {
                self.filters.clear();
            }
            if self.removed_in_review().is_some_and(|ids| !ids.is_empty())
                && item(
                    ui,
                    "Przywróć usunięte hosty z przeglądu",
                    "",
                    self.can_change_hosts(),
                )
                && let Some(&visit) = self.project.review_visits.get(self.current)
            {
                self.action(|s| s.set_removed_host(visit, None));
            }
            ui.menu_button("Dziennik", |ui| {
                setup(ui);
                ui.checkbox(&mut self.term.verbose, crate::i18n::tr("Pełny dziennik"));
                if item(ui, "Kopiuj dziennik", "", true) {
                    ui.ctx().copy_text(self.term.text());
                }
                if item(ui, "Wyczyść dziennik", "", true) {
                    self.term.clear();
                }
            });
            ui.separator();
            if item(ui, "Ustawienia…", "Ctrl+,", true) {
                self.settings = true;
            }
        });
        ui.menu_button(crate::i18n::tr("Widok"), |ui| {
            setup(ui);
            for (n, title) in SECTIONS.iter().enumerate() {
                if item(ui, title, &format!("Ctrl+{}", n + 1), true) {
                    self.jump(n);
                }
            }
            ui.separator();
            if item(
                ui,
                if self.rail_visible(ui.ctx()) {
                    "Ukryj projekty"
                } else {
                    "Pokaż projekty"
                },
                "Ctrl+B",
                true,
            ) {
                self.toggle_rail(ui.ctx());
            }
            if self.panel_name().is_some() {
                let action = if self.panel_open() { "Ukryj" } else { "Pokaż" };
                let title = match self.active_section() {
                    0 => "opcje skanu",
                    1 if self.view == View::L3 => "kartę hosta",
                    1 => "hosty na mapie",
                    _ => "historię przeglądów",
                };
                if item(ui, &format!("{action} {title}"), "Ctrl+Shift+B", true) {
                    self.toggle_panel();
                }
            }
        });
        ui.menu_button(crate::i18n::tr("Pomoc"), |ui| {
            setup(ui);
            for (name, key, section) in [
                ("Pomoc", "F1", settings::Section::Guide),
                ("Skróty klawiszowe", "", settings::Section::Shortcuts),
                ("O programie", "", settings::Section::About),
            ] {
                if item(ui, name, key, true) {
                    self.section = section;
                    self.help = true;
                }
            }
        });
    }
    pub(super) fn library(&mut self, ui: &mut Ui) {
        list_scroll_style(ui, self.p);
        let compact = ui.available_height() < 410.;
        let row = if compact { 23. } else { PROJECT_ROW };
        ui.spacing_mut().interact_size.y = row.min(26.);
        ui.spacing_mut().item_spacing.y = 2.;
        let pinned_height = 4. * row + 6.;
        let recent_height = 3. * row + 4.;
        for (i, title) in ["Przypięte", "Ostatnie"].into_iter().enumerate() {
            let arrow = if self.workspace.folded[i] {
                "▸"
            } else {
                "▾"
            };
            if ui
                .horizontal(|ui| {
                    ui.add_space(10.);
                    ui.add(
                        Button::new(
                            Text::new(format!("{title}   {arrow}"))
                                .font(bold(theme::UI_TEXT))
                                .color(self.p.muted),
                        )
                        .frame(false),
                    )
                    .clicked()
                })
                .inner
            {
                self.workspace.folded[i] ^= true;
            }
            if !self.workspace.folded[i] {
                let items = if i == 0 {
                    self.workspace.pinned.clone()
                } else {
                    self.workspace.recent.iter().take(3).cloned().collect()
                };
                if items.is_empty() {
                    ui.horizontal(|ui| {
                        ui.add_space(4.);
                        ui.label(
                            Text::new(if i == 0 {
                                "Brak przypiętych projektów"
                            } else {
                                "Brak ostatnich projektów"
                            })
                            .size(theme::UI_TEXT)
                            .color(self.p.muted),
                        );
                    });
                }
                egui::ScrollArea::vertical()
                    .id_salt(("library", i))
                    .animated(false)
                    .min_scrolled_height(0.)
                    .max_height(if i == 0 { pinned_height } else { recent_height })
                    .auto_shrink([false, true])
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        for path in &items {
                            ui.horizontal(|ui| {
                                ui.add_space(12.);
                                let pinned = self.workspace.pinned.contains(path);
                                let name = path.file_stem().unwrap_or_default().to_string_lossy();
                                let width = ui.available_width() - 40.;
                                let active = path == &self.project.path;
                                let (rect, r) =
                                    ui.allocate_exact_size(vec2(width, row), egui::Sense::click());
                                let start = branch(ui, rect, &[], self.p, r.hovered());
                                let painter =
                                    ui.painter().with_clip_rect(rect.intersect(ui.clip_rect()));
                                project_label(
                                    &painter,
                                    start,
                                    &name,
                                    self.p,
                                    active,
                                    self.project_access(path) == Some(false),
                                );
                                if ScrollArea::keyboard_focus(&r) {
                                    r.scroll_to_me(None);
                                }
                                if r.on_hover_text(path.display().to_string()).clicked()
                                    && !self.busy()
                                    && self.pending.is_none()
                                {
                                    if active {
                                        self.jump(usize::from(!self.rows.is_empty()));
                                    } else {
                                        self.action(|s| s.switch_project(path.clone()));
                                    }
                                }
                                if chrome::tool(
                                    ui,
                                    self.p,
                                    chrome::Icon::Pin(pinned),
                                    if pinned { "Odepnij" } else { "Przypnij" },
                                    vec2(26., row.min(26.)),
                                    true,
                                )
                                .clicked()
                                {
                                    self.workspace.toggle_pin(path);
                                }
                            });
                        }
                    });
            }
            ui.add_space(if compact { 2. } else { 10. });
        }
    }
    pub(super) fn root_picker(&mut self, ui: &mut Ui) {
        caption(&self.p, ui, "Folder zapisów");
        if let Some(root) = &self.workspace.root {
            ui.label(root.display().to_string());
        }
        if ui.button("Wybierz folder…").clicked() {
            self.choose_root();
        }
        ui.add_space(10.);
    }
    pub(super) fn choose_root(&mut self) {
        if let Some(root) = rfd::FileDialog::new().pick_folder() {
            self.workspace.root = Some(root);
            self.workspace.init();
            self.workspace
                .project(&self.project.path, !self.rows.is_empty());
        }
    }
    fn refresh_folders(&mut self, ctx: &egui::Context) {
        self.workspace.browser.dirty = true;
        let result = self.workspace.reload_tree();
        self.workspace.feedback = Some((result.is_ok(), ctx.input(|i| i.time)));
        if let Err(e) = result {
            self.message = format!("Błąd odświeżania: {e:#}");
        } else if self.message.starts_with("Błąd odświeżania:") {
            self.message.clear();
        }
        ctx.request_repaint();
    }

    pub(super) fn explorer(&mut self, ui: &mut Ui) {
        ui.horizontal(|ui| {
            ui.add_space(13.);
            ui.label(
                Text::new("Foldery")
                    .font(bold(theme::UI_TEXT))
                    .color(self.p.muted),
            );
            ui.with_layout(Flow::right_to_left(Align::Center), |ui| {
                ui.add_space(8.);
                if chrome::refresh_button(
                    ui,
                    self.p,
                    &mut self.workspace.feedback,
                    [
                        "Odśwież foldery",
                        "Odświeżono foldery",
                        "Nie udało się odświeżyć folderów",
                    ],
                    true,
                ) {
                    self.refresh_folders(ui.ctx());
                }
                if chrome::tool(
                    ui,
                    self.p,
                    chrome::Icon::New,
                    "Nowy folder",
                    vec2(26., 26.),
                    true,
                )
                .clicked()
                {
                    self.workspace.draft = Some(String::new());
                    self.workspace.focus_draft = true;
                }
            });
        });
        let Some(root) = self.workspace.root.clone() else {
            self.root_picker(ui);
            return;
        };
        if let Some(mut name) = self.workspace.draft.clone() {
            if let Some(path) = &self.workspace.folder {
                ui.label(path.display().to_string());
            }
            let input = ui.add(
                egui::TextEdit::singleline(&mut name)
                    .min_size(vec2(0., theme::FIELD_H))
                    .margin(egui::Margin::ZERO)
                    .align(egui::Align2::LEFT_CENTER)
                    .desired_width(ui.available_width())
                    .char_limit(80)
                    .hint_text("Nazwa folderu"),
            );
            if std::mem::take(&mut self.workspace.focus_draft) {
                input.request_focus();
            }
            self.workspace.draft = Some(name.clone());
            ui.horizontal(|ui| {
                if ui.button("Utwórz").clicked()
                    || (input.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)))
                {
                    self.action(|s| s.workspace.create_folder(&name));
                }
                if ui.button("Anuluj").clicked() {
                    self.workspace.draft = None;
                }
            });
        }
        if let Some(item) = &self.workspace.moving {
            ui.label(
                Text::new(format!(
                    "Przenieś {} · Ctrl+M w folderze",
                    item.file_name().unwrap_or_default().to_string_lossy()
                ))
                .color(self.p.accent2)
                .size(theme::UI_TEXT),
            );
        }
        list_scroll_style(ui, self.p);
        egui::ScrollArea::both()
            .id_salt(("folders", &root))
            .animated(false)
            .auto_shrink([false, false])
            .show_viewport(ui, |ui, viewport| {
                let right = ui.min_rect().left() + viewport.right();
                Frame::new()
                    .inner_margin(Margin {
                        left: 12,
                        right: 6,
                        top: 0,
                        bottom: 0,
                    })
                    .show(ui, |ui| {
                        self.folder_rows(ui, root.clone(), right - 6.);
                    });
            });
    }
    fn folder_rows(&mut self, ui: &mut Ui, root: PathBuf, right: f32) {
        ui.spacing_mut().item_spacing.y = 0.;
        let mut transfer = None;
        let mut stack = vec![(root, true, 0usize, false)];
        let mut levels = Vec::new();
        while let Some((path, dir, depth, more)) = stack.pop() {
            levels.truncate(depth.saturating_sub(1));
            if depth > 0 {
                levels.push(more);
            }
            let current = self.project.path == path;
            let open = self.workspace.expanded.contains(&path) && (dir || current);
            let selected = if dir {
                self.workspace.folder.as_ref() == Some(&path)
            } else {
                current
            };
            let label = if dir {
                path.file_name()
            } else {
                path.file_stem()
            }
            .unwrap_or(path.as_os_str())
            .to_string_lossy();
            let width = tree_width(ui, depth, &label)
                + if dir { 0. } else { 20. }
                + if depth > 0 { 28. } else { 0. };
            let (rect, _) = ui.allocate_exact_size(
                vec2(ui.available_width().max(width), PROJECT_ROW),
                egui::Sense::hover(),
            );
            let movable = depth > 0 && !self.busy() && self.pending.is_none();
            let mut rect = rect;
            rect.max.x = right - if depth > 0 { 28. } else { 0. };
            let r = ui.interact(
                rect,
                ui.make_persistent_id(("tree", &path)),
                if movable {
                    egui::Sense::click_and_drag()
                } else {
                    egui::Sense::click()
                },
            );
            if depth > 0 {
                let area = egui::Rect::from_center_size(
                    egui::pos2(right - 14., rect.center().y),
                    vec2(26., 24.),
                );
                let button = ui.interact(
                    area,
                    ui.make_persistent_id(("item-actions", &path)),
                    if movable {
                        egui::Sense::click()
                    } else {
                        egui::Sense::hover()
                    },
                );
                if ScrollArea::keyboard_focus(&button) {
                    button.scroll_to_me(None);
                }
                let popup = egui::Popup::menu(&button).id(egui::Id::unique(("tree-menu", &path)));
                let highlight = button.hovered() || button.has_focus() || popup.is_open();
                if highlight {
                    ui.painter().rect_filled(area, 5., self.p.card);
                }
                for dx in [-5., 0., 5.] {
                    ui.painter().circle_filled(
                        area.center() + vec2(dx, 0.),
                        1.4,
                        if highlight { self.p.text } else { self.p.muted },
                    );
                }
                let shortcut = |key| {
                    movable
                        && (r.has_focus() || button.has_focus())
                        && ui.input_mut(|i| i.consume_key(egui::Modifiers::NONE, key))
                };
                let mut rename = shortcut(Key::F2);
                let mut delete = shortcut(Key::Delete);
                if movable {
                    popup.show(|ui| {
                        ui.set_min_width(162.);
                        ui.spacing_mut().interact_size.y = 28.;
                        ui.spacing_mut().item_spacing.y = 2.;
                        if ui
                            .add(Button::new("Zmień nazwę").shortcut_text("F2"))
                            .clicked()
                        {
                            rename = true;
                            ui.close();
                        }
                        if !dir {
                            let encrypted = self.workspace.unlocked_icon(&path).is_some();
                            if ui
                                .add_enabled(encrypted, Button::new("Zmień hasło…"))
                                .on_disabled_hover_text(
                                    "Starszy projekt nie ma hasła. Zapisz zaszyfrowaną kopię.",
                                )
                                .clicked()
                            {
                                self.action(|s| s.prompt(path.clone(), password::Intent::Change));
                                ui.close();
                            }
                            let pin = if self.workspace.pinned.contains(&path) {
                                "Odepnij"
                            } else {
                                "Przypnij"
                            };
                            if ui.button(pin).clicked() {
                                self.workspace.toggle_pin(&path);
                                ui.close();
                            }
                        }
                        ui.separator();
                        if ui
                            .add(
                                Button::new(Text::new("Usuń").color(self.p.bad))
                                    .shortcut_text("Del"),
                            )
                            .clicked()
                        {
                            delete = true;
                            ui.close();
                        }
                    });
                }
                if rename {
                    let name = if dir {
                        path.file_name()
                    } else {
                        path.file_stem()
                    }
                    .unwrap_or_default()
                    .to_string_lossy()
                    .into_owned();
                    self.workspace.rename = Some(Rename {
                        path: path.clone(),
                        dir,
                        name,
                        focus: true,
                        error: String::new(),
                    });
                } else if delete {
                    self.workspace.deletion = Some((path.clone(), dir));
                }
            }
            if movable {
                r.dnd_set_drag_payload(path.clone());
                if r.dragged() {
                    ui.ctx().set_cursor_icon(egui::CursorIcon::Grabbing);
                    if let Some(pos) = ui.ctx().pointer_hover_pos() {
                        let clip = ui.clip_rect();
                        if pos.y < clip.top() + 22. || pos.y > clip.bottom() - 22. {
                            let dy = if pos.y < clip.center().y { 12. } else { -12. };
                            ui.scroll_with_delta(vec2(0., dy));
                            ui.ctx().request_repaint();
                        }
                        let painter = ui
                            .ctx()
                            .layer_painter(egui::LayerId::new(egui::Order::Tooltip, r.id));
                        let g = painter.layout_no_wrap(
                            label.to_string(),
                            bold(theme::UI_TEXT),
                            self.p.text,
                        );
                        let at = pos + vec2(16., 16.);
                        painter.rect_filled(
                            egui::Rect::from_min_size(at, g.size()).expand(6.),
                            5.,
                            self.p.raised,
                        );
                        painter.galley(at, g, self.p.text);
                    }
                }
            }
            let over = dir
                && r.dnd_hover_payload::<PathBuf>()
                    .is_some_and(|src| !path.starts_with(src.as_path()));
            if dir && let Some(src) = r.dnd_release_payload::<PathBuf>() {
                transfer = Some(((*src).clone(), path.clone()));
            }
            if r.has_focus() && ui.input_mut(|i| i.consume_key(egui::Modifiers::COMMAND, Key::M)) {
                if let Some(src) = self.workspace.moving.clone() {
                    if dir {
                        transfer = Some((src, path.clone()));
                    }
                } else if movable {
                    self.workspace.moving = Some(path.clone());
                }
            }
            let color = if over || selected || self.workspace.moving.as_ref() == Some(&path) {
                self.p.accent2
            } else {
                self.p.muted
            };
            let origin = branch(ui, rect, &levels, self.p, r.hovered() || over);
            let painter = ui.painter().with_clip_rect(rect.intersect(ui.clip_rect()));
            if over {
                painter.rect_stroke(rect, 4., Stroke::new(1., color), egui::StrokeKind::Inside);
            }
            let arrow = if open {
                [(-4., -2.), (0., 2.), (4., -2.)]
            } else {
                [(-2., -4.), (2., 0.), (-2., 4.)]
            };
            painter.add(egui::Shape::line(
                arrow
                    .into_iter()
                    .map(|(x, y)| origin + vec2(x, y))
                    .collect(),
                Stroke::new(1.3, color),
            ));
            let center = origin + vec2(19., 0.);
            if dir {
                chrome::paint_icon(&painter, chrome::Icon::Folder, center, color);
                rail_label(&painter, center + vec2(16., 0.), &label, self.p.text);
            } else if ui.is_rect_visible(rect) {
                let moving = self.workspace.moving.as_ref() == Some(&path);
                chrome::paint_icon(
                    &painter,
                    chrome::Icon::Project,
                    center,
                    if current || moving {
                        self.p.accent2
                    } else {
                        self.p.muted
                    },
                );
                project_label(
                    &painter,
                    center + vec2(16., 0.),
                    &label,
                    self.p,
                    current,
                    self.project_access(&path) == Some(false),
                );
            }
            let r = r.on_hover_text(path.display().to_string());
            if self.workspace.reveal.as_ref() == Some(&path)
                || std::mem::take(&mut self.workspace.focus)
            {
                self.workspace.reveal = None;
                r.request_focus();
                r.scroll_to_me(None);
            } else if ScrollArea::keyboard_focus(&r) {
                r.scroll_to_me(None);
            }
            let expand = r.has_focus()
                && ui.input(|i| {
                    i.modifiers.is_none()
                        && i.key_pressed(if open {
                            Key::ArrowLeft
                        } else {
                            Key::ArrowRight
                        })
                });
            if r.clicked() || expand {
                if dir {
                    self.workspace.folder = Some(path.clone());
                }
                if dir || current {
                    if open {
                        self.workspace.expanded.remove(&path);
                    } else {
                        self.workspace.expanded.insert(path.clone());
                    }
                } else if !self.busy() && self.pending.is_none() {
                    self.action(|s| s.switch_project(path.clone()));
                }
            }
            if !open {
                continue;
            }
            if dir {
                if !self.workspace.cache.contains_key(&path) {
                    match children(&path) {
                        Ok(entries) => {
                            self.workspace.cache.insert(path.clone(), entries);
                        }
                        Err(e) => {
                            ui.label(e.to_string());
                            continue;
                        }
                    }
                }
                let entries = &self.workspace.cache[&path];
                stack.extend(
                    entries
                        .iter()
                        .enumerate()
                        .rev()
                        .map(|(i, (p, d))| (p.clone(), *d, depth + 1, i + 1 < entries.len())),
                );
            } else if current {
                self.host_tree(ui, &levels);
            }
        }
        if let Some((from, to)) = transfer {
            self.action(|s| s.move_item(&from, &to));
        }
    }
    fn host_tree(&mut self, ui: &mut Ui, ancestors: &[bool]) {
        let mut levels = ancestors.to_vec();
        levels.push(false);
        let depth = levels.len();
        if self.rows.is_empty() {
            let (rect, _) = ui.allocate_exact_size(
                vec2(ui.available_width(), PROJECT_ROW),
                egui::Sense::hover(),
            );
            let start = branch(ui, rect, &levels, self.p, false);
            ui.painter().text(
                start + vec2(12., 0.),
                egui::Align2::LEFT_CENTER,
                "Brak hostów",
                FontId::proportional(theme::UI_TEXT),
                self.p.muted,
            );
            return;
        }
        let mut selected = None;
        let len = self.rows.len();
        let label_width = *self.workspace.host_width.get_or_insert_with(|| {
            let font = FontId::proportional(theme::UI_TEXT);
            ui.fonts_mut(|f| {
                self.rows
                    .iter()
                    .map(|row| {
                        host_label(row)
                            .chars()
                            .map(|c| f.glyph_width(&font, c))
                            .sum::<f32>()
                    })
                    .fold(0., f32::max)
            })
        });
        let width = ui
            .available_width()
            .max(80. + depth as f32 * 18. + label_width);
        let cursor = &mut self.workspace.host_cursor;
        *cursor = (*cursor).min(len - 1);
        let id = ui.make_persistent_id("host-list");
        let focused = ui.memory(|m| m.has_focus(id));
        let (area, _) = ui.allocate_exact_size(vec2(width, 28. * len as f32), egui::Sense::hover());
        let response = ui.interact(area, id, egui::Sense::focusable_noninteractive());
        let row_rect = |i: usize| {
            egui::Rect::from_min_size(area.min + vec2(0., 28. * i as f32), vec2(area.width(), 28.))
        };
        if focused {
            let before = *cursor;
            ui.input(|i| {
                if i.key_pressed(Key::ArrowDown) {
                    *cursor = (*cursor + 1).min(len - 1);
                }
                if i.key_pressed(Key::ArrowUp) {
                    *cursor = cursor.saturating_sub(1);
                }
                if i.key_pressed(Key::Home) {
                    *cursor = 0;
                }
                if i.key_pressed(Key::End) {
                    *cursor = len - 1;
                }
                if i.key_pressed(Key::Enter) || i.key_pressed(Key::Space) {
                    selected = Some(self.rows[*cursor].h.id);
                }
            });
            if *cursor != before || response.gained_focus() {
                let mut target = row_rect(*cursor);
                target.min.x = ui.clip_rect().center().x;
                target.max.x = target.min.x + 1.;
                ui.scroll_to_rect(target, None);
            }
        }
        let visible = area.intersect(ui.clip_rect());
        let first = ((visible.top() - area.top()) / 28.).floor() as usize;
        let end = (((visible.bottom() - area.top()) / 28.).ceil() as usize).min(len);
        for i in first..end {
            let row = &self.rows[i];
            let name = host_label(row);
            let rect = row_rect(i);
            let r = ui.interact(
                rect,
                ui.scope_id().with(row.h.id),
                egui::Sense::click() - egui::Sense::focusable_noninteractive(),
            );
            levels[depth - 1] = i + 1 < len;
            let origin = branch(
                ui,
                rect,
                &levels,
                self.p,
                r.hovered() || (focused && i == *cursor),
            );
            let kind = row.h.category;
            let active = self.table_state.selected == Some(row.h.id);
            kind.paint(
                ui,
                origin + vec2(19., 0.),
                if active { self.p.accent2 } else { self.p.muted },
            );
            rail_label(
                &ui.painter().with_clip_rect(rect.intersect(ui.clip_rect())),
                origin + vec2(35., 0.),
                &name,
                if active { self.p.accent2 } else { self.p.text },
            );
            if r.on_hover_text(format!("{} · {name}", kind.label()))
                .clicked()
            {
                *cursor = i;
                selected = Some(row.h.id);
            }
        }
        if let Some(id) = selected {
            self.navigate((1, Some(id)), true);
        }
    }
    pub(super) fn document(&mut self, ui: &mut Ui) {
        let page = self.active_section();
        let h = ui.available_height();
        ui.push_id((SECTIONS[page], &self.project.path.clone()), |ui| {
            ui.set_clip_rect(ui.clip_rect().intersect(ui.available_rect_before_wrap()));
            if page == PROJECTS {
                self.projects_page(ui);
            } else if page == 0 {
                self.scan_page(ui);
            } else if self.project.reviews.is_empty() {
                ui.add_space(h * 0.28);
                ui.vertical_centered(|ui| {
                    ui.label(Text::new(SECTIONS[page]).font(bold(27.)));
                    ui.label(
                        Text::new(if page == 1 {
                            "Otwórz projekt z hostami lub wykonaj pierwszy skan."
                        } else {
                            "Zapisane przeglądy i porównania pojawią się tutaj."
                        })
                        .color(self.p.muted),
                    );
                    if ui.add(ghost(&self.p, "Przejdź do skanu")).clicked() {
                        self.jump(0);
                    }
                });
            } else {
                ui.allocate_ui(vec2(ui.available_width(), h), |ui| {
                    if page == 1 {
                        self.network(ui)
                    } else {
                        self.reviews(ui)
                    }
                });
            }
        });
    }
}

pub(super) fn check_sidecars(project: &Path) -> Result<()> {
    for suffix in ["-wal", "-shm", "-journal"] {
        let mut side = project.as_os_str().to_owned();
        side.push(suffix);
        ensure!(
            !Path::new(&side).try_exists()?,
            "Projekt jest używany lub wymaga odzyskania. Zamknij inne okna projektu."
        );
    }
    Ok(())
}

// Zmieniamy przezroczystość samych liter, więc tło zaznaczenia pozostaje widoczne.
fn rail_label(
    painter: &egui::Painter,
    start: egui::Pos2,
    label: &str,
    color: egui::Color32,
) -> egui::Rect {
    faded_label(painter, start, label, color, true)
}

pub(super) fn faded_label(
    painter: &egui::Painter,
    start: egui::Pos2,
    label: &str,
    color: egui::Color32,
    fade_left: bool,
) -> egui::Rect {
    let mut text = painter.layout_no_wrap(
        label.to_owned(),
        FontId::proportional(theme::UI_TEXT),
        color,
    );
    let at = start - vec2(0., text.size().y / 2.);
    let bounds = egui::Rect::from_min_size(at, text.size());
    let clip = painter.clip_rect();
    if bounds.intersects(clip) {
        let end = clip.right() - 6.;
        let left = if fade_left {
            clip.left() + 4.
        } else {
            f32::NEG_INFINITY
        };
        if bounds.right() > end - 24. || bounds.left() < left {
            for row in &mut std::sync::Arc::make_mut(&mut text).rows {
                let origin = at.x + row.pos.x;
                for vertex in &mut std::sync::Arc::make_mut(&mut row.row).visuals.mesh.vertices {
                    let x = origin + vertex.pos.x;
                    let fade = ((end - x) / 24.).min((x - left) / 12.).clamp(0., 1.);
                    vertex.color = vertex.color.gamma_multiply(fade);
                }
            }
        }
        painter.galley(at, text, color);
    }
    bounds
}

fn project_label(
    painter: &egui::Painter,
    center: egui::Pos2,
    name: &str,
    p: Palette,
    current: bool,
    locked: bool,
) {
    let max_x = painter.clip_rect().right() - if locked { 17. } else { 0. };
    let mut clip = painter.clip_rect();
    clip.max.x = max_x;
    let bounds = rail_label(
        &painter.with_clip_rect(clip),
        center,
        name,
        if current { p.accent2 } else { p.text },
    );
    if locked {
        let c = egui::pos2(bounds.right().min(max_x) + 10., center.y + 1.6);
        let pen = Stroke::new(1., p.muted);
        painter.rect_stroke(
            egui::Rect::from_center_size(c, vec2(7.2, 5.6)),
            1.2,
            pen,
            egui::StrokeKind::Middle,
        );
        let mut arc = vec![c + vec2(-2., -2.8)];
        for i in 0..=10 {
            let a = i as f32 * std::f32::consts::PI / 10.;
            arc.push(c + vec2(-2. * a.cos(), -4. - 2. * a.sin()));
        }
        arc.push(c + vec2(2., -2.8));
        painter.add(egui::Shape::line(arc, pen));
    }
}

pub(super) fn list_scroll_style(ui: &mut Ui, p: Palette) {
    ui.spacing_mut().scroll = egui::style::ScrollStyle {
        bar_width: 5.,
        bar_inner_margin: 2.,
        bar_outer_margin: 0.,
        foreground_color: true,
        ..egui::style::ScrollStyle::solid()
    };
    ui.visuals_mut().widgets.inactive.fg_stroke.color = p.muted.gamma_multiply(0.75);
    ui.visuals_mut().widgets.hovered.fg_stroke.color = p.accent2;
}

pub(super) fn host_label(row: &super::hosts::Row) -> String {
    let name = format!("{}  {}", row.fields[1], row.fields[5]);
    if name.trim().is_empty() {
        row.fields[2].clone()
    } else {
        name
    }
}

fn tree_width(ui: &Ui, depth: usize, label: &str) -> f32 {
    80. + 18. * depth as f32
        + ui.painter()
            .layout_no_wrap(
                label.to_owned(),
                FontId::proportional(theme::UI_TEXT),
                ui.visuals().text_color(),
            )
            .size()
            .x
}

fn branch(ui: &Ui, rect: egui::Rect, levels: &[bool], p: Palette, hover: bool) -> egui::Pos2 {
    let painter = ui.painter().with_clip_rect(rect.intersect(ui.clip_rect()));
    if hover {
        painter.rect_filled(rect.shrink2(vec2(0., 1.)), 4., p.card);
    }
    let start = rect.left_center() + vec2(9., 0.);
    let line = Stroke::new(1., p.muted.gamma_multiply(0.34));
    let depth = levels.len();
    for (n, &more) in levels.iter().enumerate() {
        let x = start.x + n as f32 * 18.;
        if more {
            painter.vline(x, rect.y_range(), line);
        } else if n + 1 == depth {
            painter.vline(x, rect.top()..=start.y, line);
        }
        if n + 1 == depth {
            painter.hline(x..=x + 9., start.y, line);
        }
    }
    start + vec2(depth as f32 * 18., 0.)
}

pub(super) fn children(path: &Path) -> Result<Vec<(PathBuf, bool)>> {
    use std::os::windows::fs::MetadataExt;
    let mut entries = vec![];
    for entry in std::fs::read_dir(path)? {
        let entry = entry?;
        let meta = entry.metadata()?;
        if meta.file_attributes() & 0x400 != 0 {
            continue;
        }
        let path = entry.path();
        if meta.is_dir()
            || meta.is_file()
                && path
                    .extension()
                    .is_some_and(|s| s.eq_ignore_ascii_case("nexora"))
        {
            entries.push((path, meta.is_dir()));
        }
    }
    entries.sort_by_key(|(p, d)| (!d, p.to_string_lossy().to_lowercase()));
    Ok(entries)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn project_labels_only_draw_a_closed_lock_when_needed() {
        let ctx = egui::Context::default();
        for locked in [false, true] {
            let mut out = ctx.run_ui(Default::default(), |ui| {
                project_label(
                    ui.painter(),
                    egui::pos2(16., 25.),
                    "Domek3",
                    theme::DARK,
                    false,
                    locked,
                );
            });
            out.textures_delta.clear();
            let shapes: Vec<_> = out
                .shapes
                .iter()
                .filter(|s| !matches!(s.shape, egui::Shape::Noop))
                .collect();
            assert_eq!(shapes.len(), if locked { 3 } else { 1 });
            assert!(
                matches!(&shapes[0].shape,egui::Shape::Text(t) if t.galley.text()=="Domek3" && (t.pos.x-16.).abs()<1.)
            );
            if locked {
                assert!(
                    matches!(&shapes[2].shape,egui::Shape::Path(p) if p.points.first().unwrap().y==p.points.last().unwrap().y)
                );
            }
        }
    }

    #[test]
    fn rail_text_fades_before_actions() {
        let ctx = egui::Context::default();
        let mut out = ctx.run_ui(Default::default(), |ui| {
            let clip = egui::Rect::from_min_size(egui::Pos2::ZERO, vec2(130., 28.));
            rail_label(
                &ui.painter().with_clip_rect(clip),
                egui::pos2(16., 14.),
                "Bardzo długa nazwa projektu przy przycisku",
                egui::Color32::WHITE,
            );
        });
        let text = out
            .shapes
            .iter()
            .find_map(|s| match &s.shape {
                egui::Shape::Text(t) => Some(t),
                _ => None,
            })
            .unwrap();
        out.textures_delta.clear();
        let vertices = &text.galley.rows[0].visuals.mesh.vertices;
        assert!(vertices.iter().any(|v| v.color.a() == 255));
        assert!(vertices.iter().any(|v| (1..255).contains(&v.color.a())));
        assert!(
            vertices
                .iter()
                .filter(|v| v.pos.x + text.pos.x >= 124.)
                .all(|v| v.color.a() == 0)
        );
    }

    #[test]
    fn reload_button_aligned_and_feedback_expires() -> Result<()> {
        use egui::{Event, PointerButton};
        let d = tempfile::tempdir()?;
        let mut a = App::default();
        a.workspace.root = Some(d.path().to_owned());
        a.workspace.init();
        let ctx = egui::Context::default();
        a.set_mode(&ctx, Mode::Dark);
        let frame = |a: &mut App, time, events| {
            let mut out = ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        vec2(1366., 768.),
                    )),
                    time: Some(time),
                    events,
                    ..Default::default()
                },
                |ui| a.shell(ui),
            );
            out.textures_delta.clear();
            out.shapes
        };
        let shapes = frame(&mut a, 0., vec![]);
        let y = shapes
            .iter()
            .find_map(|s| match &s.shape {
                egui::Shape::Text(t) if t.galley.text() == "Foldery" => {
                    Some(t.visual_bounding_rect().center().y)
                }
                _ => None,
            })
            .unwrap();
        let pos = egui::pos2(chrome::RAIL - 21., y);
        let button = |pressed| Event::PointerButton {
            pos,
            button: PointerButton::Primary,
            pressed,
            modifiers: Default::default(),
        };
        frame(&mut a, 0.1, vec![Event::PointerMoved(pos), button(true)]);
        frame(&mut a, 0.2, vec![button(false)]);
        assert!(a.workspace.feedback.unwrap().0);
        let check = frame(&mut a, 0.5, vec![]);
        assert!(check.iter().any(|s|matches!(&s.shape,egui::Shape::Path(p) if p.points.len()==3 && p.points[0].distance(pos)<9.)));
        frame(&mut a, 2., vec![]);
        assert!(a.workspace.feedback.is_none());
        Ok(())
    }
    #[test]
    fn refresh_reads_open_folders_and_reports_failure() -> Result<()> {
        let d = tempfile::tempdir()?;
        let mut app = App::default();
        let ctx = egui::Context::default();
        let root = d.path().join("Foldery");
        let nested = root.join("Biuro");
        std::fs::create_dir_all(&nested)?;
        app.workspace.root = Some(root.clone());
        app.workspace.init();
        app.workspace.expanded.insert(nested.clone());
        app.refresh_folders(&ctx);
        assert!(app.workspace.feedback.unwrap().0);
        assert!(app.workspace.cache[&nested].is_empty());
        std::fs::write(nested.join("Dodany.nexora"), b"test")?;
        app.refresh_folders(&ctx);
        assert_eq!(app.workspace.cache[&nested].len(), 1);
        std::fs::rename(&root, d.path().join("Przeniesiono"))?;
        app.refresh_folders(&ctx);
        assert!(!app.workspace.feedback.unwrap().0);
        assert!(app.message.contains("Błąd odświeżania"));
        assert_eq!(app.workspace.cache[&nested].len(), 1);
        Ok(())
    }
    #[test]
    fn keyboard_navigation_and_menus() -> Result<()> {
        use egui::{Event, Modifiers as M};
        let ctx = egui::Context::default();
        let mut a = App::default();
        let root = tempfile::tempdir()?;
        a.workspace.root = Some(root.path().to_owned());
        a.workspace.init();
        a.show_sample()?;
        a.set_mode(&ctx, Mode::Light);
        let press = |a: &mut App, key, modifiers| {
            let input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    vec2(1040., 640.),
                )),
                events: vec![
                    Event::ModifiersChanged(modifiers),
                    Event::Key {
                        key,
                        physical_key: None,
                        pressed: true,
                        repeat: false,
                        modifiers,
                    },
                ],
                ..Default::default()
            };
            let mut out = ctx.run_ui(input, |ui| a.shell(ui));
            out.textures_delta.clear();
        };
        press(&mut a, Key::Num4, M::COMMAND);
        assert_eq!(a.workspace.current.0, PROJECTS);
        press(&mut a, Key::ArrowLeft, M::ALT);
        press(&mut a, Key::Num3, M::COMMAND);
        assert_eq!(a.workspace.current.0, 2);
        press(&mut a, Key::ArrowLeft, M::ALT);
        assert_eq!(a.workspace.current.0, 1);
        press(&mut a, Key::ArrowRight, M::ALT);
        assert_eq!(a.workspace.current.0, 2);
        press(&mut a, Key::B, M::COMMAND);
        assert!(!a.wide);
        press(&mut a, Key::F6, M::NONE);
        assert!(a.wide);
        let tree = ctx.memory(|m| m.focused()).unwrap();
        press(&mut a, Key::F10, M::NONE);
        assert_ne!(ctx.memory(|m| m.focused()).unwrap(), tree);
        press(&mut a, Key::Comma, M::COMMAND);
        assert!(a.settings);
        press(&mut a, Key::Escape, M::NONE);
        assert!(!a.settings);
        Ok(())
    }

    #[test]
    fn folders_are_scoped_and_persist_independently_of_exports() -> Result<()> {
        let d = tempfile::tempdir()?;
        let root = d.path().to_owned();
        let mut a = App::default();
        a.workspace.root = Some(root.clone());
        a.workspace.init();
        for bad in [".", "..", "../escape", "a/b", "a\\b", "C:foo", "  "] {
            assert!(a.workspace.create_folder(bad).is_err());
        }
        a.workspace.create_folder("Hala")?;
        a.workspace.create_folder("Piętro 1")?;
        let dest = root.join("Hala").join("Piętro 1");
        assert_eq!(a.workspace.destination(), Some(dest.clone()));
        let path = dest.join("Test.nexora");
        drop(Store::create(&path, "Test")?);
        std::fs::write(dest.join("skip.txt"), "")?;
        assert_eq!(children(&dest)?, [(path.clone(), false)]);
        a.switch_project(path.clone())?;
        assert!(a.workspace.expanded.contains(&path));
        let second = root.join("Second.nexora");
        drop(Store::create(&second, "Second")?);
        a.switch_project(second.clone())?;
        a.travel(true);
        assert_eq!(a.project.path, path);
        a.travel(false);
        assert_eq!(a.project.path, second);
        assert_eq!(a.workspace.recent, [second.clone(), path]);
        a.last_dir = Some(dest);
        let mut b = App::default();
        b.restore_prefs(&a.prefs_json());
        assert_eq!(b.workspace.root, Some(root));
        Ok(())
    }

    #[test]
    fn manual_device_data_survives_reopen_without_changing_observations() -> Result<()> {
        use crate::model::{Kind, ObservationKey::*};
        let d = tempfile::tempdir()?;
        let path = d.path().join("Test.nexora");
        let sample = state::sample(&AtomicBool::new(false))?;
        let review = &sample[0];
        let mut db = Store::create(&path, "Test")?;
        db.save_scan(&review.scan, &review.hosts)?;
        drop(db);
        let mut a = App::default();
        a.open(path.clone())?;
        let mut h = a.rows[0].h.clone();
        assert_eq!(h.category, Kind::Other);
        let raw = a.project.reviews[0].scan.observations.clone();
        h.category = Kind::Lte;
        h.details.insert(Ip, "192.0.2.221".into());
        h.details.insert(Mac, "02:00:00:00:00:AB".into());
        h.details.insert(Serial, "ABC123".into());
        a.apply_host(&h);
        a.host_edits.insert(h.id, h.clone());
        a.touch(|d| d.host = true);
        a.flush()?;
        drop(a);
        let mut b = App::default();
        b.open(path)?;
        let row = b.rows.iter().find(|r| r.h.id == h.id).unwrap();
        assert_eq!(row.fields[1], "192.0.2.221");
        assert_eq!(row.fields[2], "02:00:00:00:00:AB");
        assert_eq!(row.fields[4], "Router LTE");
        assert_eq!(row.h.details, h.details);
        assert_eq!(b.project.reviews[0].scan.observations, raw);
        b.navigate((1, Some(h.id)), true);
        b.jump(2);
        b.travel(true);
        assert_eq!(b.workspace.current, (1, Some(h.id)));
        b.travel(false);
        assert_eq!(b.workspace.current, (2, None));
        b.travel(true);
        b.jump(0);
        assert!(b.workspace.forward.is_empty());
        Ok(())
    }

    #[test]
    fn rename_and_session_unlock_preserve_project_identity() -> Result<()> {
        let d = tempfile::tempdir()?;
        let root = d.path();
        let folder = root.join("A");
        std::fs::create_dir(&folder)?;
        let mut app = App::default();
        app.workspace.root = Some(root.to_owned());
        app.workspace.init();
        let path = folder.join("Stary.nexora");
        let password = "Testowe hasło do projektu!1";
        app.create_protected(path.clone(), None, password)?;
        app.workspace.toggle_pin(&path);
        assert!(app.rename_item(&path, false, "CON").is_err());
        let other = root.join("Inny.nexora");
        app.create_protected(other.clone(), None, "Drugie hasło projektu!2")?;
        assert!(app.rename_item(&folder, true, "Inny.nexora").is_err());
        app.rename_item(&path, false, "Nowy")?;
        app.rename_item(&folder, true, "B")?;
        let new = root.join("B/Nowy.nexora");
        assert_eq!(app.workspace.pinned.as_slice(), std::slice::from_ref(&new));
        assert_eq!(app.workspace.unlocked_icon(&new), Some(true));
        assert!(!app.workspace.keys.contains_key(&path));
        app.travel(true);
        assert_eq!(app.project.path, new);
        assert!(app.password.is_none());
        assert_eq!(app.project.site, "Stary");
        app.rename_item(&new, false, "Sieć")?;
        let renamed = root.join("B/Sieć.nexora");
        assert_eq!(app.project.path, renamed);
        app.project.site = "Zapis".into();
        app.touch(|d| d.site = true);
        app.flush()?;
        app.switch_project(other.clone())?;
        app.switch_project(renamed.clone())?;
        assert_eq!(app.project.site, "Zapis");
        assert!(app.password.is_none());
        assert_eq!(Store::unlock(&renamed, password)?.site()?, "Zapis");
        let mut fresh = App::default();
        assert_eq!(fresh.workspace.unlocked_icon(&renamed), Some(false));
        fresh.switch_project(renamed.clone())?;
        assert!(fresh.password.is_some());
        app.switch_project(other.clone())?;
        std::fs::copy(&other, &renamed)?;
        app.switch_project(renamed.clone())?;
        assert!(app.password.is_some());
        assert_eq!(app.project.path, other);
        assert_eq!(app.workspace.unlocked_icon(&renamed), Some(false));
        Ok(())
    }

    #[test]
    fn protected_project_keeps_its_key_when_moved() -> Result<()> {
        let d = tempfile::tempdir()?;
        let root = d.path().to_owned();
        let path = root.join("Projekt.nexora");
        let target = root.join("Biuro");
        std::fs::create_dir(&target)?;
        let mut app = App::default();
        app.workspace.root = Some(root);
        app.workspace.init();
        let password = "tylko-do-testów1";
        app.create_protected(path.clone(), None, password)?;
        app.move_item(&path, &target)?;
        app.project.site = "Nowa nazwa".into();
        app.touch(|dirty| dirty.site = true);
        app.flush()?;
        assert!(!path.exists());
        assert_eq!(
            Store::unlock(&target.join("Projekt.nexora"), password)?.site()?,
            "Nowa nazwa"
        );
        Ok(())
    }

    #[test]
    fn moving_an_open_project_and_its_parent_preserves_edits_and_paths() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path();
        let group = root.join("A");
        let other = root.join("B");
        std::fs::create_dir(&group)?;
        std::fs::create_dir(&other)?;
        let path = root.join("file.nexora");
        drop(Store::create(&path, "Test")?);
        let mut app = App::default();
        app.workspace.root = Some(root.to_owned());
        app.workspace.init();
        app.open(path.clone())?;
        app.workspace.pinned.push(path.clone());
        app.jump(2);
        app.project.site = "Nowa nazwa".into();
        app.touch(|d| d.site = true);
        app.move_item(&path, &group)?;
        app.move_item(&group, &other)?;
        let moved = other.join("A/file.nexora");
        assert_eq!(app.project.path, moved);
        assert_eq!(app.workspace.pinned[0], moved);
        assert_eq!(app.workspace.recent[0], moved);
        assert_eq!(app.workspace.back.last().unwrap().0, moved);
        assert_eq!(app.project.db.as_ref().unwrap().site()?, "Nowa nazwa");
        assert_eq!(app.active_section(), 2);
        assert!(app.move_item(&other, &other.join("A")).is_err());
        assert!(app.move_item(root, &other).is_err());
        drop(Store::create(&path, "Existing")?);
        assert!(app.move_item(&moved, root).is_err());
        assert_eq!(Store::open(&path)?.site()?, "Existing");
        assert!(moved.exists());
        Ok(())
    }

    #[test]
    fn dragging_project_onto_a_folder_moves_the_file() -> Result<()> {
        use egui::{Event, Modifiers, PointerButton};
        let temp = tempfile::tempdir()?;
        let root = temp.path();
        let target = root.join("Destination");
        std::fs::create_dir(&target)?;
        let source = root.join("Drag.nexora");
        drop(Store::create(&source, "Drag")?);
        let mut app = App::default();
        app.workspace.root = Some(root.to_owned());
        app.workspace.init();
        let ctx = egui::Context::default();
        let mut frame = |events| {
            let mut out = ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        vec2(1366., 768.),
                    )),
                    events,
                    ..Default::default()
                },
                |ui| app.shell(ui),
            );
            out.textures_delta.clear();
            out.shapes
        };
        let shapes = frame(vec![]);
        let at = |label: &str| {
            shapes
                .iter()
                .find_map(|s| match &s.shape {
                    egui::Shape::Text(t) if t.galley.text() == label => Some(t.pos + vec2(4., 6.)),
                    _ => None,
                })
                .unwrap()
        };
        let (a, b) = (at("Drag"), at("Destination"));
        let button = |pos, pressed| Event::PointerButton {
            pos,
            button: PointerButton::Primary,
            pressed,
            modifiers: Modifiers::NONE,
        };
        frame(vec![Event::PointerMoved(a)]);
        frame(vec![button(a, true)]);
        frame(vec![Event::PointerMoved(a + vec2(16., 0.))]);
        frame(vec![Event::PointerMoved(b)]);
        frame(vec![button(b, false)]);
        assert!(!source.exists(), "{}", app.message);
        assert_eq!(Store::open(&target.join("Drag.nexora"))?.site()?, "Drag");
        Ok(())
    }

    #[test]
    fn ctrl_tab_walks_review_tabs() {
        use super::super::audit::ReviewTab;
        use egui::{Event, Modifiers as M};
        assert_eq!(ReviewTab::Reports.step(true), ReviewTab::Summary);
        assert_eq!(ReviewTab::Summary.step(false), ReviewTab::Reports);
        let mut app = App::default();
        app.show_sample().unwrap();
        app.jump(2);
        let ctx = egui::Context::default();
        let mut press = |modifiers| {
            let mut out = ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        vec2(1366., 768.),
                    )),
                    events: vec![
                        Event::ModifiersChanged(modifiers),
                        Event::Key {
                            key: Key::Tab,
                            physical_key: None,
                            pressed: true,
                            repeat: false,
                            modifiers,
                        },
                    ],
                    ..Default::default()
                },
                |ui| app.shell(ui),
            );
            out.textures_delta.clear();
            (app.workspace.review_tab, app.workspace.reports)
        };
        let start = press(M::NONE).0;
        assert_eq!(press(M::COMMAND).0, start.step(true));
        assert_eq!(press(M::COMMAND | M::SHIFT).0, start);
    }

    #[test]
    fn keyboard_folder_move() -> Result<()> {
        use egui::{Event, Modifiers as M};
        let temp = tempfile::tempdir()?;
        let root = temp.path();
        std::fs::create_dir(root.join("A"))?;
        std::fs::create_dir(root.join("B"))?;
        let mut app = App::default();
        app.workspace.root = Some(root.to_owned());
        app.workspace.init();
        let ctx = egui::Context::default();
        let mut press = |key, modifiers| {
            let mut out = ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        vec2(1366., 768.),
                    )),
                    events: vec![
                        Event::ModifiersChanged(modifiers),
                        Event::Key {
                            key,
                            physical_key: None,
                            pressed: true,
                            repeat: false,
                            modifiers,
                        },
                    ],
                    ..Default::default()
                },
                |ui| app.shell(ui),
            );
            out.textures_delta.clear();
        };
        press(Key::F6, M::NONE);
        press(Key::Tab, M::NONE);
        press(Key::M, M::COMMAND);
        press(Key::Tab, M::NONE);
        press(Key::Tab, M::NONE);
        press(Key::M, M::COMMAND);
        assert!(
            root.join("B/A").is_dir(),
            "{:?} {}",
            app.workspace.moving,
            app.message
        );
        Ok(())
    }

    #[test]
    fn folder_actions_stay_at_the_edge_when_scrolling_sideways() -> Result<()> {
        let d = tempfile::tempdir()?;
        let root = d.path().to_owned();
        let name = "Projekt.z.kropką";
        let folder = "Długi folder ".repeat(5);
        std::fs::create_dir(root.join(folder.trim()))?;
        std::fs::write(
            root.join(format!("{name}.nexora")),
            crate::system::project_crypto::MAGIC,
        )?;
        let ctx = egui::Context::default();
        let mut a = App::default();
        a.workspace.root = Some(root.clone());
        a.workspace.init();
        let mut frame = |offset| {
            let mut out = ctx.run_ui(egui::RawInput::default(), |ui| {
                ui.set_width(250.);
                egui::ScrollArea::both()
                    .horizontal_scroll_offset(offset)
                    .auto_shrink([false, false])
                    .show_viewport(ui, |ui, view| {
                        a.folder_rows(ui, root.clone(), ui.min_rect().left() + view.right());
                    });
            });
            out.textures_delta.clear();
            let mut dots = vec![];
            let mut project = None;
            let mut faded = false;
            for shape in out.shapes {
                match shape.shape {
                    egui::Shape::Circle(c) if (c.radius - 1.4).abs() < 0.01 => dots.push(c.center),
                    egui::Shape::Text(t) if t.galley.text() == name => project = Some(t.pos.x),
                    egui::Shape::Text(t) if t.galley.text() == folder.trim() => {
                        let edge = shape.clip_rect.right() - 6.;
                        let vertices = &t.galley.rows[0].visuals.mesh.vertices;
                        faded = vertices.iter().any(|v| {
                            let x = t.pos.x + v.pos.x;
                            x > edge - 24. && x < edge && (1..255).contains(&v.color.a())
                        });
                        assert!(
                            vertices
                                .iter()
                                .all(|v| t.pos.x + v.pos.x < edge || v.color.a() == 0)
                        );
                    }
                    _ => {}
                }
            }
            assert!(
                faded,
                "Brak gradientu nazwy folderu przy przesunięciu {offset}"
            );
            (dots, project.unwrap())
        };
        frame(0.);
        let (dots, x) = frame(0.);
        let (moved, y) = frame(44.);
        assert_eq!(dots.len(), 6);
        assert_eq!(dots, moved);
        assert!(x - y > 40.);
        Ok(())
    }

    #[test]
    fn sidebar_limits_recents_and_scrolls_pins_without_moving_headers() -> Result<()> {
        use egui::{Event, MouseWheelSource, MouseWheelUnit, TouchPhase};
        let d = tempfile::tempdir()?;
        for i in 0..24 {
            std::fs::create_dir(d.path().join(format!("Folder{i:02}")))?;
        }
        let mut a = App::default();
        a.workspace.root = Some(d.path().to_owned());
        a.workspace.init();
        for i in 0..24 {
            let path = d.path().join(format!("Pinned{i:02}.nexora"));
            a.workspace.pinned.push(path);
            a.workspace
                .project(&d.path().join(format!("Recent{i:02}.nexora")), false);
        }
        assert_eq!(a.workspace.recent.len(), 10);
        assert_eq!(a.workspace.pinned.len(), 24);
        let ctx = egui::Context::default();
        let mut frame = |events| {
            let mut out = ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        vec2(1366., 920.),
                    )),
                    events,
                    ..Default::default()
                },
                |ui| a.shell(ui),
            );
            out.textures_delta.clear();
            out.shapes
                .iter()
                .filter_map(|s| match &s.shape {
                    egui::Shape::Text(t)
                        if t.pos.x < 280. && s.clip_rect.contains(t.pos + vec2(2., 6.)) =>
                    {
                        Some((t.galley.text().to_owned(), t.pos))
                    }
                    _ => None,
                })
                .collect::<BTreeMap<_, _>>()
        };
        let initial = frame(vec![]);
        assert_eq!(
            initial.keys().filter(|s| s.starts_with("Pinned")).count(),
            4
        );
        assert_eq!(
            initial.keys().filter(|s| s.starts_with("Recent")).count(),
            3
        );
        assert!(initial.contains_key("Recent23"));
        let mut before = initial.clone();
        for prefix in ["Pinned", "Recent", "Folder0"] {
            // Use the top row in screen order. Recents are newest first, so
            // alphabetical order can put the pointer on a clipped bottom row.
            let (label, _) = before
                .iter()
                .filter(|(k, _)| k.starts_with(prefix))
                .min_by(|a, b| a.1.y.total_cmp(&b.1.y))
                .unwrap();
            let pos = before[label] + vec2(4., 8.);
            frame(vec![Event::PointerMoved(pos)]);
            frame(vec![Event::MouseWheel {
                unit: MouseWheelUnit::Point,
                delta: vec2(0., -80.),
                phase: TouchPhase::Move,
                source: MouseWheelSource::Unknown,
                modifiers: Default::default(),
            }]);
            let after = frame(vec![]);
            for title in ["Przypięte   ▾", "Ostatnie   ▾", "Foldery"] {
                assert_eq!(after[title], initial[title]);
            }
            assert_eq!(
                before.get(label) == after.get(label),
                prefix == "Recent",
                "{prefix}"
            );
            before = after;
        }
        Ok(())
    }

    #[test]
    fn deletion_requires_confirmation_and_cleans_references() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path();
        let folder = root.join("Archiwum");
        std::fs::create_dir(&folder)?;
        let path = folder.join("Domek.nexora");
        drop(Store::create(&path, "Test")?);
        let mut app = App::default();
        app.workspace.root = Some(root.into());
        app.workspace.init();
        app.open(path.clone())?;
        app.workspace.pinned.push(path.clone());
        assert!(app.delete_item(root, true).is_err());
        let ctx = egui::Context::default();
        app.workspace.deletion = Some((path.clone(), false));
        for pass in 0..3 {
            let mut out = ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        vec2(1366., 768.),
                    )),
                    ..Default::default()
                },
                |ui| app.shell(ui),
            );
            out.textures_delta.clear();
            if pass == 2 {
                for label in [
                    "Czy usunąć projekt „Domek”?",
                    "Tej operacji nie można cofnąć.",
                    "Usuń projekt",
                    "Anuluj",
                ] {
                    assert!(
                        out.shapes.iter().any(
                            |s| matches!(&s.shape,egui::Shape::Text(t) if t.galley.text()==label)
                        ),
                        "{label}"
                    );
                }
            }
        }
        assert!(path.exists() && app.workspace.deletion.is_some());
        app.workspace.deletion = None;
        app.delete_item(&path, false)?;
        assert!(
            !path.exists() && app.workspace.pinned.is_empty() && app.workspace.recent.is_empty()
        );
        assert!(app.project.db.is_none());
        std::fs::write(folder.join("test.txt"), "test")?;
        app.delete_item(&folder, true)?;
        assert!(!folder.exists());
        Ok(())
    }
}
