use super::*;
use chrome::Icon;
use std::sync::{Arc, mpsc};

struct Entry {
    path: PathBuf,
    dir: bool,
    name: String,
    parent: String,
    terms: String,
    depth: usize,
    modified: i64,
    size: u64,
    protected: bool,
}
#[derive(Default)]
struct Index {
    rows: Vec<Entry>,
    files: usize,
    errors: usize,
}

fn index(root: &Path) -> Index {
    let mut list = Index::default();
    let mut stack = vec![(root.to_owned(), true, 0)];
    while let Some((path, dir, depth)) = stack.pop() {
        if dir {
            match children(&path) {
                Ok(items) => stack.extend(items.into_iter().rev().map(|(p, d)| (p, d, depth + 1))),
                Err(_) => list.errors += 1,
            }
        } else {
            list.files += 1;
        }
        if depth == 0 {
            continue;
        }
        let meta = path.metadata().ok();
        let modified = meta
            .as_ref()
            .and_then(|m| m.modified().ok())
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map_or(0, |t| t.as_millis() as i64);
        let size = meta.map_or(0, |m| m.len());
        let name = if dir {
            path.file_name()
        } else {
            path.file_stem()
        }
        .unwrap_or_default()
        .to_string_lossy()
        .into_owned();
        let parent = path
            .parent()
            .and_then(|p| p.strip_prefix(root).ok())
            .filter(|p| !p.as_os_str().is_empty())
            .map_or_else(|| "Folder główny".into(), |p| p.display().to_string());
        let terms = search::fold(&format!("{parent} {name}"));
        let protected = !dir && Store::requires_password(&path).unwrap_or(true);
        list.rows.push(Entry {
            path,
            dir,
            name,
            parent,
            terms,
            depth: depth - 1,
            modified,
            size,
            protected,
        });
    }
    list
}

#[derive(Default)]
pub(super) struct Browser {
    root: Option<PathBuf>,
    data: Arc<Index>,
    loading: Option<mpsc::Receiver<Index>>,
    pub(super) dirty: bool,
    reveal: Option<PathBuf>,
    query: String,
    tab: usize,
    order: usize,
    folder: Option<(PathBuf, String, String, bool)>,
}
impl Browser {
    fn update(&mut self, root: &Path, ctx: &egui::Context) {
        if self.root.as_deref() != Some(root) {
            *self = Self {
                root: Some(root.to_owned()),
                dirty: true,
                ..Default::default()
            };
        }
        if let Some(rx) = &self.loading {
            match rx.try_recv() {
                Ok(data) => {
                    self.data = Arc::new(data);
                    self.loading = None;
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.loading = None;
                    self.data = Arc::new(Index {
                        errors: 1,
                        ..Default::default()
                    });
                }
                Err(mpsc::TryRecvError::Empty) => return,
            }
        }
        if std::mem::take(&mut self.dirty) {
            let (tx, rx) = mpsc::channel();
            self.loading = Some(rx);
            let ctx = ctx.clone();
            let root = root.to_owned();
            std::thread::spawn(move || {
                let _ = tx.send(index(&root));
                ctx.request_repaint();
            });
        }
    }
}

impl App {
    fn project_rows<'a>(&mut self, data: &'a Index) -> Vec<&'a Entry> {
        let b = &self.workspace.browser;
        let (tab, order) = (b.tab, b.order);
        let query = search::fold(b.query.trim());
        let tree = query.is_empty() && tab == 0 && order == 0;
        let mut hidden = None;
        let mut rows = Vec::new();
        for e in &data.rows {
            if tree {
                if hidden.is_some_and(|depth| e.depth > depth) {
                    continue;
                }
                hidden = (e.dir && !self.workspace.expanded.contains(&e.path)).then_some(e.depth);
            }
            if (tab != 0 && e.dir) || !query.split_whitespace().all(|q| e.terms.contains(q)) {
                continue;
            }
            let show = match tab {
                1 => self.workspace.pinned.contains(&e.path),
                2 => self.workspace.recent.contains(&e.path),
                3 => {
                    self.workspace
                        .protection
                        .entry(e.path.clone())
                        .or_insert(e.protected);
                    self.project_access(&e.path) == Some(false)
                }
                _ => true,
            };
            if show {
                rows.push(e);
            }
        }
        if !tree {
            match order {
                1 => rows.sort_by_key(|e| std::cmp::Reverse(e.modified)),
                2 => rows.sort_by_key(|e| std::cmp::Reverse(e.size)),
                _ if tab == 2 => {
                    rows.sort_by_key(|e| self.workspace.recent.iter().position(|p| p == &e.path))
                }
                _ => rows.sort_by_cached_key(|e| (!e.dir, search::fold(&e.name))),
            }
        }
        rows
    }

    pub(super) fn projects_page(&mut self, ui: &mut Ui) {
        let Some(root) = self.workspace.root.clone() else {
            self.root_picker(ui);
            return;
        };
        let p = self.p;
        self.workspace.browser.update(&root, ui.ctx());
        let data = self.workspace.browser.data.clone();
        let idle = !self.busy() && self.pending.is_none();
        let width = ui.available_width();
        ui.horizontal(|ui| {
            ui.label(Text::new("Projekty").font(bold(23.)));
            if width > 490. {
                ui.label(
                    Text::new(format!(
                        "{} projektów  ·  {} folderów",
                        data.files,
                        data.rows.len() - data.files
                    ))
                    .color(p.muted),
                );
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if chrome::refresh_button(
                    ui,
                    p,
                    &mut self.workspace.feedback,
                    ["Odśwież bibliotekę", "Odświeżono", "Błąd odświeżania"],
                    true,
                ) {
                    self.refresh_folders(ui.ctx());
                }
                if ui
                    .add_enabled(idle, ghost(&p, "Nowy folder"))
                    .on_hover_text("Utwórz podfolder w bieżącym folderze zapisu")
                    .clicked()
                {
                    self.workspace.browser.folder = Some((
                        self.workspace.folder.clone().unwrap_or(root.clone()),
                        String::new(),
                        String::new(),
                        true,
                    ));
                }
            });
        });
        ui.horizontal(|ui| {
            if chrome::tool(
                ui,
                p,
                Icon::Folder,
                "Wybierz folder główny jako miejsce zapisu",
                vec2(28., 28.),
                true,
            )
            .clicked()
            {
                self.workspace.reveal_folder(root.clone());
            }
            ui.add(
                egui::Label::new(
                    Text::new(
                        self.workspace
                            .folder
                            .as_ref()
                            .unwrap_or(&root)
                            .display()
                            .to_string(),
                    )
                    .color(p.muted),
                )
                .truncate()
                .selectable(true),
            )
            .on_hover_text("Bieżący folder zapisu");
        });
        ui.add_space(5.);
        let b = &mut self.workspace.browser;
        let mut reset = theme::segmented(
            &p,
            ui,
            &mut b.tab,
            &[
                (0, "Wszystkie"),
                (1, "Przypięte"),
                (2, "Ostatnie"),
                (3, "Zablokowane"),
            ],
            width,
        );
        ui.horizontal(|ui| {
            let w = (ui.available_width() - 174.).max(90.);
            reset |= ui
                .add(
                    dialog::input(&mut b.query, "Szukaj po nazwie lub folderze")
                        .desired_width(w - 22.),
                )
                .changed();
            if chrome::tool(
                ui,
                p,
                Icon::Close,
                "Wyczyść wyszukiwanie",
                vec2(24., 26.),
                !b.query.is_empty(),
            )
            .clicked()
            {
                b.query.clear();
                reset = true;
            }
            let labels = [
                if b.tab == 2 {
                    "Ostatnio otwarte"
                } else if b.tab == 0 && b.query.trim().is_empty() {
                    "Drzewo folderów"
                } else {
                    "Nazwa A–Z"
                },
                "Najnowsze",
                "Największe",
            ];
            egui::ComboBox::from_id_salt("order")
                .width(125.)
                .selected_text(labels[b.order])
                .show_ui(ui, |ui| {
                    for (i, label) in labels.iter().enumerate() {
                        reset |= ui.selectable_value(&mut b.order, i, *label).changed();
                    }
                });
        });
        let tree = b.tab == 0 && b.order == 0 && b.query.trim().is_empty();
        let loading = b.loading.is_some();
        let rows = self.project_rows(&data);
        ui.horizontal(|ui| {
            ui.label(Text::new(format!("Wyniki  ·  {}", rows.len())).color(p.muted));
            if loading {
                ui.spinner();
            }
            if tree {
                if ui.small_button("Rozwiń wszystkie").clicked() {
                    self.workspace
                        .expanded
                        .extend(data.rows.iter().filter(|e| e.dir).map(|e| e.path.clone()));
                }
                if ui.small_button("Zwiń wszystkie").clicked() {
                    self.workspace.expanded = BTreeSet::from([root.clone()]);
                }
            } else if ui.small_button("Wróć do drzewa").clicked() {
                self.show_tree();
            }
        });
        if data.errors > 0 {
            ui.label(
                Text::new(format!(
                    "Nie udało się odczytać części folderów ({})",
                    data.errors
                ))
                .color(p.bad),
            );
        }
        ui.separator();
        if rows.is_empty() && !loading {
            ui.label(
                Text::new(if data.rows.is_empty() {
                    "Folder główny jest pusty. Wybierz „Nowy projekt” lub „Otwórz”."
                } else {
                    "Nie znaleziono pasujących pozycji."
                })
                .color(p.muted),
            );
        }
        let mut scroll = egui::ScrollArea::vertical()
            .id_salt("project-tree")
            .auto_shrink([false, false]);
        if let Some(target) = &self.workspace.browser.reveal {
            if let Some(i) = rows.iter().position(|row| &row.path == target) {
                scroll = scroll.vertical_scroll_offset(i.saturating_sub(1) as f32 * 52.);
                self.workspace.browser.reveal = None;
            } else if !loading {
                self.workspace.browser.reveal = None;
            }
        } else if reset {
            scroll = scroll.vertical_scroll_offset(0.);
        }
        ui.spacing_mut().item_spacing.y = 0.;
        scroll.show_rows(ui, 52., rows.len(), |ui, range| {
            for i in range {
                self.project_row(ui, rows[i], tree, idle);
            }
        });
        self.folder_dialog(ui.ctx());
    }

    fn show_tree(&mut self) {
        let b = &mut self.workspace.browser;
        b.tab = 0;
        b.order = 0;
        b.query.clear();
    }

    fn project_row(&mut self, ui: &mut Ui, e: &Entry, tree: bool, idle: bool) {
        let p = self.p;
        let path = &e.path;
        let active = if e.dir {
            self.workspace.folder.as_ref() == Some(path)
        } else {
            self.project.path == *path
        };
        let (_, rect) = ui.allocate_space(vec2(ui.available_width(), 52.));
        if active || ui.rect_contains_pointer(rect) {
            ui.painter().rect_filled(
                rect.shrink(1.),
                6.,
                if active {
                    p.accent.gamma_multiply(0.14)
                } else {
                    p.raised
                },
            );
        }
        ui.painter().hline(
            rect.x_range(),
            rect.bottom(),
            egui::Stroke::new(1., p.border),
        );
        let mut line = ui.new_child(
            egui::UiBuilder::new()
                .id_salt(path)
                .max_rect(rect.shrink2(vec2(5., 1.)))
                .layout(egui::Layout::right_to_left(egui::Align::Center)),
        );
        line.spacing_mut().item_spacing.x = 4.;
        let more = chrome::tool(&mut line, p, Icon::More, "Działania", vec2(28., 30.), true);
        egui::Popup::menu(&more).show(|ui| {
            ui.set_min_width(170.);
            ui.spacing_mut().interact_size.y = 28.;
            ui.spacing_mut().item_spacing.y = 2.;
            if ui.button("Kopiuj ścieżkę").clicked() {
                ui.ctx().copy_text(path.display().to_string());
                ui.close();
            }
            if e.dir {
                if ui.button("Wybierz do zapisu").clicked() {
                    self.workspace.reveal_folder(path.clone());
                    ui.close();
                }
                if ui
                    .add_enabled(idle, Button::new("Nowy podfolder"))
                    .clicked()
                {
                    self.workspace.browser.folder =
                        Some((path.clone(), String::new(), String::new(), true));
                    ui.close();
                }
            } else {
                if ui.button("Pokaż w folderach").clicked() {
                    self.wide = true;
                    if let Some(parent) = path.parent() {
                        self.workspace.reveal_folder(parent.to_owned());
                    }
                    self.workspace.reveal_project(path.clone());
                    ui.close();
                }
                if self.workspace.recent.contains(path) && ui.button("Usuń z ostatnich").clicked()
                {
                    self.workspace.recent.retain(|v| v != path);
                    ui.close();
                }
                if ui
                    .add_enabled(idle && active, Button::new("Zapisz kopię…"))
                    .on_disabled_hover_text("Najpierw otwórz projekt")
                    .clicked()
                {
                    self.action(|s| s.copy_project());
                    ui.close();
                }
                if ui
                    .add_enabled(idle && e.protected, Button::new("Zmień hasło…"))
                    .clicked()
                {
                    self.action(|s| s.prompt(path.clone(), password::Intent::Change));
                    ui.close();
                }
            }
            ui.separator();
            if ui.add_enabled(idle, Button::new("Zmień nazwę…")).clicked() {
                self.workspace.rename = Some(Rename {
                    path: path.clone(),
                    dir: e.dir,
                    name: e.name.clone(),
                    focus: true,
                    error: String::new(),
                });
                ui.close();
            }
            if ui
                .add_enabled(idle, Button::new("Przenieś do folderu…"))
                .clicked()
            {
                ui.close();
                if let Some(dest) = rfd::FileDialog::new()
                    .set_title("Wybierz folder w bibliotece projektów")
                    .set_directory(self.workspace.root.as_ref().unwrap())
                    .pick_folder()
                {
                    self.action(|s| s.move_item(path, &dest));
                }
            }
            if ui
                .add_enabled(idle, Button::new(Text::new("Usuń…").color(p.bad)))
                .clicked()
            {
                self.workspace.deletion = Some((path.clone(), e.dir));
                ui.close();
            }
        });
        if e.dir {
            let open = tree && self.workspace.expanded.contains(path);
            if line
                .add(ghost(&p, if open { "Zwiń" } else { "Rozwiń" }))
                .clicked()
            {
                if open {
                    self.workspace.expanded.remove(path);
                } else {
                    if !tree {
                        self.show_tree();
                        self.workspace.browser.reveal = Some(path.clone());
                    }
                    self.workspace.reveal_folder(path.clone());
                }
            }
        } else {
            if line
                .add_enabled(idle, ghost(&p, if active { "Wróć" } else { "Otwórz" }))
                .clicked()
            {
                if active {
                    self.jump(usize::from(!self.rows.is_empty()));
                } else {
                    self.action(|s| s.switch_project(path.clone()));
                }
            }
            let pin = self.workspace.pinned.contains(path);
            if chrome::tool(
                &mut line,
                p,
                Icon::Pin(pin),
                if pin { "Odepnij" } else { "Przypnij" },
                vec2(28., 28.),
                true,
            )
            .clicked()
            {
                self.workspace.toggle_pin(path);
            }
        }
        let mut area = line.available_rect_before_wrap();
        if tree {
            area.min.x += (e.depth as f32 * 16.).min(area.width() * 0.32);
        }
        let icon = if e.dir {
            Some(Icon::Folder)
        } else {
            self.workspace
                .protection
                .entry(path.clone())
                .or_insert(e.protected);
            (self.project_access(path) == Some(false)).then_some(Icon::Lock)
        };
        if let Some(icon) = icon {
            chrome::draw(&line, icon, area.left_center() + vec2(12., 0.), p.muted);
            area.min.x += 28.;
        }
        let mut top = area;
        top.max.y = area.center().y;
        area.min.y = top.max.y;
        theme::data_cell(
            &mut line,
            top,
            &e.name,
            bold(theme::UI_TEXT),
            if active { p.accent2 } else { p.text },
        );
        let mut details = if e.dir {
            String::from("Folder")
        } else {
            format!(
                "{:.1} MB  ·  {}",
                e.size as f64 / 1048576.,
                crate::domain::local(e.modified)
            )
        };
        if !tree {
            details = format!("{}  ·  {details}", e.parent);
        }
        theme::data_cell(
            &mut line,
            area,
            &details,
            egui::FontId::proportional(theme::UI_TEXT),
            p.muted,
        );
    }

    fn folder_dialog(&mut self, ctx: &egui::Context) {
        let Some((parent, mut name, mut error, focus)) = self.workspace.browser.folder.take()
        else {
            return;
        };
        let (mut cancel, mut submit) = (false, false);
        let close = dialog::show(
            ctx,
            self.p,
            egui::Id::unique("library-folder"),
            Icon::Folder,
            "Nowy folder",
            420.,
            |ui| {
                dialog::note(ui, self.p, &parent.display().to_string());
                let response = ui.add(dialog::input(&mut name, "Nazwa folderu"));
                if focus {
                    response.request_focus();
                }
                if response.changed() {
                    error.clear();
                }
                let valid = state::check_name(&name);
                if !name.is_empty()
                    && let Err(e) = &valid
                {
                    dialog::note(ui, self.p, &e.to_string());
                }
                dialog::error(ui, self.p, &error);
                (cancel, submit) = dialog::footer(ui, self.p, "Utwórz", valid.is_ok(), false);
                submit |= valid.is_ok()
                    && response.lost_focus()
                    && ui.input(|i| i.key_pressed(Key::Enter));
            },
        );
        if close || cancel {
            return;
        }
        if submit {
            self.workspace.folder = Some(parent.clone());
            match self.workspace.create_folder(&name) {
                Ok(()) => {
                    self.show_tree();
                    self.workspace.browser.reveal = self.workspace.folder.clone();
                    return;
                }
                Err(e) => error = e.to_string(),
            }
        }
        self.workspace.browser.folder = Some((parent, name, error, false));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn tree_filters_include_nested_projects_and_follow_moves() -> Result<()> {
        let d = tempfile::tempdir()?;
        let root = d.path();
        let office = root.join("Łódź");
        std::fs::create_dir(&office)?;
        let file = office.join("Biuro.nexora");
        drop(Store::create(&file, "Biuro")?);
        std::fs::write(root.join("inne.txt"), "test")?;
        let mut a = App::default();
        a.workspace.root = Some(root.into());
        a.workspace.init();
        let data = index(root);
        assert_eq!(data.files, 1);
        assert_eq!(a.project_rows(&data).len(), 1);
        a.workspace.browser.query = "biu lod".into();
        assert_eq!(a.project_rows(&data)[0].path, file);
        a.workspace.browser.query.clear();
        a.workspace.browser.tab = 1;
        assert!(a.project_rows(&data).is_empty());
        a.workspace.toggle_pin(&file);
        assert_eq!(a.project_rows(&data)[0].path, file);
        a.workspace.recent.push(file.clone());
        a.workspace.browser.tab = 2;
        assert_eq!(a.project_rows(&data)[0].path, file);
        a.workspace.browser.dirty = false;
        a.move_item(&file, root)?;
        assert!(a.workspace.browser.dirty);
        let moved = index(root);
        assert_eq!(a.project_rows(&moved)[0].path, root.join("Biuro.nexora"));
        Ok(())
    }

    #[test]
    fn projects_has_a_centered_list_even_without_reviews() -> Result<()> {
        let d = tempfile::tempdir()?;
        let root = d.path();
        drop(Store::create(&root.join("Archiwum.nexora"), "Archiwum")?);
        let mut app = App::default();
        app.workspace.root = Some(root.into());
        app.workspace.init();
        app.jump(PROJECTS);
        app.workspace.browser = Browser {
            root: Some(root.to_owned()),
            data: Arc::new(index(root)),
            ..Default::default()
        };
        let ctx = egui::Context::default();
        for width in [1040., 1600.] {
            let mut out = ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        vec2(width, 640.),
                    )),
                    ..Default::default()
                },
                |ui| app.shell(ui),
            );
            out.textures_delta.clear();
            let texts = out
                .shapes
                .iter()
                .filter_map(|s| match &s.shape {
                    egui::Shape::Text(t)
                        if t.pos.x > 284. && s.clip_rect.contains(t.pos + vec2(2., 6.)) =>
                    {
                        Some((t.galley.text(), t.pos.x))
                    }
                    _ => None,
                })
                .collect::<BTreeMap<_, _>>();
            assert!(texts.contains_key("Nowy folder"), "{texts:?}");
            assert!(texts["Archiwum"] > 284. + (width - 284.) / 6.);
            assert!(texts["Otwórz"] < width - (width - 284.) / 6.);
        }
        Ok(())
    }
}
