use super::*;
use zeroize::Zeroizing;

pub(super) enum Intent {
    Open,
    Remember,
    Change,
    New(Option<PathBuf>),
    Save,
    Copy,
}
pub(super) struct Prompt {
    path: PathBuf,
    action: Intent,
    old: Zeroizing<String>,
    password: Zeroizing<String>,
    repeat: Zeroizing<String>,
    focus: bool,
    error: String,
    pub history: Option<bool>,
    id: Uuid,
}

impl App {
    pub(super) fn prompt(&mut self, path: PathBuf, action: Intent) -> Result<()> {
        if !matches!(action, Intent::Open | Intent::Remember | Intent::Change) {
            state::check_project_name(&path)?;
            ensure!(
                !path.try_exists()?,
                "Projekt już istnieje. Wybierz inną nazwę."
            );
        }
        self.password = Some(Prompt {
            path,
            action,
            old: Default::default(),
            password: Default::default(),
            repeat: Default::default(),
            focus: true,
            error: String::new(),
            history: None,
            id: Uuid::new_v4(),
        });
        Ok(())
    }

    fn submit_password(&mut self, q: &Prompt) -> Result<()> {
        let path = q.path.clone();
        let password = q.password.as_str();
        if !matches!(q.action, Intent::Open | Intent::Remember) {
            crate::system::project_crypto::Key::validate_password(password)?;
            ensure!(password == q.repeat.as_str(), "Wpisane hasła różnią się.");
        }
        match &q.action {
            Intent::Open => {
                let db = Store::unlock(&path, password)?;
                if self.external_project(&path)? {
                    return self.begin_import(path, db, password, q.history);
                }
                let project = Project::read(db, path.clone())?;
                self.unlocked(project, q.history);
                self.remember_password(&path, password);
                Ok(())
            }
            Intent::Remember => {
                let db = Store::unlock(&path, password)?;
                let vault = self.security.vault.as_mut().context("Brak magazynu.")?;
                vault.put(&path, password)?;
                self.workspace
                    .keys
                    .insert(path, db.session_key().context("Brak klucza.")?);
                self.message = "Zaktualizowano hasło w magazynie.".into();
                Ok(())
            }
            Intent::Change => {
                ensure!(
                    !self.busy() && self.pending.is_none(),
                    "Poczekaj na zakończenie pracy."
                );
                ensure!(
                    q.old.as_str() != password,
                    "Nowe hasło musi różnić się od obecnego."
                );
                let active = if self.project.path == path {
                    self.project.db.as_mut()
                } else {
                    None
                };
                let key = Store::change_password(&path, &q.old, password, active)?;
                self.workspace.keys.insert(path.clone(), key);
                self.message = "Zmieniono hasło projektu.".into();
                self.remember_password(&path, password);
                Ok(())
            }
            Intent::New(source) => self.create_protected(path, source.clone(), password),
            Intent::Save => self.save_protected(path, password),
            Intent::Copy => self.copy_protected(path, password),
        }
    }

    pub(super) fn password_dialog(&mut self, ctx: &egui::Context) {
        let Some(mut q) = self.password.take() else {
            return;
        };
        let changing = matches!(q.action, Intent::Change);
        let creating = !matches!(q.action, Intent::Open | Intent::Remember);
        let mut submit = false;
        let mut cancel = false;
        let p = self.p;
        let mut fields = Vec::new();
        let title = match q.action {
            Intent::Change => "Zmień hasło projektu",
            Intent::Remember => "Aktualizuj zapisane hasło",
            Intent::Open => "Odblokuj projekt",
            _ => "Ustaw hasło projektu",
        };
        let close = dialog::show(
            ctx,
            p,
            egui::Id::unique(("project-password", q.id)),
            chrome::Icon::Lock,
            title,
            438.,
            |ui| {
                let path = q.path.display().to_string();
                ui.add(egui::Label::new(Text::new(&path).color(p.muted)).truncate())
                    .on_hover_text(path);
                let enter = ui.input(|i| i.key_pressed(Key::Enter));
                let mut focus_next = std::mem::take(&mut q.focus);
                let mut input = |ui: &mut Ui, value: &mut String, label: &str| {
                    dialog::label(ui, p, label);
                    let r = ui.add(
                        dialog::input(value, "Wpisz hasło")
                            .password(true)
                            .id_salt(label),
                    );
                    fields.push(r.id);
                    if r.changed() {
                        q.error.clear();
                    }
                    if focus_next {
                        r.request_focus();
                    }
                    focus_next = enter && r.lost_focus();
                };
                if changing {
                    input(ui, &mut q.old, "Obecne hasło");
                }
                input(
                    ui,
                    &mut q.password,
                    if changing {
                        "Nowe hasło"
                    } else {
                        "Hasło projektu"
                    },
                );
                if creating {
                    input(ui, &mut q.repeat, "Powtórz hasło");
                    dialog::note(
                        ui,
                        p,
                        "Minimum 8 znaków, w tym litera, cyfra i znak specjalny. Zachowaj hasło do odzyskania projektu.",
                    );
                }
                let valid = !q.password.is_empty()
                    && (!changing || !q.old.is_empty())
                    && (!creating
                        || (crate::system::project_crypto::Key::validate_password(&q.password)
                            .is_ok()
                            && q.password == q.repeat));
                if creating && !q.repeat.is_empty() && q.password != q.repeat {
                    ui.colored_label(p.warn, "Wpisane hasła różnią się.");
                }
                dialog::error(ui, p, &q.error);
                let action = match q.action {
                    Intent::Change => "Zmień hasło",
                    Intent::Remember => "Aktualizuj wpis",
                    Intent::Open => "Odblokuj",
                    _ => "Zapisz i zaszyfruj",
                };
                (cancel, submit) = dialog::footer(ui, p, action, valid, false);
                submit |= focus_next && valid;
            },
        );
        cancel |= close;
        if cancel || submit {
            ctx.data_mut(|d| {
                for id in fields {
                    d.remove::<egui::text_edit::TextEditState>(id);
                }
            });
        }
        if cancel {
            return;
        }
        if submit {
            match self.submit_password(&q) {
                Ok(()) => return,
                Err(err) => {
                    q.error = format!("{err:#}");
                    q.old = Default::default();
                    q.password = Default::default();
                    q.repeat = Default::default();
                    q.focus = true;
                }
            }
        }
        self.password = Some(q);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn password_change_preserves_data_and_session() -> Result<()> {
        let d = tempfile::tempdir()?;
        let path = d.path().join("Projekt.nexora");
        let mut app = App::default();
        app.show_sample()?;
        let old = "Stare1!x";
        let new = "Żółty1!x";
        for bad in ["Aa1!", "1234567!", "Literki!", "Haslo123", "Haslo12 "] {
            assert!(crate::system::project_crypto::Key::validate_password(bad).is_err());
        }
        app.save_protected(path.clone(), old)?;
        let bytes = std::fs::read(&path)?;
        app.prompt(path.clone(), Intent::Change)?;
        let mut q = app.password.take().unwrap();
        q.password.push_str(new);
        q.repeat.push_str(new);
        q.old.push_str("Błędne1!");
        assert!(app.submit_password(&q).is_err());
        assert_eq!(std::fs::read(&path)?, bytes);
        q.old = Zeroizing::new(old.into());
        app.submit_password(&q)?;
        assert!(Store::unlock(&path, old).is_err());
        assert_eq!(Store::unlock(&path, new)?.scans()?.len(), 2);
        app.project.site = "Nowy opis".into();
        app.touch(|d| d.site = true);
        app.flush()?;
        app.create_protected(d.path().join("Inny.nexora"), None, old)?;
        app.switch_project(path.clone())?;
        assert!(app.password.is_none());
        assert_eq!(app.project.site, "Nowy opis");
        assert!(!app.prefs_json().contains(new));
        let other = d.path().join("Inny.nexora");
        app.prompt(other.clone(), Intent::Change)?;
        let mut inactive = app.password.take().unwrap();
        inactive.old.push_str(old);
        inactive.password.push_str(new);
        inactive.repeat.push_str(new);
        app.submit_password(&inactive)?;
        assert_eq!(app.project.path, path);
        assert!(Store::unlock(&other, old).is_err());
        app.switch_project(other.clone())?;
        assert_eq!(app.project.path, other);
        assert!(app.password.is_none());
        Ok(())
    }

    #[test]
    fn external_unlock_stages_before_any_write() -> Result<()> {
        let d = tempfile::tempdir()?;
        let root = d.path().join("Projekty");
        std::fs::create_dir(&root)?;
        let src = d.path().join("Zewnętrzny.nexora");
        let pass = "Testowe1!";
        let mut a = App::default();
        a.show_sample()?;
        a.save_protected(src.clone(), pass)?;
        let mut b = App::default();
        b.workspace.root = Some(root.clone());
        b.workspace.init();
        b.switch_project(src.clone())?;
        let mut q = b.password.take().unwrap();
        q.password.push_str("Błędne1!");
        assert!(b.submit_password(&q).is_err());
        assert!(b.transfer.is_none());
        q.password = Zeroizing::new(pass.into());
        b.submit_password(&q)?;
        assert!(b.transfer.is_some() && b.project.db.is_none());
        assert_eq!(std::fs::read_dir(&root)?.count(), 0);
        let ctx = egui::Context::default();
        let mut frame = |events| {
            let mut out = ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        vec2(1040., 640.),
                    )),
                    events,
                    ..Default::default()
                },
                |ui| b.shell(ui),
            );
            out.textures_delta.clear();
            out.shapes.iter().find_map(|s| match &s.shape {
                egui::Shape::Text(t) if t.galley.text() == "Importuj projekt" => {
                    Some(t.visual_bounding_rect().center())
                }
                _ => None,
            })
        };
        for _ in 0..4 {
            frame(vec![]);
        }
        let pos = frame(vec![]).unwrap();
        for pressed in [true, false] {
            frame(vec![
                egui::Event::PointerMoved(pos),
                egui::Event::PointerButton {
                    pos,
                    button: egui::PointerButton::Primary,
                    pressed,
                    modifiers: Default::default(),
                },
            ]);
        }
        assert!(b.transfer.is_none());
        assert_eq!(b.project.path, root.join("Zewnętrzny.nexora"));
        assert_eq!(b.rows.len(), a.rows.len());
        assert_eq!(Store::unlock(&b.project.path, pass)?.scans()?.len(), 2);
        Ok(())
    }

    #[test]
    fn protected_sample_and_password_flow() -> Result<()> {
        let d = tempfile::tempdir()?;
        let path = d.path().join("Projekt.nexora");
        let copy = d.path().join("Kopia.nexora");
        let mut a = App::default();
        a.show_sample()?;
        let password = "Testowe hasło do projektu!1";
        a.prompt(path.clone(), Intent::Save)?;
        let mut q = a.password.take().unwrap();
        q.password.push_str(password);
        assert!(a.submit_password(&q).is_err());
        assert!(!path.exists());
        q.repeat.push_str(password);
        a.submit_password(&q)?;
        assert!(!a.prefs_json().contains(password));
        let count = a.rows.len();
        assert!(count > 0);
        let mut b = App::default();
        b.switch_project(path.clone())?;
        let mut q = b.password.take().unwrap();
        assert!(b.rows.is_empty());
        q.password.push_str(password);
        b.submit_password(&q)?;
        assert_eq!(b.rows.len(), count);
        let other = "Druga fraza do kopii!2";
        b.copy_protected(copy.clone(), other)?;
        assert!(Store::unlock(&copy, password).is_err());
        assert_eq!(Store::unlock(&copy, other)?.scans()?.len(), 2);
        assert_eq!(Store::unlock(&path, password)?.scans()?.len(), 2);
        Ok(())
    }
}
