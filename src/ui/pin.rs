use super::*;
use crate::domain::now;
use crate::system::vault::{Confirmation, TIMEOUTS, Vault};
use std::path::Path;
use std::time::{Duration, Instant};
use zeroize::{Zeroize, Zeroizing};

#[derive(Default)]
enum Request {
    #[default]
    Lock,
    Change,
    Show(PathBuf),
}

#[derive(Default)]
pub(super) struct Gate {
    pub vault: Option<Vault>,
    startup: bool,
    opening: Option<PathBuf>,
    fatal: bool,
    pub manager: bool,
    pub rejected: BTreeSet<PathBuf>,
    request: Option<Request>,
    after: Request,
    changing: bool,
    digits: usize,
    first: Option<Confirmation>,
    input: Zeroizing<String>,
    last: i64,
    tick: Option<Instant>,
    shake: Option<Instant>,
    error: String,
    notice: String,
    forget: Option<PathBuf>,
    shown: Option<(PathBuf, Zeroizing<String>, Instant)>,
}
impl Gate {
    pub fn start(opening: Option<PathBuf>) -> Self {
        let mut g = Self {
            startup: true,
            opening,
            digits: 6,
            ..Default::default()
        };
        match Vault::local() {
            Ok(v) => {
                g.digits = v.digits();
                g.vault = Some(v);
            }
            Err(_) => {
                g.fatal = true;
                g.error="Nie można otworzyć magazynu. Sprawdź konto Windows i dostęp do folderu lokalnego Nexory. Dane nie zostały zastąpione.".into();
            }
        }
        g.touch();
        g
    }
    fn touch(&mut self) {
        self.last = now();
        self.tick = Some(Instant::now());
    }
    fn idle(&self) -> Duration {
        Duration::from_millis(now().saturating_sub(self.last).max(0) as u64)
            .max(self.tick.map_or(Duration::ZERO, |t| t.elapsed()))
    }
    fn locked(&self) -> bool {
        self.fatal || self.changing || !self.vault.as_ref().is_some_and(Vault::active)
    }
    fn submit(&mut self) -> Result<()> {
        let pin = std::mem::take(&mut self.input);
        let v = self.vault.as_mut().context("Brak magazynu.")?;
        if self.changing || !v.configured() {
            if let Some(first) = self.first.take() {
                first.verify(&pin)?;
                v.set_pin(&pin)?;
                self.changing = false;
                self.notice = "PIN został ustawiony.".into();
            } else {
                self.first = Some(Confirmation::new(&pin)?);
            }
        } else {
            let result = v.unlock(&pin, now());
            self.digits = v.digits();
            result?;
            match std::mem::take(&mut self.after) {
                Request::Lock => {}
                Request::Change => {
                    self.changing = true;
                    self.digits = 6;
                }
                Request::Show(path) => {
                    if let Some(pass) = v.get(&path)? {
                        self.shown = Some((path, pass, Instant::now()));
                    }
                }
            }
        }
        self.error.clear();
        self.touch();
        Ok(())
    }
    fn reset_input(&mut self) {
        self.first = None;
        self.input = Default::default();
        self.shake = None;
        self.error.clear();
    }
    fn screen(&mut self, root: &mut Ui, p: Palette) {
        let ctx = root.ctx().clone();
        let creating = self.changing || !self.vault.as_ref().is_some_and(Vault::configured);
        let remaining = self.vault.as_ref().map_or(0, |v| v.remaining(now()));
        let mut ready = false;
        if !matches!(self.after, Request::Lock) {
            let delay = Duration::from_secs(60);
            if remaining > 0 || self.idle() >= delay {
                self.after = Request::Lock;
            } else {
                ctx.request_repaint_after(delay.saturating_sub(self.idle()));
            }
        }
        if remaining > 0 {
            self.reset_input();
            ctx.request_repaint_after(Duration::from_secs(1));
        } else if !self.fatal {
            if (!self.input.is_empty() || self.first.is_some())
                && self.idle() >= Duration::from_secs(60)
            {
                self.reset_input();
            }
            ctx.input_mut(|i| {
                for event in &mut i.events {
                    match event {
                        egui::Event::Text(s)
                            if s.len() == 1 && s.as_bytes()[0].is_ascii_digit() =>
                        {
                            self.input.push_str(s);
                            s.zeroize();
                            self.error.clear();
                            self.touch();
                            if self.input.len() == self.digits {
                                ready = true;
                                break;
                            }
                        }
                        egui::Event::Key {
                            key: Key::Backspace,
                            pressed: true,
                            ..
                        } => {
                            self.input.pop();
                        }
                        _ => {}
                    }
                }
            });
            if !self.input.is_empty() || self.first.is_some() {
                ctx.request_repaint_after(Duration::from_secs(1));
            }
        }
        let shake = self.shake.map_or(0., |start| {
            let t = start.elapsed().as_secs_f32() / 0.34;
            if t >= 1. {
                0.
            } else {
                ctx.request_repaint();
                (t * std::f32::consts::TAU * 4.).sin() * (1. - t) * 10.
            }
        });
        CentralPanel::default().frame(Frame::new().fill(p.bg)).show(root,|ui|{
            let area=ui.max_rect();
            let top=egui::Rect::from_min_size(area.min,vec2(area.width(),40.));
            ui.scope_builder(egui::UiBuilder::new().max_rect(top),|ui|{
                ui.horizontal(|ui|{
                    ui.spacing_mut().item_spacing.x=0.;
                    let (_,drag)=ui.allocate_exact_size(vec2(top.width()-92.,40.),egui::Sense::drag());
                    if drag.drag_started(){ctx.send_viewport_cmd(egui::ViewportCommand::StartDrag);}
                    for (icon,label,cmd) in [(chrome::Icon::Min,"Minimalizuj",egui::ViewportCommand::Minimized(true)),(chrome::Icon::Close,"Zamknij",egui::ViewportCommand::Close)]{
                        if chrome::tool(ui,p,icon,label,vec2(46.,40.),true).clicked(){ctx.send_viewport_cmd(cmd);}
                    }
                });
            });
            let middle=area.center();
            let pane=egui::Rect::from_center_size(middle,vec2(454.,410.));
            ui.scope_builder(egui::UiBuilder::new().max_rect(pane),|ui|{
                ui.vertical_centered(|ui|{
                    ui.add_space(12.);
                    let (logo,_)=ui.allocate_exact_size(vec2(42.,42.),egui::Sense::hover());
                    theme::paint_mark(ui.painter(),logo,p.accent2,p.bg);
                    ui.label(Text::new("Nexora Scan").font(bold(17.)));
                    ui.add_space(18.);
                    let title=if self.fatal{"Magazyn niedostępny"}else if remaining>0{"Logowanie zablokowane"}else if self.first.is_some(){"Powtórz PIN"}else if creating{if self.changing{"Ustaw nowy PIN"}else{"Utwórz PIN aplikacji"}}else if matches!(self.after,Request::Lock){"Wpisz PIN"}else{"Potwierdź swój PIN"};
                    ui.label(Text::new(title).font(bold(24.)));
                    ui.add_space(12.);
                    if !self.fatal {
                        if creating && self.first.is_none(){
                            if theme::segmented(&p,ui,&mut self.digits,&[(4,"4 cyfry"),(6,"6 cyfr")],200.){self.reset_input();ready=false;}
                        }else{
                            ui.label(Text::new(if remaining>0{"Zbyt wiele nieudanych prób."}else if creating{"Wprowadź ten sam kod ponownie."}else{"Odblokuj dostęp do aplikacji."}).size(theme::UI_TEXT).color(p.muted));
                        }
                        ui.add_space(16.);
                        let cell=vec2(50.,62.);
                        let (strip,_)=ui.allocate_exact_size(vec2(self.digits as f32*60.-10.,cell.y),egui::Sense::hover());
                        for n in 0..self.digits{
                            let rect=egui::Rect::from_min_size(strip.min+vec2(shake+n as f32*60.,0.),cell);
                            let active=n==self.input.len() && remaining==0;
                            let border=if !self.error.is_empty()||remaining>0{p.bad}else if active{p.accent2}else{p.border};
                            ui.painter().rect(rect,11.,p.surface,Stroke::new(if active{2.}else{1.},border),egui::StrokeKind::Inside);
                            if n<self.input.len(){ui.painter().circle_filled(rect.center(),6.,p.text);}
                        }
                        ui.add_space(14.);
                    }
                    if remaining>0{
                        let seconds=(remaining+999)/1000;
                        ui.label(Text::new(format!("Spróbuj ponownie za {:02}:{:02}",seconds/60,seconds%60)).font(bold(16.)).color(p.warn));
                    }else if !self.error.is_empty(){ui.colored_label(p.bad,&self.error);}
                    else if creating{
                        ui.label(Text::new("Zalecamy 6 cyfr. PIN chroni lokalnie zapisane hasła na tym koncie Windows. Zachowaj oryginalne hasła projektów.").size(theme::UI_TEXT).color(p.muted));
                    }else{ui.label(Text::new("Po 5 błędnych próbach nastąpi 15 minut blokady.").size(theme::UI_TEXT).color(p.muted));}
                    if self.first.is_some() && ui.link("Wpisz PIN od początku").clicked(){self.reset_input();ready=false;}
                    if self.changing && ui.link("Anuluj zmianę PIN-u").clicked(){
                        self.changing=false;self.reset_input();self.digits=self.vault.as_ref().unwrap().digits();ready=false;
                    }
                });
            });
        });
        if ready {
            if let Err(e) = self.submit() {
                self.shake = Some(Instant::now());
                self.error = format!("{e}");
            }
            ctx.request_repaint();
        }
    }
}

impl App {
    fn enter_lock(&mut self, ctx: &egui::Context, request: Request) {
        self.security.shown = None;
        self.security.forget = None;
        self.security.changing = false;
        self.security.reset_input();
        self.security.after = request;
        self.security.request = None;
        self.security.touch();
        if let Some(v) = self.security.vault.as_mut() {
            v.lock();
            self.security.digits = v.digits();
        }
        self.workspace.keys.clear();
        self.password = None;
        self.transfer = None;
        self.search = None;
        self.search_reveal = None;
        ctx.data_mut(|d| d.remove_by_type::<egui::text_edit::TextEditState>());
        ctx.stop_dragging();
        egui::Popup::close_all(ctx);
        ctx.memory_mut(|m| {
            m.stop_text_input();
            if let Some(id) = m.focused() {
                m.surrender_focus(id);
            }
        });
        ctx.request_repaint();
    }
    pub(super) fn desktop(&mut self, root: &mut Ui) {
        let ctx = root.ctx().clone();
        let minutes = self.security.vault.as_ref().map_or(15, Vault::minutes);
        let limit = Duration::from_secs(u64::from(minutes) * 60);
        let idle = self.security.idle();
        let manual = ctx.input(|i| i.modifiers.command && i.key_pressed(Key::L));
        if self.security.vault.as_ref().is_some_and(Vault::active) {
            if idle >= limit || manual {
                self.enter_lock(&ctx, Request::Lock);
            } else if let Some(request) = self.security.request.take() {
                self.enter_lock(&ctx, request);
            } else {
                let activity = ctx.input(|i| {
                    i.focused
                        && i.events.iter().any(|e| {
                            matches!(
                                e,
                                egui::Event::Text(_)
                                    | egui::Event::Key { pressed: true, .. }
                                    | egui::Event::PointerButton { .. }
                                    | egui::Event::MouseWheel { .. }
                                    | egui::Event::Touch { .. }
                            )
                        })
                        || i.focused && i.pointer.delta() != egui::Vec2::ZERO
                });
                if activity {
                    self.security.touch();
                }
                ctx.request_repaint_after(limit.saturating_sub(self.security.idle()));
            }
        }
        if !self.security.startup {
            self.backup_tick(&ctx);
        }
        if self.security.locked() {
            if !self.security.startup {
                self.poll_scan(&ctx);
                self.poll_separation(&ctx);
                self.autosave_tick(&ctx);
            }
            self.security.screen(root, self.p);
            return;
        }
        if std::mem::take(&mut self.security.startup) {
            self.load_profiles();
            self.load_prefs();
            self.workspace.init();
            self.backup_tick(&ctx);
            self.action(Self::load_cards);
            theme::configure(&ctx, self.mode);
            if let Some(path) = self.security.opening.take() {
                self.action(|s| s.switch_project(path));
            }
        }
        if let Some((_, _, time)) = &self.security.shown {
            if !self.settings
                || !self.security.manager
                || time.elapsed() >= Duration::from_secs(15)
                || ctx.input(|i| !i.focused)
            {
                self.security.shown = None;
            } else {
                ctx.request_repaint_after(Duration::from_secs(15).saturating_sub(time.elapsed()));
            }
        }
        self.shell(root);
        if self.security.request.is_some() {
            ctx.request_repaint();
        }
        theme::pointer_on_clickable(&ctx);
    }
    pub(super) fn remember_password(&mut self, path: &Path, password: &str) {
        self.security.rejected.remove(path);
        if let Some(v) = self.security.vault.as_mut()
            && let Err(e) = v.put(path, password)
        {
            self.message = format!("Projekt dostępny. Nie można zapisać hasła w magazynie. {e}");
        }
    }
    pub(super) fn move_passwords(&mut self, from: &Path, to: Option<&Path>) {
        if let Some(v) = self.security.vault.as_mut()
            && let Err(e) = v.relocate(from, to)
        {
            self.message = format!("Sprawdź wpisy w magazynie haseł. {e}");
        }
    }
    pub(super) fn security_settings(&mut self, ui: &mut Ui) {
        let p = self.p;
        let g = &mut self.security;
        let Some(v) = g.vault.as_mut() else { return };
        let mut minutes = v.minutes();
        let mut remember = v.remember();
        settings::row(
            ui,
            p,
            "Blokada po bezczynności",
            "Po tym czasie odblokujesz aplikację PIN-em.",
            112.,
            |ui| {
                egui::ComboBox::from_id_salt("idle-minutes")
                    .selected_text(format!("{minutes} min"))
                    .show_ui(ui, |ui| {
                        for n in TIMEOUTS {
                            ui.selectable_value(&mut minutes, n, format!("{n} min"));
                        }
                    });
            },
        );
        settings::row(
            ui,
            p,
            "PIN aplikacji",
            "Po pięciu błędnych próbach logowanie zostaje zablokowane na 15 minut.",
            265.,
            |ui| {
                if ui.add(ghost(&p, "Zmień PIN")).clicked() {
                    g.request = Some(Request::Change);
                }
                if ui.add(ghost(&p, "Zablokuj  ·  Ctrl+L")).clicked() {
                    g.request = Some(Request::Lock);
                }
            },
        );
        settings::row(
            ui,
            p,
            "Zapamiętuj hasła projektów",
            "Zapisuj hasła lokalnie przy tworzeniu i otwieraniu projektów.",
            54.,
            |ui| {
                theme::toggle(&p, ui, &mut remember);
            },
        );
        if minutes != v.minutes() || remember != v.remember() {
            g.notice = match v.configure(minutes, remember) {
                Ok(()) => "Zapisano ustawienia ochrony.".into(),
                Err(e) => e.to_string(),
            };
        }
        ui.add_space(12.);
        let paths = v.paths();
        ui.label(Text::new(format!("Zapisane hasła  ·  {}", paths.len())).font(bold(17.)));
        ui.label(
            Text::new(
                "Podgląd wymaga PIN-u i trwa do 15 sekund. Usunięcie wpisu zachowuje hasło pliku.",
            )
            .size(theme::UI_TEXT)
            .color(p.muted),
        );
        if !g.notice.is_empty() {
            ui.label(Text::new(&g.notice).color(p.accent2));
        }
        let mut prompt = None;
        let idle = self.live.is_none() && self.pending.is_none();
        let mut forget = None;
        ui.add_space(8.);
        let width = ui.available_width();
        let name_w = (width - 164.) * 0.57;
        let pass_w = width - name_w - 164.;
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 0.;
            for (w, name) in [(name_w, "Projekt"), (pass_w, "Hasło"), (164., "Działania")] {
                ui.allocate_ui_with_layout(
                    vec2(w, 24.),
                    Flow::left_to_right(Align::Center),
                    |ui| {
                        ui.set_width(w);
                        ui.label(Text::new(name).font(bold(theme::UI_TEXT)).color(p.muted));
                    },
                );
            }
        });
        ui.separator();
        if paths.is_empty() {
            ui.label("Nie ma zapisanych haseł.");
        }
        for path in &paths {
            let visible = g.shown.as_ref().is_some_and(|(key, _, _)| key == path);
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 0.;
                ui.allocate_ui_with_layout(vec2(name_w, 40.), Flow::top_down(Align::Min), |ui| {
                    ui.set_width(name_w);
                    ui.spacing_mut().item_spacing.y = 2.;
                    ui.add(
                        egui::Label::new(
                            Text::new(path.file_stem().unwrap_or_default().to_string_lossy())
                                .font(bold(theme::UI_TEXT)),
                        )
                        .truncate(),
                    );
                    ui.add(
                        egui::Label::new(
                            Text::new(path.parent().unwrap_or(path).display().to_string())
                                .size(theme::UI_TEXT)
                                .color(p.muted),
                        )
                        .truncate(),
                    )
                    .on_hover_text(path.display().to_string());
                });
                ui.allocate_ui_with_layout(
                    vec2(pass_w, 40.),
                    Flow::left_to_right(Align::Center).with_main_wrap(true),
                    |ui| {
                        ui.set_width(pass_w);
                        ui.style_mut().interaction.selectable_labels = false;
                        if visible && let Some((_, value, _)) = &g.shown {
                            for ch in value.chars() {
                                ui.label(Text::new(ch.to_string()).monospace().color(p.accent2));
                            }
                        } else {
                            ui.label(Text::new("••••••••").color(p.muted));
                        }
                    },
                );
                use chrome::Icon::*;
                let size = vec2(36., 32.);
                if chrome::tool(
                    ui,
                    p,
                    Eye(visible),
                    if visible {
                        "Ukryj"
                    } else {
                        "Pokaż na 15 sekund po podaniu PIN-u"
                    },
                    size,
                    true,
                )
                .clicked()
                {
                    if visible {
                        g.shown = None;
                    } else {
                        g.request = Some(Request::Show(path.clone()));
                    }
                }
                if chrome::tool(ui, p, Compose, "Zmień hasło pliku projektu", size, idle).clicked()
                {
                    prompt = Some((path.clone(), password::Intent::Change));
                }
                if chrome::tool(
                    ui,
                    p,
                    Reload,
                    "Aktualizuj zapisany wpis bieżącym hasłem pliku",
                    size,
                    idle,
                )
                .clicked()
                {
                    prompt = Some((path.clone(), password::Intent::Remember));
                }
                if chrome::tool(ui, p, Trash, "Usuń hasło z magazynu", size, true).clicked() {
                    g.forget = Some(path.clone());
                    g.shown = None;
                }
            });
            if g.forget.as_ref() == Some(path) {
                ui.horizontal(|ui| {
                    ui.label("Usunąć zapisane hasło?");
                    if ui.button("Usuń").clicked() {
                        forget = Some(path.clone());
                    }
                    if ui.button("Anuluj").clicked() {
                        g.forget = None;
                    }
                });
            }
            ui.separator();
        }
        if let Some(path) = forget {
            g.forget = None;
            g.notice = match v.relocate(&path, None) {
                Ok(()) => {
                    self.workspace.keys.remove(&path);
                    "Usunięto zapisane hasło.".into()
                }
                Err(e) => e.to_string(),
            };
        }
        if let Some((path, intent)) = prompt {
            g.shown = None;
            self.action(|s| s.prompt(path, intent));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use egui::{Event, Shape};
    fn app(dir: &Path) -> Result<App> {
        let mut app = App::default();
        app.security.vault = Some(Vault::at(dir.join("profil"))?);
        app.security.digits = app.security.vault.as_ref().unwrap().digits();
        app.security.touch();
        app.workspace.root = Some(dir.to_owned());
        app.workspace.init();
        app.cards_loaded = true;
        Ok(app)
    }
    fn frame(a: &mut App, ctx: &egui::Context, events: Vec<Event>) -> Vec<String> {
        let mut out = ctx.run_ui(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    vec2(1040., 640.),
                )),
                events,
                ..Default::default()
            },
            |ui| a.desktop(ui),
        );
        out.textures_delta.clear();
        out.shapes
            .iter()
            .filter_map(|s| match &s.shape {
                Shape::Text(t) => Some(t.galley.text().to_owned()),
                _ => None,
            })
            .collect()
    }
    fn digits(value: &str) -> Vec<Event> {
        value.chars().map(|n| Event::Text(n.to_string())).collect()
    }
    #[test]
    fn pin_only_screen_timeout_and_reauthentication() -> Result<()> {
        let d = tempfile::tempdir()?;
        let ctx = egui::Context::default();
        let mut a = app(d.path())?;
        a.set_mode(&ctx, Mode::Dark);
        let screen = frame(&mut a, &ctx, vec![]);
        assert!(
            screen.iter().any(|t| t == "Utwórz PIN aplikacji"),
            "{screen:?}"
        );
        assert!(!screen.iter().any(|t| t == "Plik" || t == "Skan"));
        frame(&mut a, &ctx, digits("682517"));
        assert!(a.security.first.is_some() && a.security.input.is_empty());
        frame(&mut a, &ctx, digits("682518"));
        assert!(a.security.locked() && a.security.first.is_none());
        for _ in 0..2 {
            frame(&mut a, &ctx, digits("682517"));
        }
        assert!(!a.security.locked());
        a.settings = true;
        a.security.manager = true;
        a.open_search();
        a.security.last = now() - 900_001;
        let screen = frame(
            &mut a,
            &ctx,
            vec![Event::PointerMoved(egui::pos2(42., 60.))],
        );
        assert!(a.security.locked() && a.search.is_none());
        assert!(screen.iter().any(|s| s == "Wpisz PIN"));
        assert!(!screen.iter().any(|s| matches!(
            s.as_str(),
            "Skan" | "Projekty" | "Ustawienia" | "Plik" | "Szukaj w aplikacji"
        )));
        frame(&mut a, &ctx, digits("682516"));
        assert!(a.security.locked() && a.security.input.is_empty() && a.security.shake.is_some());
        frame(&mut a, &ctx, digits("682517"));
        assert!(!a.security.locked());
        frame(&mut a, &ctx, vec![]);
        Ok(())
    }
    #[test]
    fn remembered_project_after_restart_and_forget() -> Result<()> {
        let d = tempfile::tempdir()?;
        let path = d.path().join("Projekt.nexora");
        let ctx = egui::Context::default();
        let mut a = app(d.path())?;
        a.security.vault.as_mut().unwrap().set_pin("8492")?;
        let pass = "BardzoDobre!74";
        Store::draft("Test")?.protect(&path, pass)?;
        a.remember_password(&path, pass);
        let stale = d.path().join("Inny.nexora");
        std::fs::copy(&path, &stale)?;
        a.remember_password(&stale, "Zmienione!3245");
        drop(a);
        let mut b = app(d.path())?;
        assert!(b.security.locked());
        frame(&mut b, &ctx, digits("8492"));
        assert!(b.workspace.keys.is_empty());
        assert_eq!(b.project_access(&path), Some(true));
        b.switch_project(stale.clone())?;
        assert!(b.password.is_some());
        assert_eq!(b.project_access(&stale), Some(false));
        b.password = None;
        b.switch_project(path.clone())?;
        assert_eq!(b.project.path, path);
        assert!(b.password.is_none());
        assert!(!b.prefs_json().contains(pass));
        b.enter_lock(&ctx, Request::Show(path.clone()));
        assert!(b.security.shown.is_none() && b.workspace.keys.is_empty());
        frame(&mut b, &ctx, digits("8492"));
        assert_eq!(b.security.shown.as_ref().unwrap().1.as_str(), pass);
        b.enter_lock(&ctx, Request::Show(path.clone()));
        b.security.last -= 61_000;
        frame(&mut b, &ctx, digits("8492"));
        assert!(b.security.shown.is_none());
        b.enter_lock(&ctx, Request::Lock);
        frame(&mut b, &ctx, digits("8492"));
        b.move_passwords(&path, None);
        b.replace(Project::default());
        assert_eq!(b.project_access(&path), Some(false));
        b.switch_project(path)?;
        assert!(b.password.is_some());
        Ok(())
    }
}
