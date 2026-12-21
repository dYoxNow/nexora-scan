//! Kreator startu „3 kroki” (E2): szablon, połączenie, start.

use super::{scan::Preset, *};
use crate::{
    segments::Segment,
    templates::{self, Template},
};

#[derive(Default)]
pub(super) struct WizardState {
    /// Kreator jest otwarty (nowy projekt albo nowa wizyta).
    pub active: bool,
    /// 0 – szablon, 1 – połączenie, 2 – start.
    pub step: u8,
    /// „Nie pokazuj więcej” (zapisywane w ustawieniach aplikacji).
    pub off: bool,
    pub user: Vec<Template>,
}

impl WizardState {
    pub fn start(&mut self, step: u8) {
        if self.off {
            self.active = false;
            return;
        }
        self.active = true;
        self.step = step;
        self.user = templates::Library::user()
            .map(|l| l.load())
            .unwrap_or_default();
    }

    pub fn next(&mut self) {
        self.step = (self.step + 1).min(2);
    }

    pub fn back(&mut self) {
        self.step = self.step.saturating_sub(1);
    }
}

impl App {
    pub(super) fn wizard_visible(&self) -> bool {
        self.wizard.active && !self.busy() && self.project.db.is_some()
    }

    /// Ustawia profil, segmenty i ustalenia projektu według szablonu.
    pub(super) fn apply_template(&mut self, t: &Template) {
        let profile = crate::scan::profiles::builtin(&t.profile_id).or_else(|| {
            self.profiles
                .list
                .iter()
                .find(|p| p.id == t.profile_id)
                .cloned()
        });
        if let Some(p) = profile {
            self.apply_profile(&p);
        }
        if !t.extra_tcp_ports.is_empty() {
            let mut ports = crate::ui::scan::port_list(self.profile);
            for p in &t.extra_tcp_ports {
                ports.push_str(&format!(",{p}"));
            }
            self.custom = self.profile.limits();
            self.ports = ports;
            self.set_preset(Preset::Custom);
        }
        self.profiles.separation = t.separation_test;
        let mut planned = Vec::new();
        for plan in &t.segments {
            let id = match self
                .project
                .segments
                .iter()
                .find(|s| s.name.eq_ignore_ascii_case(plan.name.trim()))
            {
                Some(s) => s.id,
                None => {
                    let mut s = Segment::new(plan.name.trim(), plan.kind);
                    s.vlan = plan.vlan;
                    self.project.segments.push(s.clone());
                    s.id
                }
            };
            planned.push(id);
        }
        self.segment.planned = planned;
        self.segment.template_id = Some(t.id.clone());
        self.project.template = Some(t.clone());
        self.audit.cache = None;
        self.message = format!("Szablon „{}”.", t.name);
        if let Err(e) = self.project.save_structure() {
            self.message = format!("{e:#}");
        }
    }

    /// Zapisuje bieżący projekt jako szablon użytkownika (E1).
    pub(super) fn save_project_template(&mut self, name: &str) -> Result<()> {
        use crate::scan::profiles::{IT, OT, UNSAVED};
        let profile = match self.profiles.id.as_str() {
            UNSAVED if self.preset == Preset::Ot => OT,
            UNSAVED => IT,
            id => id,
        };
        let t = templates::from_project(
            name,
            profile,
            &self.project.segments,
            self.profiles.separation,
            self.project.template.as_ref(),
        );
        templates::Library::user()
            .context("Brak folderu ustawień użytkownika (%APPDATA%).")?
            .save(&t)?;
        self.wizard.user.retain(|u| u.id != t.id);
        self.wizard.user.push(t.clone());
        self.message = format!("Zapisano szablon „{}”.", t.name);
        Ok(())
    }

    /// Import szablonu z pliku .json do biblioteki użytkownika (E1).
    pub(super) fn import_template(&mut self) -> Result<()> {
        let Some(path) = self.ask_open("Szablon", &["json"]) else {
            return Ok(());
        };
        let t = templates::Library::user()
            .context("Brak folderu ustawień użytkownika (%APPDATA%).")?
            .import(&path)?;
        self.wizard.user.push(t.clone());
        self.message = format!("Zaimportowano szablon „{}”.", t.name);
        Ok(())
    }

    /// Eksport szablonu projektu do pliku .json, np. dla innego komputera.
    pub(super) fn export_template(&mut self) -> Result<()> {
        let t = self
            .project
            .template
            .clone()
            .context("Projekt nie ma szablonu.")?;
        let Some((path, replace)) = self.ask_save(&t.name, "json") else {
            return Ok(());
        };
        super::state::write_file(&path, t.to_json()?.as_bytes(), replace)?;
        self.message = format!("Zapisano {}.", path.display());
        Ok(())
    }

    pub(super) fn clear_template(&mut self) {
        self.segment.planned.clear();
        self.segment.template_id = None;
        self.project.template = None;
        self.audit.cache = None;
    }

    pub(super) fn wizard_card(&mut self, ui: &mut Ui) {
        let p = self.p;
        ui.horizontal(|ui| {
            ui.label(
                Text::new(format!("Krok {} z 3", self.wizard.step + 1))
                    .font(bold(theme::UI_TEXT))
                    .color(p.muted),
            );
        });
        ui.add_space(4.);
        match self.wizard.step {
            0 => self.wizard_templates(ui),
            1 => {
                ui.label(Text::new("Gdzie jesteś podłączony?").font(bold(16.)));
                ui.add_space(6.);
                self.connection_fields(ui);
                ui.add_space(4.);
                self.range_section(ui);
                ui.add_space(4.);
                self.segment_field(ui);
            }
            _ => {
                ui.label(Text::new("Gotowe do startu").font(bold(16.)));
                ui.add_space(6.);
                let (_, name, _) = self.chosen_segment();
                ui.label(format!("Segment: {name}"));
                ui.label(format!(
                    "Profil: {}",
                    super::scan::profile_label(self.profile)
                ));
                if let Some(t) = &self.project.template {
                    ui.label(format!("Szablon: {}", t.name));
                }
                match self.scope() {
                    Ok(s) => {
                        ui.label(format!(
                            "Zakres: {} adresów · szac. czas ~{} min",
                            s.requested,
                            self.estimate_minutes(s.requested)
                        ));
                    }
                    Err(e) => {
                        ui.colored_label(p.bad, format!("{e:#}"));
                    }
                }
            }
        }
        ui.add_space(10.);
        ui.horizontal(|ui| {
            if self.wizard.step > 0 && ui.add(ghost(&p, "Wstecz")).clicked() {
                self.wizard.back();
            }
            if self.wizard.step < 2 {
                if ui.add(primary(&p, "Dalej")).clicked() {
                    self.wizard.next();
                }
            } else if ui.add(primary(&p, "Skanuj")).clicked() {
                self.wizard.active = false;
                self.action(Self::start_scan);
            }
            if ui.add(ghost(&p, "Opcje zaawansowane")).clicked() {
                self.wizard.active = false;
            }
        });
        let mut off = self.wizard.off;
        if theme::switch_row(&p, ui, &mut off, "Nie pokazuj kreatora więcej").changed() {
            self.wizard.off = off;
            self.touch(|d| d.settings = true);
        }
    }

    fn wizard_templates(&mut self, ui: &mut Ui) {
        let p = self.p;
        ui.label(Text::new("Co badasz?").font(bold(16.)));
        ui.add_space(6.);
        let all: Vec<Template> = templates::builtin()
            .iter()
            .chain(&self.wizard.user)
            .cloned()
            .collect();
        let current = self.project.template.as_ref().map(|t| t.id.clone());
        let mut picked: Option<Option<Template>> = None;
        for t in &all {
            let on = current.as_deref() == Some(t.id.as_str());
            let response = theme::card(&p)
                .stroke(Stroke::new(
                    if on { 2. } else { 1. },
                    if on { p.accent2 } else { p.border },
                ))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(Text::new(&t.name).font(bold(theme::UI_TEXT)));
                    if !t.description.is_empty() {
                        ui.colored_label(p.muted, &t.description);
                    }
                })
                .response
                .interact(egui::Sense::click())
                .on_hover_cursor(egui::CursorIcon::PointingHand);
            if response.clicked() {
                picked = Some(Some(t.clone()));
            }
            ui.add_space(4.);
        }
        let mut import = false;
        ui.horizontal(|ui| {
            if ui.add(ghost(&p, "Bez szablonu")).clicked() {
                picked = Some(None);
            }
            import = ui.add(ghost(&p, "Importuj szablon…")).clicked();
        });
        if import {
            self.action(Self::import_template);
        }
        match picked {
            Some(Some(t)) => {
                self.apply_template(&t);
                self.wizard.next();
            }
            Some(None) => {
                self.clear_template();
                self.wizard.next();
            }
            None => {}
        }
    }
}
