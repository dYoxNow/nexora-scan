mod audit;
mod chrome;
mod devices;
mod hosts;
mod intro;
mod map;
mod password;
mod prefs;
mod profiles;
mod reviews;
mod scan;
mod search;
mod segments;
mod state;
mod summary;
mod theme;
mod wizard;
mod workspace;
mod zones;
use crate::{
    baseline::Baseline,
    classify::Review,
    diff::Changes,
    domain::{Adapter, local},
    model::{Host, Scan},
    reports::{self, offline::Report},
    scan::plan::{OtOptions, Profile},
    store::Store,
    topology::offline::{Map, View},
};
use anyhow::{Context as _, Result, ensure};
use eframe::egui::{
    self, Align, Button, CentralPanel, Color32 as C, FontId, Frame, Key, Layout as Flow, Margin,
    Panel, RichText as Text, Stroke, Ui, vec2,
};
#[cfg(test)]
use std::sync::atomic::AtomicBool;
use std::{
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
    sync::{Arc, atomic::Ordering},
};
use theme::{Mode, Palette, bold, caption, card, ghost, primary};
use uuid::Uuid;

struct ScrollArea;
impl ScrollArea {
    fn vertical() -> egui::ScrollArea {
        Self::hidden(egui::ScrollArea::vertical())
    }
    fn hidden(area: egui::ScrollArea) -> egui::ScrollArea {
        area.scroll_bar_visibility(egui::scroll_area::ScrollBarVisibility::AlwaysHidden)
    }
}

#[derive(Default)]
struct Project {
    db: Option<Store>,
    site: String,
    path: PathBuf,
    /// Przeglądy (wizyty) złożone ze skanów; jeden wpis na wizytę.
    reviews: Vec<Review>,
    versions: Vec<Baseline>,
    /// Pojedyncze skany zapisane w projekcie, w kolejności rozpoczęcia.
    scans: Vec<Review>,
    segments: Vec<crate::segments::Segment>,
    visits: Vec<crate::visits::Visit>,
    /// Identyfikator wizyty dla każdego wpisu `reviews`.
    review_visits: Vec<Uuid>,
    scan_segments: BTreeMap<Uuid, Uuid>,
    /// Decyzje operatora o ustaleniach (klucz ustalenia → decyzja).
    decisions: BTreeMap<String, crate::findings::Decision>,
    actions: crate::actions::Actions,
    /// Szablon, z którego wystartował projekt (kopia wartości).
    template: Option<crate::templates::Template>,
}

#[derive(Default, Clone, Copy)]
struct Dirty {
    map: bool,
    terminal: bool,
    site: bool,
    host: bool,
    settings: bool,
}

impl Dirty {
    fn any(self) -> bool {
        self.map || self.terminal || self.site || self.host || self.settings
    }
}

struct App {
    mode: Mode,
    p: Palette,
    project: Project,
    message: String,
    operator: String,
    legacy: Option<PathBuf>,
    password: Option<password::Prompt>,
    pending: Option<Review>,
    workspace: workspace::Workspace,
    current: usize,
    previous: Option<usize>,
    reversed: bool,
    rows: Vec<hosts::Row>,
    map: Map,
    delta: Changes,
    history: Vec<Changes>,
    deviations: Changes,
    filters: hosts::Filters,
    table_state: hosts::TableState,
    view: View,
    board: map::Board,
    focus_search: bool,
    wide: bool,
    scan_options: bool,
    review_panel: bool,
    map_panel: bool,
    search: Option<search::Search>,
    settings: bool,
    help: bool,
    adapter_widths: Option<[f32; 4]>,
    cards: Vec<Adapter>,
    cards_loaded: bool,
    card: usize,
    range: String,
    /// Zakres jako dwa adresy „od–do” zamiast prefiksu z maską.
    span: bool,
    range_from: String,
    range_to: String,
    preset: scan::Preset,
    profile: Profile,
    custom: crate::scan::rate::Limits,
    ot: OtOptions,
    ot_ports: BTreeMap<String, String>,
    assume_up: bool,
    ports: String,
    snmp: bool,
    community: String,
    full_tcp: Option<std::net::IpAddr>,
    egress: bool,
    live: Option<scan::Live>,
    last: Option<scan::Summary>,
    term: scan::Terminal,
    autosave: bool,
    dirty: Dirty,
    edited: Option<std::time::Instant>,
    saved_at: Option<String>,
    last_dir: Option<PathBuf>,
    /// Karta sieciowa zapamiętana z poprzedniego uruchomienia.
    preferred_card: Option<String>,
    saved_prefs: String,
    host_edits: BTreeMap<Uuid, Host>,
    segment: segments::SegmentState,
    audit: audit::AuditState,
    wizard: wizard::WizardState,
    intro: intro::IntroState,
    profiles: profiles::ProfileState,
}

impl Default for App {
    fn default() -> Self {
        Self {
            mode: Mode::Dark,
            p: Mode::Dark.palette(),
            project: Project::default(),
            message: String::new(),
            operator: String::new(),
            legacy: None,
            password: None,
            pending: None,
            workspace: Default::default(),
            current: 0,
            previous: None,
            reversed: false,
            rows: vec![],
            map: Map::default(),
            delta: Changes::default(),
            history: vec![],
            deviations: Changes::default(),
            filters: hosts::Filters::default(),
            table_state: hosts::TableState::default(),
            view: View::L3,
            board: map::Board::default(),
            focus_search: false,
            wide: true,
            scan_options: false,
            review_panel: false,
            map_panel: false,
            search: None,
            settings: false,
            help: false,
            adapter_widths: None,
            cards: vec![],
            cards_loaded: false,
            card: 0,
            range: String::new(),
            span: false,
            range_from: String::new(),
            range_to: String::new(),
            preset: scan::Preset::Ot,
            profile: Profile::OtSafe,
            custom: Profile::OtSafe.limits(),
            ot: OtOptions::default(),
            ot_ports: BTreeMap::new(),
            assume_up: false,
            ports: scan::port_list(Profile::OtSafe),
            snmp: true,
            community: "public".into(),
            full_tcp: None,
            egress: false,
            live: None,
            last: None,
            term: scan::Terminal::default(),
            autosave: true,
            dirty: Dirty::default(),
            edited: None,
            saved_at: None,
            last_dir: None,
            preferred_card: None,
            saved_prefs: String::new(),
            host_edits: BTreeMap::new(),
            segment: Default::default(),
            audit: Default::default(),
            wizard: Default::default(),
            intro: Default::default(),
            profiles: profiles::ProfileState::new(),
        }
    }
}

impl App {
    fn action(&mut self, operation: impl FnOnce(&mut Self) -> Result<()>) {
        if let Err(e) = operation(self) {
            self.message = format!("{e:#}");
        }
    }

    fn busy(&self) -> bool {
        self.live.is_some()
    }

    fn set_mode(&mut self, ctx: &egui::Context, mode: Mode) {
        self.mode = mode;
        self.p = mode.palette();
        theme::configure(ctx, mode);
    }

    fn shortcuts(&mut self, ctx: &egui::Context) {
        if ctx.input(|i| i.key_pressed(Key::Escape)) {
            if self.busy() {
                self.stop_all();
            } else {
                self.table_state.collapse();
                self.settings = false;
                self.help = false;
            }
        }
        self.workspace_keys(ctx);
        let ctrl = |k| ctx.input(|i| i.modifiers.command && i.key_pressed(k));
        for (page, key) in [Key::Num1, Key::Num2, Key::Num3].into_iter().enumerate() {
            if ctrl(key) {
                self.jump(page);
            }
        }
        if ctrl(Key::F) {
            self.open_search();
            return;
        }
        if ctrl(Key::S) {
            self.action(Self::save_project);
        }
        if ctrl(Key::E) && !self.project.reviews.is_empty() && self.can_export() {
            self.action(Self::csv);
        }
        if self.active_section() == 0
            && ctx.input(|i| i.key_pressed(Key::F5))
            && !self.busy()
            && self.can_scan().is_ok()
        {
            self.action(Self::start_scan);
        }
    }

    fn stop_all(&mut self) {
        if let Some(live) = &self.live {
            live.handle.stop();
        }
    }

    /// Górny pasek: edytowalna nazwa obiektu, akcje projektu.
    fn header(&mut self, ui: &mut Ui) {
        let p = self.p;
        let height = ui.available_height();
        ui.horizontal_centered(|ui| {
            let full = ui.available_width();
            let compact = full < 1060.;
            let (mark, _) = ui.allocate_exact_size(vec2(20., 20.), egui::Sense::hover());
            chrome::draw(ui, chrome::Icon::Project, mark.center(), p.muted);
            ui.spacing_mut().item_spacing.x = 10.;
            let locked = self.project.locked();
            let font = bold(18.);
            let shown = if self.project.site.is_empty() {
                "Nowy obiekt"
            } else {
                &self.project.site
            };
            let text_w = ui
                .painter()
                .layout_no_wrap(shown.to_owned(), font.clone(), p.text)
                .size()
                .x;
            let name_w = (text_w + 34.).clamp(150., (full - 320.).max(150.));
            let name = Frame::new()
                .corner_radius(8)
                .inner_margin(Margin::symmetric(6, 0))
                .show(ui, |ui| {
                    ui.add_enabled(
                        !locked,
                        egui::TextEdit::singleline(&mut self.project.site)
                            .id_salt("site-name")
                            .font(font)
                            .text_color(p.text)
                            .frame(Frame::NONE)
                            .char_limit(120)
                            .desired_width(name_w)
                            .min_size(egui::vec2(0., theme::FIELD_H))
                            .margin(Margin::ZERO)
                            .align(egui::Align2::LEFT_CENTER)
                            .hint_text(Text::new("Nowy obiekt").font(bold(18.)).color(p.muted)),
                    )
                })
                .inner;
            let name = name.on_hover_text("Nazwa obiektu. Kliknij, aby zmienić.");
            if name.changed() {
                self.touch(|d| d.site = true);
            }
            if name.lost_focus() && self.project.site.trim().is_empty() {
                self.project.site = self
                    .project
                    .path
                    .file_stem()
                    .map(|s| s.to_string_lossy().to_string())
                    .unwrap_or_default();
            }
            ui.with_layout(Flow::right_to_left(Align::Center), |ui| {
                ui.set_height(height);
                self.project_actions(ui, compact);
            });
        });
    }

    fn scan_button(&mut self, ui: &mut Ui) -> egui::Response {
        let p = self.p;
        let running = self.live.is_some();
        let ready = self.can_scan();
        let enabled = running || ready.is_ok();
        let label = if running {
            "Zatrzymaj"
        } else if self.project.reviews.is_empty() {
            "Skanuj"
        } else {
            "Skanuj ponownie"
        };
        let response = ui.add_enabled(enabled, primary(&p, label).min_size(vec2(116., 38.)));
        let label = if running {
            "Esc"
        } else {
            ready.as_ref().err().map(String::as_str).unwrap_or("F5")
        };
        response.on_hover_text(label)
    }

    /// Ułamek i opis do paska postępu w nagłówku.
    fn progress_state(&self) -> (Option<f32>, String) {
        if let Some(l) = &self.live {
            let open: usize = l.found.iter().map(|f| f.open.len()).sum();
            return (
                Some(l.overall()),
                format!(
                    "{}  ·  {:.0}%  ·  {} hostów  ·  {} portów  ·  {} s",
                    l.phase_label(),
                    l.overall() * 100.,
                    l.found.len(),
                    open,
                    l.started.elapsed().as_secs()
                ),
            );
        }
        if let Some(s) = &self.last {
            return (
                Some(if s.status == crate::model::ScanStatus::Complete {
                    1.
                } else {
                    0.
                }),
                format!(
                    "{}  ·  {} hostów  ·  {} otwartych portów  ·  {} s",
                    scan::status_text(s.status),
                    s.hosts,
                    s.open,
                    s.seconds
                ),
            );
        }
        let text = match self.can_scan() {
            Ok(()) => format!(
                "Gotowy  ·  {}  ·  profil {}",
                if self.range.trim().is_empty() {
                    "brak zakresu"
                } else {
                    self.range.trim()
                },
                self.preset.label()
            ),
            Err(why) => why,
        };
        (Some(0.), text)
    }

    fn project_actions(&mut self, ui: &mut Ui, compact: bool) {
        let p = self.p;
        let idle = self.live.is_none() && self.pending.is_none();
        let saved = self.project.db.is_some();
        ui.add_enabled_ui(idle, |ui| {
            let dirty = self.dirty.any() && saved;
            let label = if self.project.locked() {"Zapisz kopię"} else if !saved {
                "Zapisz projekt"
            } else if dirty {
                "Zapisz"
            } else {
                "Zapisano"
            };
            let button = if !saved && !self.project.reviews.is_empty() || dirty {
                primary(&p, label)
            } else {
                ghost(&p, label)
            };
            if ui
                .add_enabled(!saved || dirty || self.project.locked(), button)
                .on_hover_text("Ctrl+S")
                .clicked()
            {
                self.action(Self::save_project);
            }
            let mut on = self.autosave && saved;
            let response = ui
                .add_enabled_ui(saved && !self.project.locked(), |ui| {
                    let toggle = theme::toggle(&p, ui, &mut on);
                    ui.label(
                        Text::new(if compact { "Auto" } else { "Autozapis" })
                            .color(if saved { p.text } else { p.muted }),
                    );
                    toggle
                })
                .inner;
            let response = if saved {
                response.on_hover_text(
                    "Zmiany nazwy, opisów hostów i ustawień skanu zapisują się same 1,5 s po edycji. Wyniki skanów zapisują się zawsze od razu.",
                )
            } else {
                response.on_disabled_hover_text(
                    "Autozapis będzie dostępny po pierwszym zapisaniu projektu na dysk.",
                )
            };
            if response.changed() && saved {
                self.set_autosave(on);
            }
        });
    }

    /// Dolny pasek: stan pracy, karta, plik projektu, ostatni przegląd i komunikaty.
    fn status(&mut self, ui: &mut Ui) {
        let p = self.p;
        let item = |ui: &mut Ui, dot: Option<C>, text: &str, color: C| {
            if let Some(dot) = dot {
                let (r, _) = ui.allocate_exact_size(vec2(10., 16.), egui::Sense::hover());
                ui.painter().circle_filled(r.center(), 4., dot);
            }
            ui.add(egui::Label::new(Text::new(text).size(13.).color(color)).truncate())
        };
        let sep = |ui: &mut Ui| {
            let (r, _) = ui.allocate_exact_size(vec2(1., 16.), egui::Sense::hover());
            ui.painter().rect_filled(r, 0., p.border);
        };
        ui.horizontal_centered(|ui| {
            ui.spacing_mut().item_spacing.x = 10.;
            let width = ui.available_width();
            let (dot, text) = if let Some(live) = &self.live {
                (
                    p.good,
                    format!(
                        "Skanowanie  ·  {}  ·  {:.0} pakietów/s",
                        self.progress_state().1,
                        live.rate
                    ),
                )
            } else {
                (p.muted, "Gotowy".into())
            };
            item(ui, Some(dot), &text, p.text);
            if let Some(card) = self.cards.get(self.card) {
                sep(ui);
                let ip = crate::scan::plan::source_prefix(card)
                    .map(|n| n.to_string())
                    .unwrap_or_else(|| "brak IPv4".into());
                let color = if card.active() { p.good } else { p.warn };
                item(ui, Some(color), &format!("{}  ·  {ip}", card.name), p.text)
                    .on_hover_text(&card.description);
            }
            sep(ui);
            let file = self
                .project
                .path
                .file_name()
                .map(|f| f.to_string_lossy().to_string());
            let (dot, text) = if self.pending.is_some() {
                (p.bad, "Błąd zapisu".to_owned())
            } else if self.project.locked() {
                (p.warn, "Tylko do odczytu".to_owned())
            } else if let Some(file) = file {
                if self.dirty.any() {
                    (p.warn, format!("{file}  ·  niezapisane zmiany"))
                } else if let (true, Some(t)) = (self.autosave, &self.saved_at) {
                    (
                        p.good,
                        format!("{file}  ·  autozapis {}", t.get(11..16).unwrap_or(t)),
                    )
                } else {
                    (p.good, file)
                }
            } else if self.project.reviews.is_empty() {
                (p.muted, "Projekt niezapisany".to_owned())
            } else {
                (p.warn, "Wyniki niezapisane".to_owned())
            };
            item(ui, Some(dot), &text, p.text)
                .on_hover_text(self.project.path.display().to_string());
            if let Some(v) = self.open_visit() {
                let segment = self
                    .segment
                    .pick
                    .map(|id| crate::segments::name_of(&self.project.segments, id));
                sep(ui);
                let text = match segment {
                    Some(name) => format!("Przegląd: {}  ·  segment {name}", v.name),
                    None => format!("Przegląd: {}", v.name),
                };
                item(ui, None, &text, p.muted);
            }
            if width > 1150.
                && let Some(r) = self.project.reviews.get(self.current)
            {
                sep(ui);
                item(
                    ui,
                    None,
                    &format!(
                        "{} hostów  ·  przegląd {}",
                        r.hosts.len(),
                        local(r.scan.started)
                    ),
                    p.muted,
                );
            }
            ui.with_layout(Flow::right_to_left(Align::Center), |ui| {
                if !self.message.is_empty() {
                    if ui
                        .add(Button::new(Text::new("✕").size(13.).color(p.muted)).frame(false))
                        .on_hover_text("Ukryj komunikat")
                        .clicked()
                    {
                        self.message.clear();
                    }
                    let good = self.message.starts_with("Zapisano")
                        || self.message.starts_with("Dodano")
                        || self.message.starts_with("Zmieniono");
                    ui.add(
                        egui::Label::new(Text::new(&self.message).size(13.).color(if good {
                            p.accent2
                        } else {
                            p.warn
                        }))
                        .truncate(),
                    )
                    .on_hover_text(&self.message);
                }
            });
        });
    }

    fn page_margin(width: f32) -> f32 {
        if width < 1200. { 16. } else { 24. }
    }
    fn page_layout(&mut self, ui: &mut Ui, rail_visible: bool) {
        let bounds = ui.available_rect_before_wrap();
        let split = self.panel_open();
        let page = self.active_section();
        let gap = Self::page_margin(bounds.width());
        let mut area = bounds;
        if split {
            area.max.x = bounds.center().x;
        } else {
            let screen = ui
                .input(|i| i.viewport().monitor_size.map(|size| size.x))
                .unwrap_or(ui.ctx().content_rect().width());
            let rail = if rail_visible { chrome::RAIL } else { 0. };
            let target = ((screen - rail) * 0.5 - 48.).max(720.);
            area = area.shrink2(vec2(((area.width() - target) * 0.5 - gap).max(0.), 0.));
        }
        area = area.shrink2(vec2(gap, 8.));
        ui.scope_builder(egui::UiBuilder::new().max_rect(area), |ui| {
            self.document(ui)
        });
        if split && self.panel_open() && self.active_section() == page {
            let mut side = bounds;
            side.min.x = bounds.center().x;
            ui.painter()
                .vline(side.left(), side.y_range(), Stroke::new(1., self.p.border));
            let inner = side.shrink2(vec2(gap, 8.));
            ui.scope_builder(egui::UiBuilder::new().max_rect(inner), |ui| {
                ui.shrink_clip_rect(inner);
                workspace::list_scroll_style(ui, self.p);
                let title = self.panel_name().unwrap_or_default();
                let icon = match page {
                    0 => chrome::Icon::Scan,
                    1 => chrome::Icon::Network,
                    _ => chrome::Icon::Reviews,
                };
                ui.horizontal(|ui| {
                    let (r, _) = ui.allocate_exact_size(vec2(20., 32.), egui::Sense::hover());
                    chrome::draw(ui, icon, r.center(), self.p.accent2);
                    ui.label(Text::new(title).font(bold(17.)));
                    ui.with_layout(Flow::right_to_left(Align::Center), |ui| {
                        if chrome::tool(
                            ui,
                            self.p,
                            chrome::Icon::Close,
                            "Ukryj panel  ·  Ctrl+Shift+B",
                            vec2(28., 28.),
                            true,
                        )
                        .clicked()
                        {
                            self.toggle_panel();
                        }
                    });
                });
                ui.separator();
                ui.add_space(4.);
                match page {
                    0 => self.scan_panel(ui),
                    1 if self.view == View::L3 => self.host_panel(ui),
                    1 => self.relations(ui, ui.available_width(), ui.available_height()),
                    _ => self.review_history_panel(ui),
                }
            });
        }
    }

    fn shell(&mut self, root: &mut Ui) {
        let ctx = root.ctx().clone();
        self.poll_scan(&ctx);
        self.poll_separation(&ctx);
        if let Some(text) = self.audit.notice.take() {
            self.message = text;
            if !self.audit.notify_off && !ctx.input(|i| i.focused) {
                ctx.send_viewport_cmd(egui::ViewportCommand::RequestUserAttention(
                    egui::UserAttentionType::Informational,
                ));
            }
        }
        if self.workspace.deletion.is_none()
            && self.workspace.rename.is_none()
            && self.password.is_none()
            && self.search.is_none()
        {
            self.shortcuts(&ctx);
        }
        if !self.cards_loaded && self.cards.is_empty() && self.range.is_empty() {
            self.action(Self::load_cards);
        }
        if self.term.changes != self.term.saved {
            self.term.saved = self.term.changes;
            self.touch(|d| d.terminal = true);
        }
        self.autosave_tick(&ctx);
        self.save_prefs();
        let p = self.p;
        let rail_visible = self.rail_visible(&ctx);
        if rail_visible {
            Panel::left("rail")
                .exact_size(chrome::RAIL)
                .resizable(false)
                .show_separator_line(false)
                .frame(Frame::new().fill(p.rail))
                .show(root, |ui| {
                    self.rail_content(ui);
                });
        }
        Panel::top("menu")
            .exact_size(40.)
            .show_separator_line(false)
            .frame(Frame::new().fill(p.bg))
            .show(root, |ui| self.window_bar(ui));
        let inset = Self::page_margin(root.available_width()) as i8;
        Panel::top("header")
            .exact_size(56.)
            .show_separator_line(false)
            .frame(
                Frame::new()
                    .fill(p.bg)
                    .inner_margin(Margin::symmetric(inset, 0)),
            )
            .show(root, |ui| self.header(ui));
        Panel::bottom("status")
            .exact_size(30.)
            .show_separator_line(false)
            .frame(
                Frame::new()
                    .fill(p.bg)
                    .inner_margin(Margin::symmetric(16, 0)),
            )
            .show(root, |ui| self.status(ui));
        CentralPanel::default()
            .frame(Frame::new().fill(p.bg).inner_margin(Margin::symmetric(0, 10)))
            .show(root, |ui| {

                if self.pending.is_some() {
                    card(&p).fill(p.bad.gamma_multiply(0.15)).show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.label(Text::new("Nie zapisano przeglądu. Wybierz „Plik → Zapisz kopię” na innym dysku.").color(p.bad));
                    });
                    ui.add_space(10.);
                }
                if let Some(path) = self.legacy.clone() {
                    card(&p).show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.label(Text::new("Projekt z Nexora Scan 1.x").font(bold(15.)));
                        ui.label(Text::new("Hosty można przenieść do nowego pliku. Oryginał pozostaje bez zmian.").color(p.muted));
                        ui.horizontal(|ui| {
                            if ui.add(primary(&p, "Importuj do nowego projektu")).clicked() {
                                self.action(|s| s.create(Some(path)));
                            }
                            if ui.add(ghost(&p, "Anuluj")).clicked() {
                                self.legacy = None;
                            }
                        });
                    });
                    ui.add_space(10.);
                }
                self.page_layout(ui,rail_visible);
            });
        self.windows(&ctx);
        self.confirm_rename(&ctx);
        self.confirm_deletion(&ctx);
        self.search_dialog(&ctx);
        self.password_dialog(&ctx);
        chrome::resize(&ctx);
        if !ctx.text_edit_focused()
            && let Some(r) = ctx
                .memory(|m| m.focused())
                .and_then(|id| ctx.read_response(id))
        {
            ctx.layer_painter(r.layer_id)
                .with_clip_rect(r.interact_rect.expand(3.))
                .rect_stroke(
                    r.rect.expand(2.),
                    5.,
                    Stroke::new(2., self.p.accent2),
                    egui::StrokeKind::Inside,
                );
        }
    }

    fn save_licenses(&mut self) -> Result<()> {
        let archive = crate::notices::Notices::read()?.archive(|| Ok(()))?;
        self.export("nexora-scan-licencje", "zip", &archive)
    }

    fn windows(&mut self, ctx: &egui::Context) {
        let p = self.p;
        let mut settings = self.settings;
        let mut mode = None;
        egui::Window::new(Text::new(crate::i18n::tr("Ustawienia")).font(bold(17.)))
            .open(&mut settings)
            .collapsible(false)
            .resizable(false)
            .default_width(420.)
            .anchor(egui::Align2::CENTER_CENTER, vec2(0., 0.))
            .show(ctx, |ui| {
                self.root_picker(ui);
                caption(&p, ui, "Język interfejsu");
                let mut lang = crate::i18n::current();
                if theme::segmented(
                    &p,
                    ui,
                    &mut lang,
                    &[
                        (crate::i18n::Lang::Pl, "Polski"),
                        (crate::i18n::Lang::En, "English"),
                    ],
                    220.,
                ) {
                    crate::i18n::set(lang);
                }
                ui.add_space(6.);
                caption(&p, ui, "Wygląd");
                let mut m = self.mode;
                if theme::segmented(
                    &p,
                    ui,
                    &mut m,
                    &[
                        (Mode::Dark, Mode::Dark.label()),
                        (Mode::Light, Mode::Light.label()),
                        (Mode::Contrast, Mode::Contrast.label()),
                    ],
                    380.,
                ) {
                    mode = Some(m);
                }
                ui.add_space(10.);
                caption(&p, ui, "Powiadomienia");
                let mut notify = !self.audit.notify_off;
                theme::switch_row(&p, ui, &mut notify, "Powiadom o końcu skanu").on_hover_text(
                    "Gdy okno jest w tle, przycisk na pasku zadań miga po zakończeniu skanu.",
                );
                self.audit.notify_off = !notify;
                ui.add_space(10.);
                caption(&p, ui, "Wykonawca raportów");
                ui.add(
                    egui::TextEdit::singleline(&mut self.operator)
                        .min_size(egui::vec2(0., theme::FIELD_H))
                        .margin(egui::Margin::ZERO)
                        .align(egui::Align2::LEFT_CENTER)
                        .desired_width(380.)
                        .hint_text("Imię i nazwisko lub firma"),
                );
                ui.add_space(10.);
                caption(&p, ui, "Logo firmy w raporcie");
                ui.horizontal(|ui| {
                    // Tylko sprawdzenie pliku: dekodowanie co klatkę byłoby zbyt kosztowne.
                    let logo = state::logo_path();
                    let text = match &logo {
                        Some(path) => format!(
                            "Ustawione · {}",
                            path.file_name().unwrap_or_default().to_string_lossy()
                        ),
                        None => "Brak · PNG albo JPEG na stronie tytułowej".into(),
                    };
                    ui.label(Text::new(text).color(p.muted));
                    ui.with_layout(Flow::right_to_left(Align::Center), |ui| {
                        if logo.is_some() && ui.add(ghost(&p, "Usuń")).clicked() {
                            self.action(Self::remove_logo);
                        }
                        if ui.add(ghost(&p, "Wybierz plik…")).clicked() {
                            self.action(Self::pick_logo);
                        }
                    });
                });
                ui.add_space(10.);
                ui.separator();
                ui.label(Text::new("Nexora Scan  ·  Windows x64").color(p.muted));
                if ui.add(ghost(&p, "Zapisz licencje składników")).clicked() {
                    self.action(Self::save_licenses);
                }
            });
        self.settings = settings;
        self.segments_window(ctx);
        self.consent_window(ctx);
        self.intro_window(ctx);
        self.profile_dialog(ctx);
        if let Some(m) = mode {
            self.set_mode(ctx, m);
        }
        egui::Window::new(Text::new(crate::i18n::tr("Pomoc")).font(bold(17.)))
            .open(&mut self.help)
            .collapsible(false)
            .resizable(false)
            .default_width(460.)
            .anchor(egui::Align2::CENTER_CENTER, vec2(0., 0.))
            .show(ctx, |ui| {
                for (n, text) in [
                    "Utwórz lub otwórz projekt, a następnie wybierz kartę sieciową.",
                    "Sprawdź zakres i profil. Profil OT ogranicza ruch do 20 pakietów/s.",
                    "Postęp widać na dole. Esc zatrzymuje skan.",
                    "Widok Sieć łączy listę hostów z podsieciami i połączeniami L2. Przeglądy pokazują zmiany.",
                    "Zapisz projekt (Ctrl+S). Od tej chwili możesz włączyć autozapis.",
                ]
                .into_iter()
                .enumerate()
                {
                    ui.horizontal_wrapped(|ui| {
                        theme::pill(ui, &(n + 1).to_string(), p.accent_text, p.accent);
                        ui.label(text);
                    });
                }
                ui.separator();
                for (k, v) in [
                    ("F5", "Rozpocznij na stronie Skan"),
                    ("Esc", "Zatrzymaj"),
                    ("Ctrl+1–3", "Zmień stronę"),
                    ("Alt+← / →", "Wstecz / Dalej"),
                    ("Ctrl+B", "Pokaż lub ukryj projekty"),
                    ("F10", "Przejdź do menu aplikacji"),
                    ("Ctrl+Shift+B","Pokaż lub ukryj prawy panel"),
                    ("F6", "Drzewo projektów · ↑ i ↓ wybierają hosta"),
                    ("Ctrl+M", "Wybierz element, potem folder i ponów skrót"),
                    ("Shift + ← →", "Zmień szerokość kolumny lub położenie węzła"),
                    ("Tab", "Następne pole · Shift+Tab wraca"),
                    ("Enter", "Wybierz · spacja również działa"),
                    ("Ctrl+,", "Ustawienia"),
                    ("Ctrl+F", "Szukaj w aplikacji"),
                    ("Ctrl+S", "Zapisz projekt"),
                    ("Ctrl+E", "Eksport CSV"),
                ] {
                    ui.horizontal(|ui| {
                        ui.add_sized(
                            [90., 22.],
                            egui::Label::new(Text::new(k).monospace().color(p.accent)),
                        );
                        ui.label(v);
                    });
                }
            });
    }
}

fn keyboard_motion(r: &egui::Response) -> egui::Vec2 {
    if !r.has_focus() {
        return egui::Vec2::ZERO;
    }
    r.ctx.input(|i| {
        if !i.modifiers.shift {
            return egui::Vec2::ZERO;
        }
        let key = |k| if i.key_pressed(k) { 8. } else { 0. };
        vec2(
            key(Key::ArrowRight) - key(Key::ArrowLeft),
            key(Key::ArrowDown) - key(Key::ArrowUp),
        )
    })
}

impl eframe::App for App {
    fn ui(&mut self, root: &mut Ui, _: &mut eframe::Frame) {
        self.shell(root);
        theme::pointer_on_clickable(root.ctx());
    }
}

pub fn run(opening: Option<PathBuf>) -> Result<()> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_decorations(false)
            .with_maximized(true)
            .with_inner_size([1360., 820.])
            .with_min_inner_size([1040., 640.])
            .with_app_id("nexora-scan")
            .with_icon(Arc::new(egui::IconData {
                rgba: crate::reports::mark::rgba(64),
                width: 64,
                height: 64,
            })),
        centered: true,
        persist_window: false,
        ..Default::default()
    };
    #[cfg(feature = "dx12")]
    let options = {
        let mut options = options;
        options.renderer = eframe::Renderer::Wgpu;
        let mut setup = eframe::egui_wgpu::WgpuSetupCreateNew::without_display_handle();
        setup.instance_descriptor.backends = wgpu::Backends::DX12;
        options.wgpu_options.wgpu_setup = eframe::egui_wgpu::WgpuSetup::CreateNew(setup);
        options
    };
    eframe::run_native(
        "Nexora Scan",
        options,
        Box::new(move |cc| {
            let mut app = App::default();
            app.load_profiles();
            app.load_prefs();
            app.workspace.init();
            // Zapisany zakres nie jest pusty, więc karty trzeba wczytać od razu.
            app.action(App::load_cards);
            theme::configure(&cc.egui_ctx, app.mode);
            if let Some(path) = opening {
                app.action(|s| s.switch_project(path));
            }
            Ok(Box::new(app))
        }),
    )
    .map_err(|e| anyhow::anyhow!("{e}"))
}

#[cfg(test)]
mod tests;
