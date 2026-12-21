use super::*;
use egui::{Rect, Sense, ViewportCommand as Window, pos2};

pub(super) const RAIL: f32 = 284.;
const BAR: f32 = 40.;

#[derive(Clone, Copy, PartialEq)]
pub(super) enum Icon {
    RightSidebar,
    Sidebar,
    Back,
    Next,
    Min,
    Max,
    Restore,
    Close,
    New,
    Compose,
    More,
    Search,
    Folder,
    Project,
    Scan,
    Network,
    Reviews,
    Settings,
    Pin(bool),
    Reload,
    Eye(bool),
    Trash,
    Help,
    Lock,
    Backup,
    Display,
    Bell,
    Keys,
    RefreshResult(bool, f32),
}
use Icon::*;

pub(super) fn draw(ui: &Ui, icon: Icon, c: egui::Pos2, color: C) {
    paint_icon(ui.painter(), icon, c, color);
}

pub(super) fn paint_icon(paint: &egui::Painter, icon: Icon, c: egui::Pos2, color: C) {
    let stroke = Stroke::new(
        if matches!(icon, Close | Max | Restore | Min) {
            1.
        } else {
            1.45
        },
        color,
    );
    let at = |x: i8, y: i8| c + vec2(x as f32, y as f32);
    let line = |x, y, u, v| {
        paint.line_segment([at(x, y), at(u, v)], stroke);
    };
    let rect = |x, y, u, v, r| {
        paint.rect_stroke(
            Rect::from_min_max(at(x, y), at(u, v)),
            r,
            stroke,
            egui::StrokeKind::Middle,
        );
    };
    let circle = |x, y, r| {
        paint.circle_stroke(at(x, y), r, stroke);
    };
    match icon {
        Eye(hidden) => {
            circle(0, 0, 2.4);
            for s in [-1, 1] {
                line(-8, 0, -4, 4 * s);
                line(-4, 4 * s, 4, 4 * s);
                line(4, 4 * s, 8, 0);
            }
            if hidden {
                line(-7, -7, 7, 7);
            }
        }
        Trash => {
            line(-7, -5, 7, -5);
            line(-2, -7, 2, -7);
            rect(-5, -5, 5, 7, 1.5);
            line(-2, -2, -2, 4);
            line(2, -2, 2, 4);
        }
        Help => {
            circle(0, 0, 7.5);
            line(-2, -3, 0, -4);
            line(0, -4, 2, -3);
            line(2, -3, 2, -1);
            line(2, -1, 0, 1);
            line(0, 3, 0, 4);
        }
        Lock => {
            rect(-6, -1, 6, 7, 2.);
            line(-4, -1, -4, -5);
            line(-4, -5, -2, -7);
            line(-2, -7, 2, -7);
            line(2, -7, 4, -5);
            line(4, -5, 4, -1);
            line(0, 2, 0, 4);
        }
        Backup => {
            rect(-7, -3, 7, 7, 1.);
            rect(-8, -7, 8, -3, 1.);
            line(-2, 1, 2, 1);
        }
        Display => {
            rect(-8, -6, 8, 4, 2.);
            line(0, 4, 0, 7);
            line(-4, 7, 4, 7);
        }
        Bell => {
            line(-6, 4, 6, 4);
            line(-1, 7, 1, 7);
            for s in [-1, 1] {
                line(6 * s, 4, 5 * s, 1);
                line(5 * s, 1, 4 * s, -4);
                line(4 * s, -4, 0, -7);
            }
        }
        Keys => {
            rect(-8, -5, 8, 5, 1.5);
            for x in [-5, -2, 1, 4] {
                line(x, -2, x + 1, -2);
            }
            line(-4, 2, 4, 2);
        }

        Sidebar | RightSidebar => {
            rect(-7, -6, 7, 6, 2.);
            let x = if icon == Sidebar { -2 } else { 2 };
            line(x, -6, x, 6);
        }
        Back | Next => {
            let d = if icon == Back { 1 } else { -1 };
            line(2 * d, -5, -3 * d, 0);
            line(-3 * d, 0, 2 * d, 5);
        }
        Min => line(-5, 0, 5, 0),
        Max => rect(-5, -5, 5, 5, 1.),
        Restore => {
            rect(-5, -3, 3, 5, 1.);
            line(-3, -5, 5, -5);
            line(5, -5, 5, 3);
        }
        Close => {
            line(-5, -5, 5, 5);
            line(-5, 5, 5, -5);
        }
        Compose => {
            rect(-6, -5, 5, 6, 2.);
            line(-2, 2, 7, -7);
            line(-2, 2, 0, 2);
            line(-2, 2, -2, 0);
        }
        More => {
            for x in [-6, 1] {
                for y in [-6, 1] {
                    rect(x, y, x + 5, y + 5, 1.5);
                }
            }
        }
        New => {
            line(-7, 0, 7, 0);
            line(0, -7, 0, 7);
        }
        Search => theme::search_icon(paint, c, 16., color),
        Folder => {
            rect(-7, -4, 7, 6, 2.);
            line(-6, -6, -1, -6);
            line(-1, -6, 1, -4);
        }
        Scan => {
            circle(0, 0, 7.);
            circle(0, 0, 3.);
            line(0, 0, 5, -5);
        }
        Project => {
            let points = [(-8, 0), (-4, -7), (4, -7), (8, 0), (4, 7), (-4, 7)];
            paint.add(egui::Shape::closed_line(
                points.map(|(x, y)| at(x, y)).to_vec(),
                stroke,
            ));
            for d in [-1, 1] {
                line(2 * d, 0, 4 * d, 0);
                line(0, 2 * d, 0, 4 * d);
            }
        }
        Network => {
            rect(-2, -7, 2, -3, 1.);
            rect(-7, 3, -3, 7, 1.);
            rect(3, 3, 7, 7, 1.);
            line(0, -3, 0, 0);
            line(-5, 0, 5, 0);
            line(-5, 0, -5, 3);
            line(5, 0, 5, 3);
        }
        Reviews => {
            rect(-6, -7, 6, 7, 2.);
            for y in [-3, 0, 3] {
                line(-3, y, 3, y);
            }
        }
        Settings => {
            circle(0, 0, 5.5);
            circle(0, 0, 2.);
            for i in 0..8 {
                let v = egui::Vec2::angled(i as f32 * std::f32::consts::FRAC_PI_4);
                paint.line_segment([c + v * 5., c + v * 8.], stroke);
            }
        }
        Pin(pinned) => {
            if pinned {
                paint.rect_filled(Rect::from_min_max(at(-3, -6), at(3, -1)), 0., color);
                paint.add(egui::Shape::convex_polygon(
                    vec![at(-3, -1), at(3, -1), at(5, 2), at(-5, 2)],
                    color,
                    Stroke::NONE,
                ));
            }
            line(-4, -6, 4, -6);
            line(-3, -6, -3, -1);
            line(3, -6, 3, -1);
            line(-3, -1, -5, 2);
            line(3, -1, 5, 2);
            line(-5, 2, 5, 2);
            line(0, 2, 0, 7);
        }
        RefreshResult(ok, scale) => {
            let pen = Stroke::new(1.9, color.gamma_multiply(scale));
            let point = |x, y| c + vec2(x, y) * (0.65 + 0.35 * scale);
            if ok {
                paint.add(egui::Shape::line(
                    vec![point(-6., 0.), point(-2., 4.), point(6., -5.)],
                    pen,
                ));
            } else {
                paint.line_segment([point(-5., -5.), point(5., 5.)], pen);
                paint.line_segment([point(5., -5.), point(-5., 5.)], pen);
            }
        }
        Reload => {
            let points = (0..23)
                .map(|i| c + egui::Vec2::angled(i as f32 * 0.25) * 6.)
                .collect();
            paint.add(egui::Shape::line(points, stroke));
            line(5, -7, 5, -3);
            line(5, -3, 1, -3);
        }
    }
}

pub(super) fn refresh_button(
    ui: &mut Ui,
    p: Palette,
    feedback: &mut Option<(bool, f64)>,
    hints: [&str; 3],
    enabled: bool,
) -> bool {
    let mut icon = Icon::Reload;
    let mut hint = hints[0];
    if let Some((ok, start)) = *feedback {
        let age = (ui.input(|i| i.time) - start) as f32;
        if age < 1.6 {
            let scale = (age / 0.14).min((1.6 - age) / 0.18).clamp(0., 1.);
            icon = Icon::RefreshResult(ok, scale);
            hint = if ok { hints[1] } else { hints[2] };
            if scale < 1. {
                ui.ctx().request_repaint();
            } else {
                ui.ctx()
                    .request_repaint_after(std::time::Duration::from_secs_f32(
                        (1.42 - age).max(0.),
                    ));
            }
        } else {
            *feedback = None;
        }
    }
    tool(ui, p, icon, hint, vec2(26., 26.), enabled).clicked()
}
pub(super) fn tool(
    ui: &mut Ui,
    p: Palette,
    icon: Icon,
    title: &str,
    size: egui::Vec2,
    enabled: bool,
) -> egui::Response {
    let (rect, r) = ui.allocate_exact_size(
        size,
        if enabled {
            Sense::click()
        } else {
            Sense::hover()
        },
    );
    let hover = enabled && (r.hovered() || r.has_focus());
    if hover {
        ui.painter().rect_filled(
            rect,
            if size.y == BAR { 0. } else { 6. },
            if icon == Close {
                C::from_rgb(196, 43, 28)
            } else {
                p.raised
            },
        );
    }
    draw(
        ui,
        icon,
        rect.center(),
        if !enabled {
            p.muted.gamma_multiply(0.65)
        } else if let RefreshResult(ok, _) = icon {
            if ok { p.good } else { p.bad }
        } else if hover && icon == Close {
            C::WHITE
        } else {
            p.text
        },
    );
    r.on_hover_text(title)
}

impl App {
    pub(super) fn panel_name(&self) -> Option<&'static str> {
        match self.active_section() {
            0 => Some("Opcje skanu"),
            _ if self.project.reviews.is_empty() => None,
            1 if self.view == View::L3 => Some("Karta hosta"),
            1 if self.view == View::Zones => None,
            1 => Some("Hosty na mapie"),
            2 => Some("Historia przeglądów"),
            _ => None,
        }
    }
    fn panel_flag(&mut self) -> &mut bool {
        match self.active_section() {
            0 => &mut self.scan_options,
            1 if self.view == View::L3 => &mut self.table_state.panel,
            1 => &mut self.map_panel,
            _ => &mut self.review_panel,
        }
    }
    pub(super) fn panel_open(&self) -> bool {
        self.panel_name().is_some()
            && match self.active_section() {
                0 => self.scan_options,
                1 if self.view == View::L3 => self.table_state.panel,
                1 => self.map_panel,
                _ => self.review_panel,
            }
    }
    pub(super) fn toggle_panel(&mut self) {
        if self.panel_name().is_some() {
            let flag = self.panel_flag();
            *flag = !*flag;
        }
    }
    fn narrow_split(&self, ctx: &egui::Context) -> bool {
        self.panel_open() && ctx.content_rect().width() < RAIL + 1020.
    }
    pub(super) fn rail_visible(&self, ctx: &egui::Context) -> bool {
        self.wide && !self.narrow_split(ctx)
    }
    pub(super) fn show_rail(&mut self, ctx: &egui::Context) {
        if self.narrow_split(ctx) {
            self.toggle_panel();
        }
        self.wide = true;
    }
    pub(super) fn toggle_rail(&mut self, ctx: &egui::Context) {
        if self.rail_visible(ctx) {
            self.wide = false;
        } else {
            self.show_rail(ctx);
        }
    }
    pub(super) fn window_bar(&mut self, ui: &mut Ui) {
        let p = self.p;
        let max = ui.input(|i| i.viewport().maximized.unwrap_or(false));
        ui.horizontal_centered(|ui| {
            ui.spacing_mut().item_spacing.x = 0.;
            let drag_region = |ui: &mut Ui, width: f32| {
                let (_, drag) = ui.allocate_exact_size(
                    vec2(width, BAR),
                    Sense::click_and_drag() - Sense::focusable_noninteractive(),
                );
                if drag.double_clicked() {
                    ui.ctx().send_viewport_cmd(Window::Maximized(!max));
                } else if drag.drag_started() {
                    ui.ctx().send_viewport_cmd(Window::StartDrag);
                }
            };
            ui.add_space(10.);
            let size = vec2(32., 30.);
            if self.settings || self.help {
                if tool(ui, p, Back, "Wróć do projektu  ·  Esc", size, true).clicked() {
                    self.settings = false;
                    self.help = false;
                }
                ui.add_space(8.);
                ui.label(Text::new("Nexora Scan").font(bold(15.)));
                drag_region(ui, (ui.available_width() - 138.).max(0.));
            } else {
                if tool(ui, p, Sidebar, "Projekty  ·  Ctrl+B", size, true).clicked() {
                    self.toggle_rail(ui.ctx());
                }
                self.history_buttons(ui);
                ui.add_space(4.);
                ui.allocate_ui(vec2(288., 32.), |ui| {
                    egui::MenuBar::new().ui(ui, |ui| {
                        ui.spacing_mut().item_spacing.x = 8.;
                        ui.spacing_mut().button_padding.x = 7.;
                        self.menus(ui);
                    })
                });
                let panel = self.panel_name();
                let width =
                    (ui.available_width() - 138. - if panel.is_some() { 42. } else { 0. }).max(0.);
                drag_region(ui, width);
                if let Some(name) = panel {
                    if tool(
                        ui,
                        p,
                        RightSidebar,
                        &format!("{name}  ·  Ctrl+Shift+B"),
                        size,
                        true,
                    )
                    .clicked()
                    {
                        self.toggle_panel();
                    }
                    ui.add_space(10.);
                }
            }
            for (icon, label, cmd) in [
                (Min, "Minimalizuj", Window::Minimized(true)),
                (
                    if max { Restore } else { Max },
                    if max { "Przywróć" } else { "Maksymalizuj" },
                    Window::Maximized(!max),
                ),
                (Close, "Zamknij", Window::Close),
            ] {
                if tool(ui, p, icon, label, vec2(46., BAR), true).clicked() {
                    ui.ctx().send_viewport_cmd(cmd);
                }
            }
        });
    }
    pub(super) fn rail_content(&mut self, ui: &mut Ui) {
        let p = self.p;
        let rect = ui.max_rect();
        let bottom = rect.bottom() - 50.;
        ui.painter().vline(
            rect.right() - 0.5,
            rect.y_range(),
            Stroke::new(1., p.border),
        );
        let c = pos2(rect.left() + 22., rect.top() + 21.);
        theme::paint_mark(
            ui.painter(),
            Rect::from_center_size(c, vec2(21., 21.)),
            p.accent2,
            p.rail,
        );
        ui.painter().text(
            c + vec2(19., 0.),
            egui::Align2::LEFT_CENTER,
            "Nexora Scan",
            bold(16.),
            p.text,
        );
        ui.scope_builder(
            egui::UiBuilder::new().max_rect(Rect::from_min_size(
                pos2(rect.right() - 76., rect.top() + 5.),
                vec2(32., 32.),
            )),
            |ui| {
                if tool(ui, p, Help, "Pomoc  ·  F1", vec2(32., 32.), true).clicked() {
                    self.section = settings::Section::Guide;
                    self.help = true;
                }
            },
        );
        ui.scope_builder(
            egui::UiBuilder::new().max_rect(Rect::from_min_size(
                pos2(rect.right() - 40., rect.top() + 5.),
                vec2(32., 32.),
            )),
            |ui| {
                if tool(
                    ui,
                    p,
                    Settings,
                    "Ustawienia  ·  Ctrl+,",
                    vec2(32., 32.),
                    true,
                )
                .clicked()
                {
                    self.settings = true;
                }
            },
        );
        let mut content = rect.shrink2(vec2(5., 0.));
        content.min.y += 42.;
        content.max.y = bottom;
        ui.scope_builder(egui::UiBuilder::new().max_rect(content), |ui| {
            ui.spacing_mut().item_spacing = vec2(6., 2.);
            ui.spacing_mut().button_padding = vec2(8., 4.);
            ui.add_space(4.);
            ui.horizontal(|ui| {
                ui.add_space(4.);
                let (r, response) =
                    ui.allocate_exact_size(vec2(ui.available_width() - 10., 32.), Sense::click());
                let focus = response.hovered() || response.has_focus();
                if ui.is_enabled() {
                    self.search_anchor = Some(r);
                }
                search::paint_field(ui, p, r, focus);
                ui.painter().text(
                    r.left_center() + vec2(32., 0.),
                    egui::Align2::LEFT_CENTER,
                    search::HINT,
                    FontId::proportional(theme::UI_TEXT),
                    p.text,
                );
                ui.painter().text(
                    r.right_center() - vec2(10., 0.),
                    egui::Align2::RIGHT_CENTER,
                    "Ctrl+F",
                    FontId::proportional(theme::UI_TEXT),
                    p.muted,
                );
                if response
                    .on_hover_cursor(egui::CursorIcon::PointingHand)
                    .clicked()
                {
                    self.open_search();
                }
            });
            ui.add_space(10.);
            let idle = !self.busy() && self.pending.is_none();
            let compact = ui.available_height() < 570.;
            for (icon, title, page) in [
                (Compose, "Nowy projekt", None),
                (Folder, "Projekty", Some(workspace::PROJECTS)),
                (Scan, "Skan", Some(0)),
                (Network, "Sieć", Some(1)),
                (Reviews, "Przeglądy", Some(2)),
                (More, "Więcej", None),
            ] {
                let active = page == Some(self.active_section());
                let enabled = page.is_some() || (icon == Compose && idle);
                let (r, response) = ui.allocate_exact_size(
                    vec2(ui.available_width(), if compact { 24. } else { 29. }),
                    if enabled {
                        Sense::click()
                    } else {
                        Sense::hover()
                    },
                );
                let focus = response.hovered() || response.has_focus();
                if active || focus {
                    ui.painter().rect_filled(
                        r,
                        6.,
                        if active {
                            p.accent.gamma_multiply(0.15)
                        } else {
                            p.raised
                        },
                    );
                }
                let color = if active {
                    p.accent2
                } else if enabled {
                    p.text
                } else {
                    p.muted
                };
                draw(ui, icon, r.left_center() + vec2(18., 0.), color);
                ui.painter().text(
                    r.left_center() + vec2(36., 0.),
                    egui::Align2::LEFT_CENTER,
                    crate::i18n::tr(title),
                    FontId::proportional(theme::UI_TEXT),
                    color,
                );
                if icon == More {
                    response.on_hover_text("Kolejne widoki będą dostępne w przyszłych wersjach.");
                    continue;
                }
                if enabled
                    && response
                        .on_hover_cursor(egui::CursorIcon::PointingHand)
                        .clicked()
                {
                    if let Some(page) = page {
                        self.jump(page)
                    } else {
                        self.action(|s| s.create(None))
                    }
                }
            }
            ui.add_space(10.);
            let mut lists = ui.available_rect_before_wrap();
            lists.min.x = rect.left();
            lists.max.x = rect.right();
            ui.scope_builder(egui::UiBuilder::new().max_rect(lists), |ui| {
                ui.set_clip_rect(lists.intersect(ui.clip_rect()));
                ui.spacing_mut().interact_size.y = 26.;
                self.library(ui);
                self.explorer(ui);
            });
        });
        ui.painter()
            .hline(rect.x_range(), bottom, Stroke::new(1., p.border));
        let actions = Rect::from_min_size(
            pos2(rect.left() + 12., bottom + 8.),
            vec2(rect.width() - 24., 34.),
        );
        ui.scope_builder(egui::UiBuilder::new().max_rect(actions), |ui| {
            let idle = !self.busy() && self.pending.is_none();
            ui.add_enabled_ui(idle, |ui| {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 8.;
                    let width = actions.width();
                    let (icon, title, hint) = (Folder, "Otwórz lub importuj…", "Ctrl+O");
                    let (r, response) = ui.allocate_exact_size(vec2(width, 34.), Sense::click());
                    let focus = response.hovered() || response.has_focus();
                    ui.painter().rect(
                        r,
                        7.,
                        if focus { p.raised } else { p.surface },
                        Stroke::new(1., if focus { p.accent2 } else { p.border }),
                        egui::StrokeKind::Inside,
                    );
                    let label =
                        ui.painter()
                            .layout_no_wrap(title.into(), bold(theme::UI_TEXT), p.text);
                    let start = r.center() - vec2((label.size().x + 24.) / 2., 0.);
                    draw(ui, icon, start + vec2(8., 0.), p.accent2);
                    ui.painter()
                        .galley(start + vec2(24., -label.size().y / 2.), label, p.text);
                    if response
                        .on_hover_cursor(egui::CursorIcon::PointingHand)
                        .on_hover_text(hint)
                        .clicked()
                    {
                        self.action(Self::open_dialog);
                    }
                });
            });
        });
    }
}

// Restore the resize targets normally supplied by the native frame.
pub(super) fn resize(ctx: &egui::Context) {
    use egui::{CursorIcon as Cursor, ResizeDirection::*};
    let Some(pos) = ctx.pointer_hover_pos() else {
        return;
    };
    if ctx.input(|i| i.viewport().maximized.unwrap_or(false)) {
        return;
    }
    let rect = ctx.content_rect();
    let side = |a: f32, b: f32| {
        if a < 4. {
            -1
        } else if b < 4. {
            1
        } else {
            0
        }
    };
    let (dir, cursor) = match (
        side(pos.x - rect.left(), rect.right() - pos.x),
        side(pos.y - rect.top(), rect.bottom() - pos.y),
    ) {
        (-1, -1) => (NorthWest, Cursor::ResizeNwSe),
        (1, 1) => (SouthEast, Cursor::ResizeNwSe),
        (-1, 1) => (SouthWest, Cursor::ResizeNeSw),
        (1, -1) => (NorthEast, Cursor::ResizeNeSw),
        (-1, 0) => (West, Cursor::ResizeHorizontal),
        (1, 0) => (East, Cursor::ResizeHorizontal),
        (0, -1) => (North, Cursor::ResizeVertical),
        (0, 1) => (South, Cursor::ResizeVertical),
        _ => return,
    };
    ctx.set_cursor_icon(cursor);
    if ctx.input(|i| i.pointer.primary_pressed()) {
        ctx.send_viewport_cmd(Window::BeginResize(dir));
    }
}
