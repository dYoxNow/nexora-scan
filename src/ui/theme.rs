use crate::reports;
use eframe::egui::{
    self, Button, Color32 as C, CornerRadius, FontFamily, FontId, Frame, Margin, Response,
    RichText, Sense, Stroke, TextStyle, Ui, pos2, vec2,
};
use std::sync::Arc;

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Mode {
    #[default]
    Dark,
    Light,
    Contrast,
}

#[derive(Clone, Copy)]
pub struct Palette {
    pub bg: C,
    pub rail: C,
    pub surface: C,
    pub card: C,
    pub raised: C,
    pub border: C,
    pub text: C,
    pub muted: C,
    pub accent: C,
    pub accent_text: C,
    pub accent2: C,
    pub good: C,
    pub warn: C,
    pub bad: C,
    pub dark: bool,
}

pub const UI_TEXT: f32 = 13.;

pub const DARK: Palette = Palette {
    bg: C::from_gray(24),
    rail: C::from_gray(31),
    surface: C::from_gray(35),
    card: C::from_gray(39),
    raised: C::from_gray(57),
    border: C::from_gray(58),
    text: C::from_rgb(211, 213, 216),
    muted: C::from_rgb(164, 168, 174),
    accent: C::from_rgb(220, 223, 226),
    accent_text: C::from_gray(25),
    accent2: C::from_rgb(223, 226, 230),
    good: C::from_rgb(72, 214, 140),
    warn: C::from_rgb(255, 186, 76),
    bad: C::from_rgb(255, 112, 132),
    dark: true,
};

pub const LIGHT: Palette = Palette {
    bg: C::from_gray(249),
    rail: C::from_gray(239),
    surface: C::WHITE,
    card: C::from_gray(244),
    raised: C::from_gray(229),
    border: C::from_gray(211),
    text: C::from_rgb(61, 65, 72),
    muted: C::from_rgb(95, 100, 108),
    accent: C::from_rgb(52, 57, 64),
    accent_text: C::from_gray(245),
    accent2: C::from_rgb(46, 51, 58),
    good: C::from_rgb(9, 115, 74),
    warn: C::from_rgb(170, 92, 0),
    bad: C::from_rgb(190, 30, 70),
    dark: false,
};

pub const CONTRAST: Palette = Palette {
    bg: C::BLACK,
    rail: C::BLACK,
    surface: C::BLACK,
    card: C::from_gray(12),
    raised: C::from_gray(36),
    border: C::WHITE,
    text: C::WHITE,
    muted: C::from_gray(210),
    accent: C::from_rgb(255, 221, 0),
    accent_text: C::BLACK,
    accent2: C::from_rgb(0, 230, 255),
    good: C::from_rgb(0, 255, 140),
    warn: C::from_rgb(255, 200, 0),
    bad: C::from_rgb(255, 110, 110),
    dark: true,
};

impl Mode {
    pub fn palette(self) -> Palette {
        match self {
            Self::Dark => DARK,
            Self::Light => LIGHT,
            Self::Contrast => CONTRAST,
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Self::Dark => "Ciemny",
            Self::Light => "Jasny",
            Self::Contrast => "Wysoki kontrast",
        }
    }
}

impl Palette {}

pub fn bold(size: f32) -> FontId {
    FontId::new(size, FontFamily::Name("Bold".into()))
}

// Keep the normal field frame while editing, including numeric edits and passwords.
struct InputStyle;
impl egui::theme::StyleProvider<egui::widget_style::TextEditStyle> for InputStyle {
    fn style(
        &mut self,
        args: &egui::widget_style::StyleArgs<'_>,
    ) -> egui::widget_style::TextEditStyle {
        egui::theme::DefaultStyle.style(&egui::widget_style::StyleArgs {
            state: egui::widget_style::WidgetState::Inactive,
            ..*args
        })
    }
}

pub fn configure(ctx: &egui::Context, mode: Mode) {
    ctx.replace_widget_theme::<egui::widget_style::TextEditStyle>(InputStyle);
    let mut defs = egui::FontDefinitions::empty();
    for (name, data) in [
        ("Lato", reports::REGULAR),
        ("Bold", reports::BOLD),
        (
            "Mono",
            include_bytes!("../../assets/jetbrainsmono-regular.ttf").as_slice(),
        ),
        ("Unicode", reports::fallback_ttf()),
    ] {
        defs.font_data
            .insert(name.into(), Arc::new(egui::FontData::from_static(data)));
    }
    for (family, name) in [
        (FontFamily::Proportional, "Lato"),
        (FontFamily::Monospace, "Mono"),
        (FontFamily::Name("Bold".into()), "Bold"),
    ] {
        defs.families
            .insert(family, vec![name.into(), "Unicode".into()]);
    }
    ctx.set_fonts(defs);
    let p = mode.palette();
    ctx.set_theme(if p.dark {
        egui::ThemePreference::Dark
    } else {
        egui::ThemePreference::Light
    });
    for side in [egui::Theme::Light, egui::Theme::Dark] {
        ctx.style_mut_of(side, |s| {
            s.text_styles = [
                (TextStyle::Small, FontId::proportional(UI_TEXT)),
                (TextStyle::Body, FontId::proportional(UI_TEXT)),
                (TextStyle::Monospace, FontId::monospace(UI_TEXT)),
                (TextStyle::Button, bold(UI_TEXT)),
                (TextStyle::Heading, bold(24.)),
            ]
            .into();
            s.spacing.item_spacing = vec2(10., 8.);
            s.spacing.button_padding = vec2(11., 6.);
            s.spacing.interact_size = vec2(34., 32.);
            s.spacing.combo_width = 260.;
            s.spacing.scroll.bar_width = 0.;
            s.spacing.scroll.floating_width = 0.;
            let mut v = if p.dark {
                egui::Visuals::dark()
            } else {
                egui::Visuals::light()
            };
            v.text_cursor.blink = true;
            v.text_cursor.stroke = Stroke::new(1.5, p.text);
            v.panel_fill = p.bg;
            v.window_fill = p.surface;
            v.window_stroke = Stroke::new(1., p.border);
            v.window_corner_radius = CornerRadius::same(14);
            v.menu_corner_radius = CornerRadius::same(10);
            v.extreme_bg_color = if mode == Mode::Dark {
                C::from_gray(29)
            } else {
                p.raised
            };
            v.faint_bg_color = p.card;
            v.override_text_color = Some(p.text);
            v.hyperlink_color = p.accent;
            v.selection.bg_fill = if mode == Mode::Dark {
                C::from_gray(72)
            } else {
                p.accent.gamma_multiply(0.25)
            };
            v.selection.stroke = Stroke::new(1., p.accent);
            for (w, fill, stroke) in [
                (&mut v.widgets.noninteractive, p.card, p.border),
                (&mut v.widgets.inactive, p.surface, p.border),
                (&mut v.widgets.hovered, p.raised, p.accent),
                (&mut v.widgets.active, p.raised, p.accent),
                (&mut v.widgets.open, p.raised, p.accent),
            ] {
                w.bg_fill = fill;
                w.weak_bg_fill = fill;
                w.bg_stroke = Stroke::new(1., stroke);
                w.corner_radius = CornerRadius::same(7);
                w.fg_stroke = Stroke::new(1.2, p.text);
            }
            v.widgets.noninteractive.bg_stroke = Stroke::new(1., p.border);
            v.widgets.noninteractive.fg_stroke = Stroke::new(1., p.muted);
            s.visuals = v;
        });
    }
}

pub const BUTTON_H: f32 = 34.;

/// Wysokość jednowierszowego pola tekstowego. egui 0.38 wyrównuje podpowiedź (hint)
/// do środka tylko wtedy, gdy pole ma jawny `min_size`; bez niego podpowiedź
/// przykleja się do górnej krawędzi pola o wysokości `interact_size`.
pub const FIELD_H: f32 = 32.;

pub fn card(p: &Palette) -> Frame {
    Frame::new()
        .fill(p.card)
        .stroke(Stroke::new(1., p.border))
        .corner_radius(14)
        .inner_margin(Margin::same(18))
}

/// A selectable one-line value that cannot resize its table column.
pub fn data_cell(ui: &mut Ui, area: egui::Rect, text: &str, font: FontId, color: C) {
    if !area.is_positive() || !ui.is_rect_visible(area) || text.is_empty() {
        return;
    }
    let mut child = ui.new_child(
        egui::UiBuilder::new()
            .max_rect(area)
            .layout(egui::Layout::left_to_right(egui::Align::Center)),
    );
    child.shrink_clip_rect(area);
    let response = child.add(
        egui::Label::new(RichText::new(text).font(font).color(color))
            .extend()
            .sense(Sense::hover())
            .selectable(true),
    );
    let clipped = response.rect.width() > area.width();
    response.context_menu(|ui| {
        if ui.button("Kopiuj wartość").clicked() {
            ui.ctx().copy_text(text.to_owned());
            ui.close();
        }
    });
    if clipped {
        response.on_hover_text(text);
    }
}

pub fn heading(p: &Palette, ui: &mut Ui, text: &str) -> Response {
    let text = crate::i18n::tr(text);
    ui.add(egui::Label::new(RichText::new(text).font(bold(16.)).color(p.text)).truncate())
}

pub fn primary<'a>(p: &Palette, label: &'a str) -> Button<'a> {
    let label = crate::i18n::tr(label);
    Button::new(
        RichText::new(label)
            .color(p.accent_text)
            .font(bold(UI_TEXT)),
    )
    .fill(p.accent)
    .stroke(Stroke::NONE)
    .corner_radius(7)
    .min_size(vec2(96., BUTTON_H))
}

pub fn ghost<'a>(p: &Palette, label: &'a str) -> Button<'a> {
    let label = crate::i18n::tr(label);
    Button::new(RichText::new(label).color(p.text).size(UI_TEXT))
        .fill(C::TRANSPARENT)
        .stroke(Stroke::new(1.2, p.border))
        .corner_radius(7)
        .min_size(vec2(0., BUTTON_H))
}

pub fn caption(p: &Palette, ui: &mut Ui, text: &str) {
    ui.label(
        RichText::new(crate::i18n::tr(text).to_uppercase())
            .font(bold(UI_TEXT))
            .color(p.muted),
    );
}

pub fn pill(ui: &mut Ui, text: &str, fg: C, bg: C) -> Response {
    let text = crate::i18n::tr(text);
    let font = bold(UI_TEXT);
    let galley = ui.painter().layout_no_wrap(text.into(), font, fg);
    let size = vec2(galley.size().x + 20., 24.);
    let (rect, response) = ui.allocate_exact_size(size, Sense::hover());
    ui.painter().rect_filled(rect, size.y / 2., bg);
    ui.painter()
        .galley(rect.center() - galley.size() / 2., galley, fg);
    response
}

pub fn toggle(p: &Palette, ui: &mut Ui, on: &mut bool) -> Response {
    let size = vec2(38., 22.);
    let (rect, mut response) = ui.allocate_exact_size(size, Sense::click());
    let enabled = ui.is_enabled();
    if response.clicked() && enabled {
        *on = !*on;
        response.mark_changed();
    }
    let t = ui.ctx().animate_bool_responsive(response.id, *on);
    let track = if *on { p.accent } else { p.raised };
    let track = if enabled {
        track
    } else {
        track.gamma_multiply(0.5)
    };
    ui.painter().rect(
        rect,
        11.,
        track,
        Stroke::new(1., if *on { p.accent } else { p.border }),
        egui::StrokeKind::Inside,
    );
    let x = egui::lerp(rect.left() + 11.0..=rect.right() - 11., t);
    ui.painter().circle_filled(
        pos2(x, rect.center().y),
        8.,
        if !enabled {
            p.muted
        } else if *on {
            p.accent_text
        } else {
            C::WHITE
        },
    );
    if enabled {
        response.on_hover_cursor(egui::CursorIcon::PointingHand)
    } else {
        response
    }
}

pub fn switch_row(p: &Palette, ui: &mut Ui, on: &mut bool, label: &str) -> Response {
    ui.horizontal(|ui| {
        let r = toggle(p, ui, on);
        let text = ui.add(
            egui::Label::new(RichText::new(crate::i18n::tr(label)).color(p.text))
                .wrap()
                .sense(Sense::click()),
        );
        if text.clicked() && ui.is_enabled() {
            *on = !*on;
        }
        r | text
    })
    .inner
}

pub fn segmented<T: PartialEq + Copy>(
    p: &Palette,
    ui: &mut Ui,
    value: &mut T,
    options: &[(T, &str)],
    width: f32,
) -> bool {
    let h = 34.;
    let (rect, base) = ui.allocate_exact_size(vec2(width, h), Sense::hover());
    ui.painter().rect(
        rect,
        8.,
        p.surface,
        Stroke::new(1., p.border),
        egui::StrokeKind::Inside,
    );
    let w = (width - 6.) / options.len() as f32;
    let mut changed = false;
    for (i, (v, label)) in options.iter().enumerate() {
        let cell = egui::Rect::from_min_size(
            pos2(rect.left() + 3. + w * i as f32, rect.top() + 3.),
            vec2(w, h - 6.),
        );
        let response = ui
            .interact(cell, base.id.with(("seg", i)), Sense::click())
            .on_hover_cursor(egui::CursorIcon::PointingHand);
        let on = *value == *v;
        if on {
            ui.painter().rect_filled(
                cell,
                6.,
                if p.dark && p.bg != C::BLACK {
                    p.raised
                } else {
                    p.accent
                },
            );
        } else if response.hovered() {
            ui.painter().rect_filled(cell, 6., p.card);
        }
        let font = if on {
            bold(UI_TEXT)
        } else {
            FontId::proportional(UI_TEXT)
        };
        let color = if on && p.dark && p.bg != C::BLACK {
            p.text
        } else if on {
            p.accent_text
        } else {
            p.muted
        };
        let galley = ui
            .painter()
            .layout_no_wrap(crate::i18n::tr(label).to_owned(), font, color);
        let clip = ui.painter().with_clip_rect(cell.shrink(2.));
        clip.galley(cell.center() - galley.size() / 2., galley, color);
        if response.clicked() && !on && ui.is_enabled() {
            *value = *v;
            changed = true;
        }
    }
    changed
}

pub fn stat(p: &Palette, ui: &mut Ui, value: &str, label: &str, color: C, width: f32) {
    Frame::new()
        .fill(p.raised)
        .corner_radius(12)
        .inner_margin(Margin::symmetric(14, 10))
        .show(ui, |ui| {
            ui.set_width(width - 28.);
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 2.;
                ui.label(RichText::new(value).font(bold(22.)).color(color));
                ui.add(
                    egui::Label::new(
                        RichText::new(crate::i18n::tr(label))
                            .size(UI_TEXT)
                            .color(p.muted),
                    )
                    .truncate(),
                );
            });
        });
}

pub fn search_icon(painter: &egui::Painter, c: egui::Pos2, size: f32, color: C) {
    let r = size / 2.;
    let line = Stroke::new(1.8, color);
    let o = c + vec2(-r * 0.15, -r * 0.15);
    painter.circle_stroke(o, r * 0.58, line);
    painter.line_segment(
        [o + vec2(r * 0.42, r * 0.42), c + vec2(r * 0.85, r * 0.85)],
        line,
    );
}

/// Znak Nexora Scan (jak ikona .exe): biały sześciokąt z plusem na czarnym kwadracie.
pub fn paint_mark(painter: &egui::Painter, rect: egui::Rect, face: C, cut: C) {
    // W interfejsie bez czarnego kafelka ikony: sam sześciokąt w kolorze tekstu z plusem
    // wyciętym w kolorze tła. Wektorowo, więc ostry przy każdym skalowaniu.
    let c = rect.center();
    let r = rect.width().min(rect.height()) / 2.;
    let h = r * 3f32.sqrt() / 2.;
    // Lekko zaokrąglone narożniki: wierzchołki skrócone o 6% promienia.
    let corners = [
        vec2(-r, 0.),
        vec2(-r / 2., -h),
        vec2(r / 2., -h),
        vec2(r, 0.),
        vec2(r / 2., h),
        vec2(-r / 2., h),
    ];
    let mut points = Vec::with_capacity(12);
    for i in 0..6 {
        let (a, prev, next) = (corners[i], corners[(i + 5) % 6], corners[(i + 1) % 6]);
        points.push(c + a + (prev - a) * 0.06);
        points.push(c + a + (next - a) * 0.06);
    }
    painter.add(egui::Shape::convex_polygon(points, face, Stroke::NONE));
    for axis in [vec2(1., 0.), vec2(0., 1.)] {
        for sign in [-1., 1.] {
            let v = axis * sign * r;
            painter.line_segment([c + v * 0.21, c + v * 0.58], Stroke::new(r * 0.23, cut));
        }
    }
}

/// Kursor „rączki” nad każdym aktywnym, klikalnym elementem (przyciski,
/// pola wyboru, listy, nagłówki), o ile widżet nie ustawił własnego kursora.
pub fn pointer_on_clickable(ctx: &egui::Context) {
    if ctx.output(|o| o.cursor_icon) != egui::CursorIcon::Default {
        return;
    }
    let hovered = ctx.interaction_snapshot(|i| i.hovered.clone());
    let clickable = ctx.viewport(|v| {
        hovered.iter().any(|id| {
            v.this_pass
                .widgets
                .get(*id)
                .is_some_and(|w| w.enabled && w.sense.senses_click())
        })
    });
    if clickable {
        ctx.set_cursor_icon(egui::CursorIcon::PointingHand);
    }
}

#[cfg(test)]
mod cursor_tests {
    use super::*;

    fn cursor_over(widget: impl Fn(&mut Ui) -> Response) -> egui::CursorIcon {
        let ctx = egui::Context::default();
        let mut at = egui::Rect::NOTHING;
        let mut icon = egui::CursorIcon::Default;
        for frame in 0..4 {
            let mut input = egui::RawInput::default();
            if frame > 0 {
                input.events.push(egui::Event::PointerMoved(at.center()));
            }
            let mut out = ctx.run_ui(input, |ui| {
                at = widget(ui).rect;
                pointer_on_clickable(ui.ctx());
            });
            out.textures_delta.clear();
            icon = out.platform_output.cursor_icon;
        }
        icon
    }

    #[test]
    fn clickable_widgets_show_a_pointing_hand() {
        let p = DARK;
        assert_eq!(
            cursor_over(|ui| ui.add(ghost(&p, "Pełny skan TCP"))),
            egui::CursorIcon::PointingHand
        );
        assert_eq!(
            cursor_over(|ui| ui.checkbox(&mut true, "Nowy")),
            egui::CursorIcon::PointingHand
        );
        assert_eq!(
            cursor_over(|ui| ui.add_enabled(false, ghost(&p, "Wyłączony"))),
            egui::CursorIcon::Default
        );
        assert_ne!(
            cursor_over(|ui| ui.label("Tekst")),
            egui::CursorIcon::PointingHand
        );
    }
}
