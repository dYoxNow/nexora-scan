use super::*;
use chrome::Icon;

/// Shared chrome for the application's blocking forms. Native Windows pickers
/// and the anchored search panel keep their own layout.
pub(super) fn show(
    ctx: &egui::Context,
    p: Palette,
    id: egui::Id,
    icon: Icon,
    title: &str,
    width: f32,
    body: impl FnOnce(&mut Ui),
) -> bool {
    let area = egui::Modal::default_area(id).fade_in(true);
    let frame = Frame::popup(&ctx.style_of(if p.dark {
        egui::Theme::Dark
    } else {
        egui::Theme::Light
    }))
    .fill(p.surface)
    .stroke(Stroke::new(1., p.border))
    .corner_radius(17)
    .inner_margin(Margin::symmetric(22, 18));
    let mut close = false;
    let modal = egui::Modal::new(id)
        .area(area)
        .frame(frame)
        .backdrop_color(C::from_black_alpha(if p.dark { 145 } else { 78 }))
        .show(ctx, |ui| {
            ui.set_width(width.min(ctx.content_rect().width() - 72.));
            ui.spacing_mut().item_spacing = vec2(10., 7.);
            ui.spacing_mut().combo_width = 180.;
            ui.spacing_mut().button_padding = vec2(12., 6.);
            ui.visuals_mut().extreme_bg_color = p.bg;
            ui.horizontal(|ui| {
                let (r, _) = ui.allocate_exact_size(vec2(34., 34.), egui::Sense::hover());
                let danger = icon == Icon::Trash;
                let tone = if danger { p.bad } else { p.accent2 };
                ui.painter().rect_filled(
                    r,
                    10.,
                    if danger {
                        tone.gamma_multiply(0.13)
                    } else {
                        p.raised
                    },
                );
                chrome::draw(ui, icon, r.center(), tone);
                let w = ui.available_width() - 40.;
                ui.allocate_ui_with_layout(
                    vec2(w, 34.),
                    Flow::left_to_right(Align::Center),
                    |ui| {
                        ui.set_width(w);
                        ui.add(
                            egui::Label::new(Text::new(title).font(bold(18.)).color(p.text)).wrap(),
                        );
                    },
                );
                close = chrome::tool(ui, p, Icon::Close, "Zamknij  ·  Esc", vec2(30., 30.), true)
                    .clicked();
            });
            ui.add_space(2.);
            ui.separator();
            ui.add_space(3.);
            body(ui);
        });
    close || modal.should_close()
}

pub(super) fn label(ui: &mut Ui, p: Palette, text: &str) {
    ui.label(Text::new(text).font(bold(theme::UI_TEXT)).color(p.text));
}
pub(super) fn note(ui: &mut Ui, p: Palette, msg: &str) {
    ui.add(egui::Label::new(Text::new(msg).color(p.muted)).wrap());
}
pub(super) fn error(ui: &mut Ui, p: Palette, msg: &str) {
    if msg.is_empty() {
        return;
    }
    Frame::new()
        .fill(p.bad.gamma_multiply(0.09))
        .inner_margin(Margin::symmetric(10, 7))
        .corner_radius(7)
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.add(egui::Label::new(Text::new(msg).color(p.bad)).wrap());
        });
}
pub(super) fn input<'a>(value: &'a mut String, hint: &'a str) -> egui::TextEdit<'a> {
    egui::TextEdit::singleline(value)
        .margin(Margin::symmetric(10, 0))
        .align(egui::Align2::LEFT_CENTER)
        .desired_width(f32::INFINITY)
        .min_size(vec2(0., 36.))
        .hint_text(hint)
}
pub(super) fn focus_name(ui: &Ui, r: &egui::Response, name: &str) {
    r.request_focus();
    if let Some(mut state) = egui::text_edit::TextEditState::load(ui.ctx(), r.id) {
        use egui::text::{CCursor, CCursorRange};
        state.cursor.set_char_range(Some(CCursorRange::two(
            CCursor::new(0),
            CCursor::new(name.chars().count()),
        )));
        state.store(ui.ctx(), r.id);
    }
}
pub(super) fn footer(
    ui: &mut Ui,
    p: Palette,
    action: &str,
    enabled: bool,
    danger: bool,
) -> (bool, bool) {
    ui.add_space(5.);
    ui.separator();
    ui.add_space(3.);
    ui.horizontal(|ui| {
        ui.with_layout(Flow::right_to_left(Align::Center), |ui| {
            let button = if danger {
                Button::new(Text::new(action).font(bold(theme::UI_TEXT)).color(C::WHITE))
                    .fill(C::from_rgb(174, 49, 62))
                    .corner_radius(8)
                    .min_size(vec2(96., 34.))
            } else {
                primary(&p, action)
            };
            let ok = !action.is_empty() && ui.add_enabled(enabled, button).clicked();
            let cancel = ui.add(ghost(&p, "Anuluj")).clicked();
            (cancel, ok)
        })
        .inner
    })
    .inner
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn small_window_forms_and_escape() -> Result<()> {
        let d = tempfile::tempdir()?;
        let mut a = App::default();
        a.workspace.root = Some(d.path().to_owned());
        a.workspace.init();
        a.cards_loaded = true;
        let ctx = egui::Context::default();
        a.set_mode(&ctx, Mode::Dark);
        let screen = egui::Rect::from_min_size(egui::Pos2::ZERO, vec2(1040., 640.));
        let frame = |a: &mut App, esc: bool| {
            let mut out = ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(screen),
                    events: if esc {
                        vec![egui::Event::Key {
                            key: Key::Escape,
                            physical_key: None,
                            pressed: true,
                            repeat: false,
                            modifiers: Default::default(),
                        }]
                    } else {
                        vec![]
                    },
                    ..Default::default()
                },
                |ui| a.shell(ui),
            );
            out.textures_delta.clear();
            out.shapes
        };
        for (i, (heading, action)) in [
            ("Nowy projekt", "Utwórz projekt"),
            ("Odblokuj projekt", "Odblokuj"),
            ("Zapisz profil jako", "Zapisz profil"),
            ("Segmenty projektu", "Gotowe"),
            ("Zgoda na badanie sieci", "Anuluj"),
            ("Zmień hasło projektu", "Zmień hasło"),
        ]
        .into_iter()
        .enumerate()
        {
            match i {
                0 => a.create(None)?,
                1 => a.prompt(d.path().join("Próba.nexora"), password::Intent::Open)?,
                2 => a.profiles.dialog = Some(profiles::Dialog::SaveAs("Nazwa".into())),
                3 => a.segment.editor = true,
                4 => a.segment.consent_dialog = true,
                _ => a.prompt(d.path().join("Próba.nexora"), password::Intent::Change)?,
            }
            for _ in 0..3 {
                frame(&mut a, false);
            }
            let shapes = frame(&mut a, false);
            for text in [heading, action] {
                assert!(shapes.iter().any(|s|matches!(&s.shape,egui::Shape::Text(t) if t.galley.text()==text && screen.contains_rect(t.visual_bounding_rect()) && s.clip_rect.contains(t.visual_bounding_rect().center()))),"Brak widocznego tekstu {text}");
            }
            frame(&mut a, true);
            assert!(
                a.transfer.is_none()
                    && a.password.is_none()
                    && a.profiles.dialog.is_none()
                    && !a.segment.editor
                    && !a.segment.consent_dialog,
                "{heading}"
            );
            frame(&mut a, false);
        }
        assert_eq!(std::fs::read_dir(d.path())?.count(), 0);
        Ok(())
    }
}
