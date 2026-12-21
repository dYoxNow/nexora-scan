use super::*;
use chrome::Icon;
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub(super) enum Section {
    #[default]
    General,
    Look,
    Alerts,
    Reports,
    Passwords,
    Copies,
    Guide,
    Shortcuts,
    About,
}
use Section::*;
const ITEMS: &[(Section, Icon, &str, &str)] = &[
    (General, Icon::Settings, "Ogólne", "Aplikacja"),
    (Look, Icon::Display, "Wygląd", ""),
    (Alerts, Icon::Bell, "Powiadomienia", ""),
    (Reports, Icon::Reviews, "Raporty", ""),
    (
        Passwords,
        Icon::Lock,
        "Hasła i PIN",
        "Dane i bezpieczeństwo",
    ),
    (Copies, Icon::Backup, "Kopie zapasowe", ""),
    (Guide, Icon::Help, "Pomoc", "Wsparcie"),
    (Shortcuts, Icon::Keys, "Skróty klawiszowe", ""),
    (About, Icon::Project, "O programie", ""),
];
impl Section {
    pub fn for_label(label: &str) -> Self {
        match label {
            "Wykonawca raportów" | "Logo firmy w raporcie" => Reports,
            _ => ITEMS.iter().find(|i| i.2 == label).map_or(General, |i| i.0),
        }
    }
    fn support(self) -> bool {
        matches!(self, Guide | Shortcuts | About)
    }
}
pub(super) fn row(
    ui: &mut Ui,
    p: Palette,
    title: &str,
    detail: &str,
    width: f32,
    control: impl FnOnce(&mut Ui),
) {
    ui.add_space(10.);
    ui.horizontal(|ui| {
        let w = ui.available_width() - width - ui.spacing().item_spacing.x;
        ui.allocate_ui_with_layout(vec2(w.max(110.), 32.), Flow::top_down(Align::Min), |ui| {
            ui.set_width(w.max(110.));
            ui.spacing_mut().item_spacing.y = 4.;
            ui.label(Text::new(title).font(bold(theme::UI_TEXT)));
            if !detail.is_empty() {
                ui.label(Text::new(detail).size(theme::UI_TEXT).color(p.muted));
            }
        });
        ui.with_layout(Flow::right_to_left(Align::Center), control);
    });
    ui.add_space(10.);
    ui.separator();
}
impl App {
    pub(super) fn settings_page(&mut self, root: &mut Ui) {
        let p = self.p;
        if self.help != self.section.support() {
            self.section = if self.help { Guide } else { General };
        }
        let ctx = root.ctx().clone();
        Panel::top("preferences-bar")
            .exact_size(40.)
            .frame(Frame::new().fill(p.bg))
            .show_separator_line(false)
            .show(root, |ui| self.window_bar(ui));
        Panel::left("preferences-sidebar")
            .exact_size(if root.available_width() < 860. {
                208.
            } else {
                246.
            })
            .resizable(false)
            .show_separator_line(false)
            .frame(
                Frame::new()
                    .fill(p.rail)
                    .inner_margin(Margin::symmetric(10, 8)),
            )
            .show(root, |ui| {
                egui::ScrollArea::vertical().show(ui, |ui| {
                    ui.spacing_mut().item_spacing.y = 3.;
                    for &(tab, icon, name, group) in ITEMS {
                        if !group.is_empty() {
                            ui.add_space(12.);
                            ui.horizontal(|ui| {
                                ui.add_space(6.);
                                ui.label(
                                    Text::new(group).font(bold(theme::UI_TEXT)).color(p.muted),
                                );
                            });
                            ui.add_space(4.);
                        }
                        let (rect, r) = ui.allocate_exact_size(
                            vec2(ui.available_width(), 34.),
                            egui::Sense::click(),
                        );
                        let active = tab == self.section;
                        let alpha = ctx
                            .animate_bool_responsive(r.id, active || r.hovered() || r.has_focus());
                        ui.painter().rect_filled(
                            rect,
                            8.,
                            p.raised
                                .gamma_multiply(alpha * if active { 1. } else { 0.6 }),
                        );
                        chrome::draw(
                            ui,
                            icon,
                            rect.left_center() + vec2(18., 0.),
                            if active { p.accent2 } else { p.text },
                        );
                        ui.painter().text(
                            rect.left_center() + vec2(36., 0.),
                            egui::Align2::LEFT_CENTER,
                            name,
                            if active {
                                bold(theme::UI_TEXT)
                            } else {
                                FontId::proportional(theme::UI_TEXT)
                            },
                            p.text,
                        );
                        if r.on_hover_cursor(egui::CursorIcon::PointingHand).clicked() {
                            self.section = tab;
                            self.help = tab.support();
                            self.settings = !self.help;
                        }
                    }
                });
            });
        self.security.manager = self.section == Passwords;
        CentralPanel::default()
            .frame(Frame::new().fill(p.bg))
            .show(root, |ui| {
                let id = egui::Id::unique("prefs-slide");
                let prior = ctx.data_mut(|d| d.get_temp::<Section>(id));
                if prior != Some(self.section) {
                    ctx.data_mut(|d| d.insert_temp(id, self.section));
                    ctx.animate_value_with_time(id, 0., 0.);
                }
                let t = ctx.animate_value_with_time(id, 1., 0.14);
                let gap = ((ui.available_width() - 790.) / 2.).max(22.);
                let mut rect = ui.max_rect().shrink2(vec2(gap, 0.));
                rect.min.y += 18. + (1. - t) * 9.;
                ui.scope_builder(egui::UiBuilder::new().max_rect(rect), |ui| {
                    egui::ScrollArea::vertical()
                        .id_salt(("preferences", self.section))
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                            self.settings_body(ui);
                        });
                });
            });
    }
    fn settings_body(&mut self, ui: &mut Ui) {
        let p = self.p;
        let ctx = ui.ctx().clone();
        ui.set_width(ui.available_width());
        ui.spacing_mut().item_spacing.y = 6.;
        let name = ITEMS.iter().find(|i| i.0 == self.section).unwrap().2;
        ui.label(Text::new(name).font(bold(23.)));
        ui.add_space(8.);
        ui.separator();
        match self.section {
            General => {
                row(
                    ui,
                    p,
                    "Język interfejsu",
                    "Wybierz język menu i poleceń.",
                    196.,
                    |ui| {
                        let mut lang = crate::i18n::current();
                        ui.allocate_ui_with_layout(
                            vec2(190., 32.),
                            Flow::left_to_right(Align::Center),
                            |ui| {
                                if theme::segmented(
                                    &p,
                                    ui,
                                    &mut lang,
                                    &[
                                        (crate::i18n::Lang::Pl, "Polski"),
                                        (crate::i18n::Lang::En, "English"),
                                    ],
                                    190.,
                                ) {
                                    crate::i18n::set(lang);
                                }
                            },
                        );
                    },
                );
                let folder = self
                    .workspace
                    .root
                    .as_ref()
                    .map(|x| x.display().to_string())
                    .unwrap_or_else(|| "Nie wybrano folderu.".into());
                row(ui, p, "Folder projektów", &folder, 140., |ui| {
                    if ui.add(ghost(&p, "Zmień folder…")).clicked() {
                        self.choose_root();
                    }
                });
                let mut wizard = !self.wizard.off;
                row(
                    ui,
                    p,
                    "Kreator skanu",
                    "Pokazuj wskazówki przy konfiguracji skanu.",
                    56.,
                    |ui| {
                        theme::toggle(&p, ui, &mut wizard);
                    },
                );
                self.wizard.off = !wizard;
            }
            Look => {
                ui.add_space(12.);
                ui.label(Text::new("Motyw aplikacji").font(bold(15.)));
                ui.label(
                    Text::new("Zmiana obejmuje wszystkie widoki i okna aplikacji.").color(p.muted),
                );
                ui.add_space(12.);
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 12.;
                    let width = (ui.available_width() - 24.) / 3.;
                    for mode in [Mode::Dark, Mode::Light, Mode::Contrast] {
                        let q = mode.palette();
                        let (tile, r) =
                            ui.allocate_exact_size(vec2(width, 116.), egui::Sense::click());
                        let preview = egui::Rect::from_min_size(tile.min, vec2(width, 84.));
                        let paint = ui.painter();
                        paint.rect_filled(preview, 9., q.bg);
                        let mut rail = preview.shrink(5.);
                        rail.max.x = rail.left() + width * 0.27;
                        paint.rect_filled(rail, 5., q.rail);
                        for i in 0..3 {
                            let y = rail.top() + 13. + i as f32 * 17.;
                            paint.circle_filled(
                                egui::pos2(rail.left() + 10., y),
                                3.,
                                if i == 0 { q.accent2 } else { q.muted },
                            );
                            paint.hline(
                                rail.left() + 18. ..=rail.right() - 6.,
                                y,
                                Stroke::new(2., q.muted),
                            );
                            paint.hline(
                                rail.right() + 14. ..=preview.right() - 16.,
                                y,
                                Stroke::new(2., if i == 0 { q.text } else { q.border }),
                            );
                        }
                        paint.rect_filled(
                            egui::Rect::from_min_size(
                                egui::pos2(rail.right() + 14., rail.bottom() - 18.),
                                vec2(width * 0.27, 12.),
                            ),
                            4.,
                            q.accent,
                        );
                        let selected = self.mode == mode;
                        paint.rect_stroke(
                            preview,
                            9.,
                            Stroke::new(
                                if selected { 2. } else { 1. },
                                if selected {
                                    p.accent2
                                } else if r.hovered() || r.has_focus() {
                                    p.text
                                } else {
                                    p.border
                                },
                            ),
                            egui::StrokeKind::Inside,
                        );
                        paint.text(
                            tile.center_bottom() - vec2(0., 6.),
                            egui::Align2::CENTER_BOTTOM,
                            mode.label(),
                            bold(theme::UI_TEXT),
                            if selected { p.accent2 } else { p.text },
                        );
                        if r.on_hover_cursor(egui::CursorIcon::PointingHand).clicked() {
                            self.set_mode(&ctx, mode);
                        }
                    }
                });
                ui.add_space(15.);
                ui.separator();
                row(
                    ui,
                    p,
                    "Pasek projektów",
                    "Pokaż foldery i ostatnie projekty po lewej stronie.   Ctrl+B",
                    56.,
                    |ui| {
                        theme::toggle(&p, ui, &mut self.wide);
                    },
                );
            }
            Alerts => {
                let mut notify = !self.audit.notify_off;
                row(
                    ui,
                    p,
                    "Zakończenie skanu",
                    "Gdy Nexora działa w tle, przycisk na pasku zadań zamiga po zakończeniu skanu.",
                    54.,
                    |ui| {
                        theme::toggle(&p, ui, &mut notify);
                    },
                );
                self.audit.notify_off = !notify;
            }
            Reports => {
                ui.add_space(14.);
                ui.label(Text::new("Wykonawca raportów").font(bold(theme::UI_TEXT)));
                ui.add(
                    egui::TextEdit::singleline(&mut self.operator)
                        .char_limit(180)
                        .desired_width(410.)
                        .min_size(vec2(0., 32.))
                        .hint_text("Imię i nazwisko lub firma"),
                );
                ui.add_space(12.);
                ui.separator();
                let logo = state::logo_path();
                row(
                    ui,
                    p,
                    "Logo firmy w raporcie",
                    if logo.is_some() {
                        "Logo jest widoczne na stronie tytułowej."
                    } else {
                        "PNG lub JPEG do 8 MB na stronie tytułowej."
                    },
                    214.,
                    |ui| {
                        if ui.add(ghost(&p, "Wybierz plik…")).clicked() {
                            self.action(Self::pick_logo);
                        }
                        if logo.is_some() && ui.add(ghost(&p, "Usuń")).clicked() {
                            self.action(Self::remove_logo);
                        }
                    },
                );
                ui.label(Text::new(&self.message).color(p.muted));
            }
            Passwords => self.security_settings(ui),
            Copies => self.backup_page(ui),
            Guide => {
                for (title, detail) in [
                    (
                        "Projekty i foldery",
                        "Wybierz Nowy projekt albo otwórz plik. Projekt spoza biblioteki odblokujesz przed importem. Przy konflikcie nazwy możesz zaktualizować projekt lub nadać nową nazwę.",
                    ),
                    (
                        "Skan i wyniki",
                        "Wybierz interfejs, sprawdź zakres oraz profil. Skanuj tylko sieci, do których masz uprawnienia. Postęp zobaczysz na dolnym pasku.",
                    ),
                    (
                        "Sieć i przeglądy",
                        "W widoku Sieć znajdziesz hosty, podsieci i połączenia. W Przeglądach porównasz wyniki i przygotujesz raport.",
                    ),
                    (
                        "Wyszukiwanie",
                        "Naciśnij Ctrl+F. Wpisz „sieć:” i fragment nazwy, aby ograniczyć wyniki. Strzałkami wybierz wynik i potwierdź Enterem.",
                    ),
                    (
                        "Hasła i kopie",
                        "Zachowaj hasła projektów poza aplikacją. Po przywróceniu kopii wpisz hasło każdego projektu przy pierwszym otwarciu. Ctrl+L blokuje dostęp do aplikacji.",
                    ),
                ] {
                    ui.add_space(12.);
                    ui.label(Text::new(title).font(bold(15.)));
                    ui.label(Text::new(detail).color(p.muted));
                    ui.add_space(8.);
                    ui.separator();
                }
            }
            Shortcuts => {
                for (k, v) in [
                    ("F1", "Pomoc"),
                    ("F5", "Rozpocznij na stronie Skan"),
                    ("Esc", "Zatrzymaj"),
                    ("Ctrl+1–4", "Zmień stronę"),
                    ("Alt+← / →", "Wstecz / Dalej"),
                    ("Ctrl+B", "Pokaż lub ukryj projekty"),
                    ("F10", "Przejdź do menu aplikacji"),
                    ("Ctrl+Shift+B", "Pokaż lub ukryj prawy panel"),
                    ("F6", "Drzewo projektów · ↑ i ↓ wybierają hosta"),
                    ("Ctrl+M", "Wybierz element, potem folder i ponów skrót"),
                    ("Shift + ← →", "Zmień szerokość kolumny lub położenie węzła"),
                    ("Tab", "Następne pole · Shift+Tab wraca"),
                    ("Enter", "Wybierz · spacja również działa"),
                    ("Ctrl+,", "Ustawienia"),
                    ("Ctrl+F", "Szukaj w aplikacji"),
                    ("Ctrl+L", "Zablokuj aplikację"),
                    ("Ctrl+S", "Zapisz projekt"),
                    ("Ctrl+E", "Eksport CSV"),
                ] {
                    ui.horizontal(|ui| {
                        ui.add_sized(
                            [144., 28.],
                            egui::Label::new(Text::new(k).monospace().color(p.accent2)),
                        );
                        ui.label(v);
                    });
                    ui.separator();
                }
            }
            About => {
                row(
                    ui,
                    p,
                    concat!("Nexora Scan  ", env!("CARGO_PKG_VERSION")),
                    "Windows x64  ·  Licencje użytych składników",
                    176.,
                    |ui| {
                        if ui.add(ghost(&p, "Zapisz licencje…")).clicked() {
                            self.action(Self::save_licenses);
                        }
                    },
                );
                row(
                    ui,
                    p,
                    "Wprowadzenie",
                    "Zobacz ponownie krótki przewodnik po aplikacji.",
                    180.,
                    |ui| {
                        if ui.add(ghost(&p, "Pokaż przewodnik")).clicked() {
                            self.intro.show();
                        }
                    },
                );
                ui.label(Text::new(&self.message).color(p.muted));
            }
        }
        ui.add_space(32.);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn render_sections_and_password_table() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let mut a = App::default();
        a.workspace.root = Some(dir.path().into());
        let mut v = crate::system::vault::Vault::at(dir.path().join("test"))?;
        v.set_pin("682517")?;
        v.put(&dir.path().join("Test.nexora"), "Testing!67431")?;
        a.security.vault = Some(v);
        let ctx = egui::Context::default();
        for (width, height) in [(900., 620.), (1916., 1020.)] {
            for &(tab, _, title, _) in ITEMS {
                a.section = tab;
                a.help = tab.support();
                a.settings = !a.help;
                let mut out = ctx.run_ui(
                    egui::RawInput {
                        screen_rect: Some(egui::Rect::from_min_size(
                            egui::Pos2::ZERO,
                            vec2(width, height),
                        )),
                        ..Default::default()
                    },
                    |ui| a.settings_page(ui),
                );
                out.textures_delta.clear();
                let labels: Vec<_> = out
                    .shapes
                    .iter()
                    .filter_map(|s| {
                        if let egui::Shape::Text(t) = &s.shape {
                            Some((t.galley.text(), t.pos.x))
                        } else {
                            None
                        }
                    })
                    .collect();
                assert!(
                    labels.iter().any(|(s, x)| *s == title && *x > 200.),
                    "{title} {labels:?}"
                );
                assert!(labels.iter().any(|(s, x)| *s == "Pomoc" && *x < 200.));
                if tab == Passwords {
                    let at = |label| labels.iter().find(|x| x.0 == label).unwrap().1;
                    assert!(at("Projekt") < at("Hasło") && at("Hasło") < at("Działania"));
                    assert!((at("••••••••") - at("Hasło")).abs() < 3.);
                    assert!(labels.iter().all(|(s, _)| !s.contains("Testing!67431")));
                }
            }
        }
        Ok(())
    }
}
