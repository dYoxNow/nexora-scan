use super::*;
use crate::{
    domain::local,
    reports::offline::{change_section, identities},
};

impl App {
    fn pair(&self) -> (usize, usize) {
        let old = self.previous.unwrap_or(self.current);
        if self.reversed {
            (self.current, old)
        } else {
            (old, self.current)
        }
    }

    pub(super) fn pair_json(&self) -> Option<String> {
        let (a, b) = self.pair();
        let r = &self.project.reviews;
        self.previous?;
        Some(serde_json::json!({"a":r.get(a)?.scan.id,"b":r.get(b)?.scan.id}).to_string())
    }

    pub(super) fn store_pair(&mut self) -> Result<()> {
        if !self.project.locked()
            && let Some(data) = self.pair_json()
            && let Some(db) = self.project.db.as_mut()
        {
            db.set_meta("ui.compare", &data)?;
        }
        Ok(())
    }

    pub(super) fn restore_pair(&mut self, json: &str) {
        let Ok(value) = serde_json::from_str::<serde_json::Value>(json) else {
            return;
        };
        let find = |key: &str| {
            let id = Uuid::parse_str(value[key].as_str()?).ok()?;
            self.project.reviews.iter().position(|r| r.scan.id == id)
        };
        if let (Some(a), Some(b)) = (find("a"), find("b"))
            && a != b
        {
            self.order_pair(a, b);
        }
    }

    fn order_pair(&mut self, a: usize, b: usize) {
        let r = &self.project.reviews;
        self.reversed = (r[a].scan.started, a) > (r[b].scan.started, b);
        let (old, new) = if self.reversed { (b, a) } else { (a, b) };
        self.previous = Some(old);
        self.current = new;
    }

    pub(super) fn select_pair(&mut self, a: usize, b: usize) {
        if a == b || (a, b) == self.pair() {
            return;
        }
        self.order_pair(a, b);
        self.table_state.collapse();
        self.refresh();
        self.action(Self::store_pair);
    }

    fn comparison_fields(&mut self, ui: &mut Ui) {
        let reviews = &self.project.reviews;
        if reviews.len() < 2 {
            return;
        }
        let (mut a, mut b) = self.pair();
        let (old_a, old_b) = (a, b);
        let width = (ui.available_width() - 76.) / 2.;
        let label = |i: usize| {
            let r = &reviews[i];
            format!(
                "{} · {} · {} hostów",
                local(r.scan.started),
                r.scan.profile,
                r.hosts.len()
            )
        };
        let mut swap = false;
        ui.horizontal(|ui| {
            let combo = |ui: &mut Ui, title: &str, index: &mut usize| {
                ui.vertical(|ui| {
                    ui.set_width(width);
                    theme::caption(&self.p, ui, title);
                    egui::ComboBox::from_id_salt(title)
                        .width(width)
                        .truncate()
                        .selected_text(label(*index))
                        .show_ui(ui, |ui| {
                            for i in (0..reviews.len()).rev() {
                                ui.selectable_value(index, i, label(i));
                            }
                        });
                });
            };
            combo(ui, "Przegląd A (wcześniejszy)", &mut a);
            swap = ui
                .add(ghost(&self.p, "⇄").min_size(vec2(48., theme::BUTTON_H)))
                .on_hover_text("Zamień przeglądy")
                .clicked();
            combo(ui, "Przegląd B (późniejszy)", &mut b);
        });
        if self.reversed {
            ui.horizontal(|ui| {
                ui.colored_label(self.p.warn, "A jest późniejszy niż B");
                swap |= ui.add(ghost(&self.p, "Zamień")).clicked();
            });
        }
        if swap || a == b {
            (a, b) = (old_b, old_a);
        }
        self.select_pair(a, b);
        ui.add_space(10.);
    }

    fn make_report(&mut self, changes: bool, kind: &str) -> Result<()> {
        let r = &self.project.reviews[self.current];
        let mut doc = if changes {
            let prev = self.previous.and_then(|i| self.project.reviews.get(i));
            Report::changes(&self.project.site, &self.operator, prev, r)?
        } else {
            Report::network(&self.project.site, &self.operator, r)
        };
        doc.logo = state::load_logo();
        let data = match kind {
            "csv" => doc.csv()?,
            "json" => doc.json()?,
            _ => doc.pdf()?,
        };
        let name = self.export_name(if changes { "Changes" } else { "Review" });
        self.export(&name, if kind == "csv" { "zip" } else { kind }, &data)
    }

    fn history(&mut self, ui: &mut Ui) -> Option<(usize, usize)> {
        let p = self.p;
        let mut selected = None;
        let (a, b) = self.pair();
        egui::ScrollArea::vertical()
            .id_salt("dates")
            .max_height(ui.available_height().max(60.))
            .show_rows(ui, 56., self.project.reviews.len(), |ui, range| {
                for n in range {
                    let i = self.project.reviews.len() - n - 1;
                    let r = &self.project.reviews[i];
                    let color = if i == b {
                        p.accent2
                    } else if i == a {
                        p.warn
                    } else {
                        p.muted
                    };
                    let (_, rect) = ui.allocate_space(vec2(ui.available_width(), 56.));
                    let action = egui::Rect::from_center_size(
                        rect.right_center() - vec2(17., 0.),
                        vec2(30., 30.),
                    );
                    let response = ui
                        .interact(
                            action,
                            ui.make_persistent_id(("review-pick", r.scan.id)),
                            egui::Sense::click(),
                        )
                        .on_hover_cursor(egui::CursorIcon::PointingHand);
                    let x = rect.left() + 8.;
                    let painter = ui
                        .painter()
                        .with_clip_rect(ui.clip_rect().intersect(rect.expand(4.)));
                    if response.hovered() {
                        painter.rect_filled(rect, 6., p.surface);
                    }
                    painter.vline(
                        x,
                        rect.top() - 4. ..=rect.bottom() + 4.,
                        Stroke::new(1., p.border),
                    );
                    painter.circle_filled(egui::pos2(x, rect.center().y), 4., color);
                    let field = |y: f32| {
                        egui::Rect::from_min_size(
                            rect.left_top() + vec2(22., y),
                            vec2((rect.width() - 60.).max(1.), 21.),
                        )
                    };
                    theme::data_cell(
                        ui,
                        field(6.),
                        &local(r.scan.started),
                        bold(theme::UI_TEXT),
                        p.text,
                    );
                    let source = r.scan.imports.first().map_or(&r.scan.profile, |f| &f.name);
                    let parts = self.project.visit_at(i).map(|v| v.scans.len()).unwrap_or(1);
                    let open = self.project.visit_at(i).is_some_and(|v| v.is_open());
                    let line = if parts > 1 || open {
                        format!(
                            "{} hostów · {parts} skan(ów){} · {source}",
                            r.hosts.len(),
                            if open { " · otwarty" } else { "" }
                        )
                    } else {
                        format!("{} hostów · {source}", r.hosts.len())
                    };
                    theme::data_cell(
                        ui,
                        field(28.),
                        &line,
                        FontId::proportional(theme::UI_TEXT),
                        p.muted,
                    );
                    painter.rect_stroke(
                        action,
                        7.,
                        Stroke::new(
                            1.,
                            if response.has_focus() || response.hovered() {
                                p.accent2
                            } else {
                                p.border
                            },
                        ),
                        egui::StrokeKind::Inside,
                    );
                    if i == a || i == b {
                        painter.text(
                            action.center(),
                            egui::Align2::CENTER_CENTER,
                            if i == b { "B" } else { "A" },
                            bold(theme::UI_TEXT),
                            color,
                        );
                    } else {
                        chrome::paint_icon(&painter, chrome::Icon::Next, action.center(), p.text);
                    }
                    if response
                        .on_hover_text("Wybierz jako przegląd B · Shift wybiera A")
                        .clicked()
                    {
                        selected = Some(if ui.input(|k| k.modifiers.shift) {
                            (i, if i == b { a } else { b })
                        } else {
                            (if i == a { b } else { a }, i)
                        });
                    }
                }
            });
        selected
    }

    fn exports(&mut self, ui: &mut Ui) {
        let p = self.p;
        theme::card(&p).show(ui, |ui| {
            ui.set_width(ui.available_width());
            if let Some(result) = self.project.reviews.get(self.current).and_then(|r| {
                r.scan
                    .observations
                    .iter()
                    .find(|o| o.key == crate::model::ObservationKey::Egress)
            }) {
                let mut lines = result.value.split(" · ");
                ui.collapsing(
                    format!(
                        "Test wyjścia do Internetu · {}",
                        lines.next().unwrap_or_default()
                    ),
                    |ui| {
                        for line in lines {
                            ui.label(line);
                        }
                    },
                );
            }
            ui.label(Text::new("Raporty").font(bold(16.)));
            ui.add_space(8.);
            let saved = self.can_export();
            for changes in [false, true] {
                ui.add_enabled_ui(saved && (!changes || self.previous.is_some()), |ui| {
                    ui.push_id(changes, |ui| {
                        ui.horizontal(|ui| {
                            let label = if changes {
                                "Raport zmian"
                            } else {
                                "Raport sieci"
                            };
                            ui.add_sized(
                                [150., 36.],
                                egui::Label::new(Text::new(label).color(p.text)),
                            );
                            if ui.add(primary(&p, "PDF")).clicked() {
                                self.action(|s| s.make_report(changes, "pdf"));
                            }
                            for format in ["csv", "json"] {
                                if ui
                                    .add(theme::ghost(
                                        &p,
                                        if format == "csv" { "CSV (ZIP)" } else { "JSON" },
                                    ))
                                    .clicked()
                                {
                                    self.action(|s| s.make_report(changes, format));
                                }
                            }
                        });
                    });
                });
                ui.add_space(4.);
            }
            ui.horizontal(|ui| {
                ui.add_sized(
                    [150., 36.],
                    egui::Label::new(Text::new("Raport przeglądu").color(p.text)),
                );
                if ui
                    .add_enabled(saved, theme::primary(&p, "ZIP + SHA-256"))
                    .on_hover_text("Raport PDF oraz ustalenia, plan działań, segmenty, separacja i rejestr zasobów w CSV i JSON. Raport dokumentuje stan, nie stwierdza zgodności.")
                    .clicked()
                {
                    self.action(Self::make_review_report);
                }
            });
            if !saved {
                theme::caption(
                    &p,
                    ui,
                    "Eksport wymaga zapisania projektu na dysku (Ctrl+S).",
                );
            } else if self.previous.is_none() {
                theme::caption(&p, ui, "Raport zmian wymaga dwóch przeglądów.");
            }
        });
    }

    pub(super) fn reviews(&mut self, ui: &mut Ui) {
        let p = self.p;
        let mut tab = if self.workspace.reports {
            audit::ReviewTab::Reports
        } else {
            self.workspace.review_tab
        };
        let bar = ui.available_width().min(760.);
        if theme::segmented(&p, ui, &mut tab, &audit::ReviewTab::ALL, bar) {
            self.workspace.reports = tab == audit::ReviewTab::Reports;
            if !self.workspace.reports {
                self.workspace.review_tab = tab;
            }
        }
        ui.add_space(6.);
        ui.horizontal_top(|ui| {
            let rest = ui.available_width();
            ui.vertical(|ui| {
                ui.set_width(rest);
                ScrollArea::vertical()
                    .id_salt(("comparison", tab as u8))
                    .show(ui, |ui| {
                        ui.set_width(rest - 2.);
                        self.comparison_fields(ui);
                        match tab {
                            audit::ReviewTab::Summary => return self.summary_tab(ui),
                            audit::ReviewTab::Findings => return self.findings_tab(ui),
                            audit::ReviewTab::Actions => return self.actions_tab(ui),
                            audit::ReviewTab::Separation => return self.separation_tab(ui),
                            _ => {}
                        }
                        if self.workspace.reports {
                            ui.add(
                                egui::TextEdit::singleline(&mut self.operator)
                                    .min_size(vec2(0., theme::FIELD_H))
                                    .margin(egui::Margin::ZERO)
                                    .align(egui::Align2::LEFT_CENTER)
                                    .desired_width(ui.available_width())
                                    .hint_text("Wykonawca raportu"),
                            );
                            ui.add_space(8.);
                            self.exports(ui);
                            return;
                        }
                        let r = &self.project.reviews[self.current];
                        let mut ids = identities(r);
                        Frame::new().show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.label(Text::new("Zmiany między przeglądami").font(bold(16.)));
                            ui.add_space(10.);
                            let Some(prev) = self.previous else {
                                theme::caption(
                                    &p,
                                    ui,
                                    "Brak wcześniejszego przeglądu do porównania.",
                                );
                                return;
                            };
                            for (id, name) in identities(&self.project.reviews[prev]) {
                                ids.entry(id).or_insert(name);
                            }
                            let d = &self.delta;
                            let w = (ui.available_width() - 30.) / 4.;
                            ui.horizontal(|ui| {
                                theme::stat(&p, ui, &d.added.len().to_string(), "nowe", p.good, w);
                                theme::stat(
                                    &p,
                                    ui,
                                    &d.missing.len().to_string(),
                                    "zniknęły",
                                    p.bad,
                                    w,
                                );
                                theme::stat(
                                    &p,
                                    ui,
                                    &d.changed.len().to_string(),
                                    "zmienione",
                                    p.warn,
                                    w,
                                );
                                theme::stat(
                                    &p,
                                    ui,
                                    &d.unchecked.len().to_string(),
                                    "nie sprawdzono",
                                    p.muted,
                                    w,
                                );
                            });
                            ui.add_space(10.);
                            let rows = change_section("", d, &ids).rows;
                            if rows.is_empty() {
                                ui.label(
                                    Text::new("Bez zmian")
                                        .color(p.good)
                                        .font(bold(theme::UI_TEXT)),
                                );
                            }
                            for row in rows {
                                let color = match row[1].as_str() {
                                    "Nowy" => p.good,
                                    "Zniknął" => p.bad,
                                    "Zmieniony" => p.warn,
                                    _ => p.muted,
                                };
                                let mut detail = row[2].clone();
                                if !row[3].is_empty() || !row[4].is_empty() {
                                    detail = format!(
                                        "{detail}:  {}  →  {}",
                                        known(&row[3]),
                                        known(&row[4])
                                    );
                                }
                                ui.horizontal(|ui| {
                                    let pill =
                                        theme::pill(ui, &row[1], color, color.gamma_multiply(0.15));
                                    ui.add_space((96. - pill.rect.width()).max(0.));
                                    ui.vertical(|ui| {
                                        ui.spacing_mut().item_spacing.y = 1.;
                                        ui.add(
                                            egui::Label::new(Text::new(&row[0]).color(p.text))
                                                .truncate(),
                                        );
                                        if !detail.is_empty() {
                                            ui.add(
                                                egui::Label::new(
                                                    Text::new(detail)
                                                        .size(theme::UI_TEXT)
                                                        .color(p.muted),
                                                )
                                                .wrap(),
                                            );
                                        }
                                    });
                                });
                                ui.add_space(4.);
                            }
                        });
                    });
            });
        });
    }
    pub(super) fn review_history_panel(&mut self, ui: &mut Ui) {
        let p = self.p;
        ui.label(
            Text::new("Kliknij, aby wybrać B. Shift + kliknięcie wybiera A.")
                .size(theme::UI_TEXT)
                .color(p.muted),
        );
        let height = ui.available_height();
        let details = self.visit_details(ui);
        ui.allocate_ui(
            vec2(ui.available_width(), (height - details).max(60.)),
            |ui| {
                if let Some((a, b)) = self.history(ui) {
                    self.select_pair(a, b);
                }
            },
        );
    }

    /// Skany przeglądu B z segmentem, czasem i stanem. Zwraca zajętą wysokość.
    fn visit_details(&mut self, ui: &mut Ui) -> f32 {
        let p = self.p;
        let Some(v) = self.project.visit_at(self.current).cloned() else {
            return 0.;
        };
        if v.scans.len() < 2 && !v.is_open() {
            return 0.;
        }
        let top = ui.cursor().top();
        theme::card(&p).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(Text::new(&v.name).font(bold(theme::UI_TEXT)));
            ui.label(
                Text::new(v.purpose.label_pl())
                    .size(theme::UI_TEXT)
                    .color(p.muted),
            );
            for id in &v.scans {
                let Some(r) = self.project.scans.iter().find(|r| r.scan.id == *id) else {
                    continue;
                };
                let note = v
                    .meta
                    .scans
                    .get(id)
                    .map(|n| n.attachment.as_str())
                    .filter(|n| !n.is_empty())
                    .map(|n| format!(" · {n}"))
                    .unwrap_or_default();
                ui.label(
                    Text::new(format!(
                        "{} · {} · {} · {} hostów{note}",
                        self.segment_name(*id),
                        local(r.scan.started),
                        super::scan::status_text(r.scan.status),
                        r.hosts.len()
                    ))
                    .size(theme::UI_TEXT)
                    .color(p.text),
                );
            }
            if v.is_open()
                && ui
                    .add(ghost(&p, "Zamknij przegląd"))
                    .on_hover_text("Następny skan rozpocznie nowy przegląd")
                    .clicked()
            {
                self.action(Self::close_visit);
            }
        });
        ui.add_space(6.);
        ui.cursor().top() - top
    }
}

fn known(v: &str) -> &str {
    if v.is_empty() { "—" } else { v }
}
