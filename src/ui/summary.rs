//! Karta Podsumowanie (E6): co znaleziono, co wymaga uwagi i czego nie zbadano.

use super::*;
use crate::{
    model::ScanStatus,
    summary::{self, Summary},
};

impl App {
    pub(super) fn build_summary(&mut self) -> Summary {
        let findings = self.findings_of(self.current);
        let Some(r) = self.project.reviews.get(self.current) else {
            return Summary::default();
        };
        let visit = self.project.visit_at(self.current);
        let parts: Vec<&crate::classify::Review> = visit
            .map(|v| {
                self.project
                    .scans
                    .iter()
                    .filter(|s| v.scans.contains(&s.scan.id))
                    .collect()
            })
            .unwrap_or_default();
        let segment_of = |scan: Uuid| {
            self.project
                .scan_segments
                .get(&scan)
                .copied()
                .unwrap_or_else(crate::visits::default_segment)
        };
        let done: Vec<Uuid> = parts
            .iter()
            .filter(|s| s.scan.status == ScanStatus::Complete)
            .map(|s| segment_of(s.scan.id))
            .collect();
        let interrupted = parts
            .iter()
            .filter(|s| {
                matches!(s.scan.status, ScanStatus::Stopped | ScanStatus::Interrupted)
                    && !parts.iter().any(|o| {
                        o.scan.status == ScanStatus::Complete
                            && o.scan.started > s.scan.started
                            && segment_of(o.scan.id) == segment_of(s.scan.id)
                    })
            })
            .count();
        let decisions = &self.project.decisions;
        summary::build(&summary::Input {
            hosts: r.hosts.len(),
            host_segments: r
                .hosts
                .iter()
                .map(|h| crate::visits::host_segment(r, h.id))
                .collect(),
            added: self.delta.added.len(),
            missing: self.delta.missing.len(),
            changed: self.delta.changed.len(),
            findings: &findings,
            decided: &|k| decisions.contains_key(k),
            planned: visit.map_or(&[][..], |v| v.planned_segments.as_slice()),
            done_segments: &done,
            interrupted,
        })
    }

    pub(super) fn summary_tab(&mut self, ui: &mut Ui) {
        let p = self.p;
        let s = self.build_summary();
        let names = self
            .project
            .reviews
            .get(self.current)
            .map(crate::reports::offline::identities)
            .unwrap_or_default();
        ui.label(Text::new("Podsumowanie przeglądu").font(bold(16.)));
        ui.add_space(8.);
        let w = (ui.available_width() - 30.) / 4.;
        ui.horizontal(|ui| {
            theme::stat(&p, ui, &s.hosts.to_string(), "hostów", p.text, w);
            theme::stat(&p, ui, &s.added.to_string(), "nowe", p.good, w);
            theme::stat(&p, ui, &s.missing.to_string(), "zniknęły", p.bad, w);
            theme::stat(&p, ui, &s.changed.to_string(), "zmienione", p.warn, w);
        });
        ui.add_space(6.);
        ui.horizontal(|ui| {
            theme::stat(&p, ui, &s.findings().to_string(), "ustaleń", p.text, w);
            theme::stat(
                &p,
                ui,
                &s.high().to_string(),
                "wysokich i krytycznych",
                p.bad,
                w,
            );
            theme::stat(
                &p,
                ui,
                &s.checked.to_string(),
                "segmentów zbadanych",
                p.good,
                w,
            );
            theme::stat(
                &p,
                ui,
                &s.unchecked.len().to_string(),
                "segmentów niezbadanych",
                p.warn,
                w,
            );
        });
        ui.add_space(10.);
        if !s.per_segment.is_empty() {
            theme::caption(&p, ui, "Hosty w segmentach");
            for (id, n) in &s.per_segment {
                ui.label(format!(
                    "{} · {n}",
                    crate::segments::name_of(&self.project.segments, *id)
                ));
            }
            ui.add_space(10.);
        }
        let gaps = self.register_gaps();
        if gaps > 0 {
            ui.horizontal(|ui| {
                ui.colored_label(
                    p.warn,
                    format!("Hosty z brakami w rejestrze zasobów: {gaps}"),
                );
                if ui.add(ghost(&p, "Pokaż na liście")).clicked() {
                    self.filters.only_missing_register();
                    self.view = View::L3;
                    self.jump(1);
                }
            });
            ui.add_space(10.);
        }
        theme::caption(&p, ui, "Wymaga uwagi");
        if s.top.is_empty() {
            ui.colored_label(p.muted, "Brak otwartych ustaleń.");
        }
        let mut go = None;
        for f in &s.top {
            ui.horizontal(|ui| {
                theme::pill(
                    ui,
                    f.severity.label(),
                    p.bg,
                    super::audit::color(&p, f.severity),
                );
                let host = names.get(&f.host).cloned().unwrap_or_default();
                if ui
                    .add(
                        egui::Label::new(format!("{} · {host}", f.title))
                            .sense(egui::Sense::click()),
                    )
                    .on_hover_cursor(egui::CursorIcon::PointingHand)
                    .clicked()
                {
                    go = Some(f.key());
                }
            });
        }
        ui.add_space(10.);
        theme::caption(&p, ui, "Czego nie zbadano");
        let mut any = false;
        for id in &s.unchecked {
            any = true;
            ui.label(format!(
                "Segment „{}” nie ma zakończonego skanu.",
                crate::segments::name_of(&self.project.segments, *id)
            ));
        }
        if s.interrupted > 0 {
            any = true;
            ui.label(format!("Przerwane skany w wizycie: {}.", s.interrupted));
        }
        if !any {
            ui.colored_label(p.muted, "Nic nie wskazuje na braki w tej wizycie.");
        }
        ui.add_space(10.);
        ui.horizontal(|ui| {
            if ui.add(primary(&p, "Następny segment")).clicked() {
                self.action(Self::next_segment);
            }
            if self.resumable().is_some() && ui.add(ghost(&p, "Wznów")).clicked() {
                self.action(Self::resume_scan);
            }
            if ui
                .add_enabled(self.can_export(), ghost(&p, "Raport przeglądu"))
                .clicked()
            {
                self.action(Self::make_review_report);
            }
        });
        if let Some(key) = go {
            self.workspace.review_tab = super::audit::ReviewTab::Findings;
            self.audit.open = Some(key);
        }
    }

    /// Liczba hostów bieżącego przeglądu z brakami w polach rejestru wymaganych w szablonie.
    /// Bez szablonu z wymaganiami podsumowanie nie upomina się o rejestr.
    pub(super) fn register_gaps(&self) -> usize {
        let fields: Vec<&str> = match &self.project.template {
            Some(t) => t.required_asset_fields.iter().map(String::as_str).collect(),
            None => return 0,
        };
        if fields.is_empty() {
            return 0;
        }
        self.rows
            .iter()
            .filter(|r| !r.h.asset.missing(&fields).is_empty())
            .count()
    }
}
