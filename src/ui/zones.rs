//! Widok Strefy (F3): segmenty jako węzły, mosty i wynik separacji jako krawędzie.

use super::*;
use crate::{
    scan::separation::Verdict,
    zones::{self, EdgeKind},
};

impl App {
    pub(super) fn zones_view(&mut self, ui: &mut Ui) {
        let p = self.p;
        let findings = self.findings_of(self.current);
        let matrix = self.matrix_of(self.current);
        let bridges = self.bridges_of(self.current);
        let Some(r) = self.project.reviews.get(self.current) else {
            return;
        };
        let hosts: Vec<Uuid> = r
            .hosts
            .iter()
            .map(|h| crate::visits::host_segment(r, h.id))
            .collect();
        let z = zones::build(&self.project.segments, &hosts, &findings, &bridges, &matrix);
        theme::caption(
            &p,
            ui,
            "Linie: pomarańczowe to hosty łączące segmenty, zielone, żółte i czerwone to wynik testu separacji. Dwuklik pokazuje hosty segmentu.",
        );
        let size = ui.available_size().max(vec2(320., 260.));
        let (rect, _) = ui.allocate_exact_size(size, egui::Sense::hover());
        let painter = ui.painter_at(rect);
        let node = vec2(170., 58.);
        let radius = ((rect.width() - node.x).min(rect.height() - node.y) / 2. - 12.).max(0.);
        let centers: BTreeMap<Uuid, egui::Pos2> = z
            .nodes
            .iter()
            .zip(zones::circle(z.nodes.len()))
            .map(|(n, (x, y))| (n.id, rect.center() + vec2(x, y) * radius))
            .collect();
        for (i, e) in z.edges.iter().enumerate() {
            let (Some(a), Some(b)) = (centers.get(&e.a), centers.get(&e.b)) else {
                continue;
            };
            let (color, label, offset) = match &e.kind {
                EdgeKind::Bridge(n) => (p.warn, format!("{n} host(y) łączące"), 0.),
                EdgeKind::Separation(v) => (
                    match v {
                        Verdict::Isolated => p.good,
                        Verdict::Partial => p.warn,
                        Verdict::Open => p.bad,
                        Verdict::Unknown => p.muted,
                    },
                    format!("separacja: {}", v.label()),
                    8.,
                ),
            };
            let normal = (*b - *a).normalized().rot90() * offset;
            painter.line_segment([*a + normal, *b + normal], Stroke::new(2., color));
            painter.text(
                a.lerp(*b, 0.5) + normal + vec2(0., if i % 2 == 0 { -10. } else { 10. }),
                egui::Align2::CENTER_CENTER,
                label,
                FontId::proportional(theme::UI_TEXT),
                color,
            );
        }
        let mut open = None;
        for n in &z.nodes {
            let c = centers[&n.id];
            let r = egui::Rect::from_center_size(c, node);
            let border = match n.worst {
                Some(s) => super::audit::color(&p, s),
                None => p.border,
            };
            painter.rect(
                r,
                10.,
                p.card,
                Stroke::new(2., border),
                egui::StrokeKind::Inside,
            );
            painter.text(
                c - vec2(0., 10.),
                egui::Align2::CENTER_CENTER,
                &n.name,
                bold(theme::UI_TEXT),
                p.text,
            );
            painter.text(
                c + vec2(0., 11.),
                egui::Align2::CENTER_CENTER,
                format!("{} · {} hostów", n.kind.label_pl(), n.hosts),
                FontId::proportional(theme::UI_TEXT),
                p.muted,
            );
            let response = ui
                .interact(r, ui.scope_id().with(("zone", n.id)), egui::Sense::click())
                .on_hover_text(match n.worst {
                    Some(s) => format!("Najwyższa ważność ustaleń: {}", s.label()),
                    None => "Brak otwartych ustaleń".into(),
                });
            if response.double_clicked() {
                open = Some((n.id, n.name.clone()));
            }
        }
        if let Some((id, name)) = open {
            self.filters.only_segment(id, name);
            self.view = View::L3;
            self.refresh();
        }
    }
}
