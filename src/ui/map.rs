//! Widok „Mapa”: bloki hostów (jak w liście hostów), połączenia wykryte i ręczne,
//! przesuwanie i przybliżanie, lista połączeń pod mapą i eksport CSV.
use super::*;
use crate::{
    model::{Confidence, Link, LinkKind},
    topology::offline::confidence,
};
use egui::{Pos2, Rect, Sense, Vec2, pos2};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

/// Rozmiar bloku hosta na mapie przy powiększeniu 1.
const BLOCK: Vec2 = vec2(212., 66.);
/// Odstępy siatki układu automatycznego (środek do środka).
const COL: f32 = 236.;
const ROW: f32 = 150.;
/// Klucz w tabeli meta pliku projektu: ręczne zmiany mapy jednego przeglądu.
const META: &str = "ui.map.";
const ZOOM: std::ops::RangeInclusive<f32> = 0.025..=2.5;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(super) enum Arrange {
    /// Warstwy od najbardziej połączonego urządzenia w dół.
    Pyramid,
    #[default]
    Tree,
    /// Najbardziej połączone urządzenie w środku, sąsiedzi wokół.
    Star,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(super) enum Medium {
    #[default]
    Eth,
    Fo,
}

impl Medium {
    pub(super) fn short(self) -> &'static str {
        match self {
            Self::Eth => "ETH",
            Self::Fo => "FO",
        }
    }

    fn color(self, p: &Palette) -> C {
        match self {
            Self::Eth => p.accent2,
            Self::Fo => p.warn,
        }
    }
}

/// Połączenie zdefiniowane ręcznie.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Edge {
    pub id: Uuid,
    pub a: Uuid,
    #[serde(default)]
    pub a_port: String,
    pub b: Uuid,
    #[serde(default)]
    pub b_port: String,
    #[serde(default)]
    pub medium: Medium,
}

/// Ręczna poprawka połączenia wykrytego (porty, medium albo usunięcie z mapy).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Edit {
    #[serde(default)]
    pub a_port: String,
    #[serde(default)]
    pub b_port: String,
    #[serde(default)]
    pub medium: Medium,
    #[serde(default)]
    pub removed: bool,
}

/// Ręczne zmiany mapy jednego przeglądu. Zapisywane jako JSON w tabeli meta,
/// więc plik .nexora zachowuje schemat 2.1.0.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub(super) struct Doc {
    #[serde(default)]
    pub arrange: Arrange,
    #[serde(default)]
    root: Option<Uuid>,
    #[serde(default)]
    pub pins: BTreeMap<Uuid, [f32; 2]>,
    #[serde(default)]
    pub added: BTreeSet<Uuid>,
    #[serde(default)]
    pub hidden: BTreeSet<Uuid>,
    #[serde(default)]
    pub edges: Vec<Edge>,
    #[serde(default)]
    pub edits: BTreeMap<String, Edit>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum WireKey {
    Found(String),
    Manual(Uuid),
}

/// Połączenie tak, jak je widać na mapie i w liście: wykryte z poprawkami albo ręczne.
#[derive(Clone, Debug, PartialEq)]
pub(super) struct Wire {
    pub key: WireKey,
    pub a: Uuid,
    pub a_port: String,
    pub b: Uuid,
    pub b_port: String,
    pub medium: Medium,
    pub source: &'static str,
    pub confidence: Option<Confidence>,
    /// Port wpisany ręcznie do połączenia wykrytego.
    pub manual_ports: bool,
}

impl Wire {
    pub(super) fn label(&self) -> String {
        format!(
            "{} ↔ {} · {}",
            port(&self.a_port),
            port(&self.b_port),
            self.medium.short()
        )
    }

    pub(super) fn certainty(&self) -> &'static str {
        self.confidence.map_or("ręczne", confidence)
    }

    pub(super) fn origin(&self) -> String {
        if self.manual_ports {
            format!("{} · port wpisany ręcznie", self.source)
        } else {
            self.source.to_owned()
        }
    }

    /// Port po stronie `id` i port po drugiej stronie połączenia.
    pub(super) fn ends(&self, id: Uuid) -> (Uuid, &str, &str) {
        if self.a == id {
            (self.b, &self.a_port, &self.b_port)
        } else {
            (self.a, &self.b_port, &self.a_port)
        }
    }
}

pub(super) fn port(s: &str) -> &str {
    if s.trim().is_empty() { "?" } else { s.trim() }
}

fn source(kind: LinkKind) -> &'static str {
    match kind {
        LinkKind::Lldp => "LLDP",
        LinkKind::Cdp => "CDP",
        LinkKind::Fdb => "FDB",
        LinkKind::Segment => "Segment",
    }
}

/// Stały klucz połączenia wykrytego (do poprawek zapisanych w pliku).
pub(super) fn key(l: &Link) -> String {
    format!(
        "{}/{}/{:?}/{}/{}",
        l.a_host, l.b_host, l.kind, l.a_port, l.b_port
    )
}

pub(super) fn wires(links: &[Link], doc: &Doc) -> Vec<Wire> {
    let mut out = Vec::with_capacity(links.len() + doc.edges.len());
    for l in links {
        let k = key(l);
        let edit = doc.edits.get(&k);
        if edit.is_some_and(|e| e.removed) {
            continue;
        }
        let pick = |found: &str, manual: Option<&String>| match manual
            .map(|m| m.trim())
            .filter(|m| !m.is_empty())
        {
            Some(m) => (m.to_owned(), m != found.trim()),
            None => (found.trim().to_owned(), false),
        };
        let (a_port, a_manual) = pick(&l.a_port, edit.map(|e| &e.a_port));
        let (b_port, b_manual) = pick(&l.b_port, edit.map(|e| &e.b_port));
        out.push(Wire {
            key: WireKey::Found(k),
            a: l.a_host,
            a_port,
            b: l.b_host,
            b_port,
            medium: edit.map_or_else(Medium::default, |e| e.medium),
            source: source(l.kind),
            confidence: Some(l.confidence),
            manual_ports: a_manual || b_manual,
        });
    }
    for e in &doc.edges {
        out.push(Wire {
            key: WireKey::Manual(e.id),
            a: e.a,
            a_port: e.a_port.trim().to_owned(),
            b: e.b,
            b_port: e.b_port.trim().to_owned(),
            medium: e.medium,
            source: "Ręczne",
            confidence: None,
            manual_ports: false,
        });
    }
    out
}

/// Hosty widoczne na mapie: końce połączeń i hosty dodane z listy, bez ukrytych.
pub(super) fn placed(wires: &[Wire], doc: &Doc, known: &BTreeSet<Uuid>) -> BTreeSet<Uuid> {
    wires
        .iter()
        .flat_map(|w| [w.a, w.b])
        .chain(doc.added.iter().copied())
        .filter(|id| known.contains(id) && !doc.hidden.contains(id))
        .collect()
}

/// Układ automatyczny. `ids` w kolejności preferowanej (np. według adresu IP).
/// Każda spójna część mapy ma korzeń w urządzeniu o największej liczbie połączeń.
fn arrange(
    ids: &[Uuid],
    pairs: &[(Uuid, Uuid)],
    how: Arrange,
    preferred: Option<Uuid>,
) -> BTreeMap<Uuid, [f32; 2]> {
    let order = ids
        .iter()
        .enumerate()
        .map(|(i, id)| (*id, i))
        .collect::<BTreeMap<_, _>>();
    let mut adj = ids
        .iter()
        .map(|id| (*id, BTreeSet::new()))
        .collect::<BTreeMap<Uuid, BTreeSet<Uuid>>>();
    for &(a, b) in pairs {
        if a != b && order.contains_key(&a) && order.contains_key(&b) {
            adj.get_mut(&a).expect("a").insert(b);
            adj.get_mut(&b).expect("b").insert(a);
        }
    }
    let rank = |id: &Uuid| (std::cmp::Reverse(adj[id].len()), order[id]);
    let mut roots = ids.to_vec();
    roots.sort_by_key(|id| (Some(*id) != preferred, rank(id)));
    let mut seen = BTreeSet::new();
    let mut out = BTreeMap::new();
    let mut lonely = Vec::new();
    let mut left = 0f32;
    for root in roots {
        if !seen.insert(root) {
            continue;
        }
        if adj[&root].is_empty() {
            lonely.push(root);
            continue;
        }
        let mut children = BTreeMap::<Uuid, Vec<Uuid>>::new();
        let mut levels = vec![vec![root]];
        loop {
            let mut next = Vec::new();
            for id in levels.last().expect("level") {
                let mut kids = adj[id]
                    .iter()
                    .copied()
                    .filter(|k| !seen.contains(k))
                    .collect::<Vec<_>>();
                kids.sort_by_key(rank);
                for k in kids {
                    if seen.insert(k) {
                        children.entry(*id).or_default().push(k);
                        next.push(k);
                    }
                }
            }
            if next.is_empty() {
                break;
            }
            levels.push(next);
        }
        let (part, width) = match how {
            Arrange::Tree => tree_layout(&levels, &children),
            Arrange::Pyramid => pyramid(&levels),
            Arrange::Star => star(&levels),
        };
        for (id, [x, y]) in part {
            out.insert(id, [left + width / 2. + x, y]);
        }
        left += width + COL * 0.5;
    }
    let top = out.values().map(|p| p[1] + ROW).fold(0f32, f32::max);
    let columns = ((left / COL).floor() as usize).clamp(4, 8);
    for (i, id) in lonely.into_iter().enumerate() {
        out.insert(
            id,
            [
                (i % columns) as f32 * COL + COL / 2.,
                top + (i / columns) as f32 * (BLOCK.y + 34.),
            ],
        );
    }
    out
}

/// Horizontal tree. Assign a disjoint band to each subtree, then centre
/// every parent between its children. Cross-links are drawn separately.
fn tree_layout(
    levels: &[Vec<Uuid>],
    children: &BTreeMap<Uuid, Vec<Uuid>>,
) -> (Vec<(Uuid, [f32; 2])>, f32) {
    let mut spans = BTreeMap::new();
    for &id in levels.iter().rev().flatten() {
        let leaves = children
            .get(&id)
            .map_or(1usize, |kids| kids.iter().map(|k| spans[k]).sum());
        spans.insert(id, leaves);
    }
    let pitch = BLOCK.x + 110.;
    let width = (levels.len() - 1) as f32 * pitch + COL;
    let mut start = BTreeMap::from([(levels[0][0], 0usize)]);
    let mut points = vec![];
    for (depth, level) in levels.iter().enumerate() {
        for &id in level {
            let mut first = start[&id];
            let y = (first as f32 + (spans[&id] - 1) as f32 / 2.) * (BLOCK.y + 26.);
            points.push((id, [depth as f32 * pitch - (width - COL) / 2., y]));
            if let Some(kids) = children.get(&id) {
                for &child in kids {
                    start.insert(child, first);
                    first += spans[&child];
                }
            }
        }
    }
    (points, width)
}

fn pyramid(levels: &[Vec<Uuid>]) -> (Vec<(Uuid, [f32; 2])>, f32) {
    // Szeroki poziom łamie się na kilka rzędów, żeby mapa nie była paskiem.
    let total = levels.iter().map(Vec::len).sum::<usize>();
    let cap = ((total as f32).sqrt() * 1.6).ceil().clamp(4., 10.) as usize;
    let widest = levels.iter().map(|l| l.len().min(cap)).max().unwrap_or(1);
    let mut out = Vec::new();
    let mut y = 0f32;
    for level in levels {
        for chunk in level.chunks(cap) {
            let center = (chunk.len() as f32 - 1.) / 2.;
            for (i, id) in chunk.iter().enumerate() {
                out.push((*id, [(i as f32 - center) * COL, y]));
            }
            y += BLOCK.y + 34.;
        }
        y += ROW - BLOCK.y - 34.;
    }
    (out, widest as f32 * COL)
}

fn star(levels: &[Vec<Uuid>]) -> (Vec<(Uuid, [f32; 2])>, f32) {
    use std::f32::consts::TAU;
    let mut radii = vec![0f32];
    for level in &levels[1..] {
        let last = *radii.last().expect("radius");
        // Obwód pierścienia mieści bloki obok siebie, a pierścienie nie nachodzą na siebie.
        radii.push((last + ROW * 1.3).max(level.len() as f32 * COL * 0.95 / TAU));
    }
    let outer = *radii.last().expect("radius");
    let mut out = Vec::new();
    for (k, level) in levels.iter().enumerate() {
        let n = level.len().max(1) as f32;
        for (i, id) in level.iter().enumerate() {
            let angle = -TAU / 4. + TAU * i as f32 / n + k as f32 * 0.35;
            out.push((
                *id,
                [
                    radii[k] * angle.cos() * 1.25,
                    outer * 0.75 + radii[k] * angle.sin() * 0.75,
                ],
            ));
        }
    }
    (out, outer * 2.5 + COL)
}

/// Wiersze eksportu CSV połączeń (z nagłówkiem).
pub(super) fn csv_rows(
    wires: &[Wire],
    name: impl Fn(Uuid) -> (String, String),
) -> Vec<Vec<String>> {
    let mut rows = vec![
        [
            "Od urządzenia",
            "Od IP",
            "Port od",
            "Do urządzenia",
            "Do IP",
            "Port do",
            "Typ",
            "Źródło",
            "Pewność",
        ]
        .map(String::from)
        .to_vec(),
    ];
    for w in wires {
        let (a, a_ip) = name(w.a);
        let (b, b_ip) = name(w.b);
        rows.push(vec![
            a,
            a_ip,
            w.a_port.clone(),
            b,
            b_ip,
            w.b_port.clone(),
            w.medium.short().into(),
            w.origin(),
            w.certainty().into(),
        ]);
    }
    rows
}

/// Edytor połączenia (okno modalne).
#[derive(Clone, Debug)]
pub(super) struct Draft {
    key: Option<WireKey>,
    a: Uuid,
    b: Uuid,
    a_port: String,
    b_port: String,
    medium: Medium,
    /// Porty wykryte automatycznie (dla połączeń wykrytych).
    found: Option<(String, String, &'static str)>,
}

/// Stan widoku mapy w aplikacji.
#[derive(Default)]
pub(super) struct Board {
    docs: BTreeMap<Uuid, Doc>,
    changed: BTreeSet<Uuid>,
    pan: Vec2,
    /// 0 = dopasuj do okna w następnej klatce.
    zoom: f32,
    connect: Option<Uuid>,
    draft: Option<Draft>,
    search: String,
    selected: Option<Uuid>,
    center: Option<Uuid>,
    neighbors: bool,
    all: bool,
    links: bool,
    ports: bool,
    ungrouped: bool,
    expanded: BTreeSet<Uuid>,
    review: Option<Uuid>,
}

enum Act {
    Move(Uuid, [f32; 2]),
    Drop(Uuid, [f32; 2]),
    Hide(Uuid),
    Connect(Uuid),
    Join(Uuid, Uuid),
    Open(Wire),
    Remove(WireKey),
    Focus(Uuid),
    Select(Uuid),
    Place(Uuid),
    Arrange(Arrange),
    Root(Option<Uuid>),
    Rearrange,
    Restore,
    New,
    Export,
}

/// Dane hosta do bloku: te same pola co kolumny listy hostów.
pub(super) struct Card<'a> {
    category: crate::model::Kind,
    name: &'a str,
    ip: &'a str,
    mac: &'a str,
    status: &'a str,
    detail: String,
    change: C,
}

fn card_of<'a>(row: &'a hosts::Row, p: &Palette) -> Card<'a> {
    let name = [&row.fields[5], &row.fields[4]]
        .into_iter()
        .find(|v| !v.is_empty())
        .map_or("—", String::as_str);
    let detail = [&row.fields[3], &row.fields[7]]
        .into_iter()
        .filter(|v| !v.is_empty())
        .map(String::as_str)
        .chain((!row.fields[8].is_empty()).then_some(row.fields[8].as_str()))
        .collect::<Vec<_>>()
        .join(" · ");
    Card {
        category: row.h.category,
        name,
        ip: &row.fields[1],
        mac: &row.fields[2],
        status: &row.fields[0],
        detail,
        change: [p.good, p.warn, p.bad, p.muted, p.muted][row.change],
    }
}

/// Krótka nazwa hosta do list połączeń: nazwa albo adres IP.
pub(super) fn short_name(row: &hosts::Row) -> String {
    [&row.fields[5], &row.fields[1], &row.fields[2]]
        .into_iter()
        .find(|v| !v.is_empty())
        .cloned()
        .unwrap_or_else(|| "—".into())
}

fn fit(ui: &Ui, text: &str, font: FontId, color: C, width: f32) -> Arc<egui::Galley> {
    let mut job = egui::text::LayoutJob::simple_singleline(text.to_owned(), font, color);
    job.wrap = egui::text::TextWrapping::truncate_at_width(width.max(8.));
    ui.painter().layout_job(job)
}

/// Rysuje blok hosta; ten sam wygląd w liście po lewej i na mapie.
fn paint_block(ui: &Ui, rect: Rect, c: &Card<'_>, p: &Palette, zoom: f32, state: (bool, bool)) {
    let (hovered, selected) = state;
    let painter = ui.painter();
    let accent = if selected {
        p.accent2
    } else if hovered {
        p.muted
    } else {
        p.border
    };
    let size = zoom.clamp(0.65, 1.3);
    if zoom < 0.38 {
        painter.circle_filled(
            rect.center(),
            8. * size,
            if selected { p.accent2 } else { c.change },
        );
        return;
    }
    painter.rect(
        rect,
        9. * size,
        if selected { p.raised } else { p.card },
        Stroke::new(if selected { 2. } else { 1. }, accent),
        egui::StrokeKind::Inside,
    );
    let center = rect.left_center() + vec2(23. * size, 0.);
    if zoom >= 0.58 {
        painter.circle_filled(center, 15. * size, p.bg);
        c.category
            .paint(ui, center, if selected { p.accent2 } else { p.text });
    }
    let left = rect.left() + if zoom >= 0.58 { 46. * size } else { 6. };
    let width = rect.right() - left - 12. * size;
    let clip = painter.with_clip_rect(rect.intersect(ui.clip_rect()));
    let line = |text: &str, font: FontId, color: C, dy: f32| {
        let g = fit(ui, text, font, color, width);
        clip.galley(pos2(left, rect.center().y + dy - g.size().y / 2.), g, color);
    };
    let ip = if c.ip.is_empty() { c.mac } else { c.ip };
    if zoom < 0.58 {
        line(
            if ip.is_empty() { c.name } else { ip },
            bold(10.),
            p.text,
            0.,
        );
    } else {
        let detail = zoom >= 0.92 && !c.detail.is_empty();
        line(
            c.name,
            bold((14. * size).max(11.)),
            p.text,
            if detail { -17. * size } else { -8. * size },
        );
        line(
            ip,
            FontId::monospace((12. * size).max(10.)),
            p.accent2,
            if detail { 0. } else { 10. * size },
        );
        if detail {
            line(
                &c.detail,
                FontId::proportional(11. * size),
                p.muted,
                17. * size,
            );
        }
    }
    if !c.status.is_empty() {
        clip.circle_filled(rect.right_top() + vec2(-9., 9.), 3., c.change);
    }
}

impl Board {
    /// Wszystkie mapy jako wpisy tabeli meta (zapis projektu pod nową nazwą).
    pub(super) fn entries(&self) -> Result<Vec<(String, String)>> {
        self.docs
            .iter()
            .filter(|(_, doc)| **doc != Doc::default())
            .map(|(id, doc)| Ok((format!("{META}{id}"), serde_json::to_string(doc)?)))
            .collect()
    }
}

impl App {
    /// Ręczne zmiany mapy bieżącego przeglądu (wczytywane z pliku przy pierwszym użyciu).
    pub(super) fn map_doc(&mut self) -> &mut Doc {
        let id = self
            .project
            .reviews
            .get(self.current)
            .map(|r| r.scan.id)
            .unwrap_or_default();
        let db = self.project.db.as_ref();
        self.board.docs.entry(id).or_insert_with(|| {
            db.and_then(|db| db.meta(&format!("{META}{id}")).ok().flatten())
                .and_then(|json| serde_json::from_str(&json).ok())
                .unwrap_or_default()
        })
    }

    /// Połączenia bieżącego przeglądu (wykryte z poprawkami i ręczne).
    pub(super) fn map_wires(&mut self) -> Vec<Wire> {
        let links = std::mem::take(&mut self.map.links);
        let out = wires(&links, self.map_doc());
        self.map.links = links;
        out
    }

    fn map_changed(&mut self) {
        if let Some(r) = self.project.reviews.get(self.current) {
            self.board.changed.insert(r.scan.id);
        }
        self.touch(|d| d.map = true);
    }

    /// Zapisuje zmienione mapy w tabeli meta pliku projektu.
    pub(super) fn save_maps(&mut self, all: bool) -> Result<()> {
        let changed = &self.board.changed;
        let Some(db) = self.project.db.as_mut() else {
            return Ok(());
        };
        for (id, doc) in &self.board.docs {
            if all || changed.contains(id) {
                db.set_meta(&format!("{META}{id}"), &serde_json::to_string(doc)?)?;
            }
        }
        self.board.changed.clear();
        self.dirty.map = false;
        Ok(())
    }

    /// Otwiera mapę z zaznaczonym hostem (z karty hosta w liście).
    pub(super) fn focus_map_result(&mut self, id: Uuid) {
        self.view = View::L2;
        self.map_panel = true;
        self.board.search = self
            .rows
            .iter()
            .find(|r| r.h.id == id)
            .map(|r| r.fields[1].clone())
            .unwrap_or_default();
        self.board.selected = Some(id);
        self.board.center = Some(id);
    }

    pub(super) fn show_on_map(&mut self, id: Uuid) {
        let doc = self.map_doc();
        let hidden = doc.hidden.remove(&id);
        if doc.added.insert(id) || hidden {
            self.map_changed();
        }
        self.board.selected = Some(id);
        self.board.center = Some(id);
        self.board.zoom = 0.;
        self.view = View::L2;
    }

    pub(super) fn reset_board(&mut self) {
        self.board = Board::default();
    }

    /// Lewy panel: kompaktowe bloki hostów do przeciągnięcia na mapę.
    pub(super) fn relations(&mut self, ui: &mut Ui, width: f32, height: f32) {
        let p = self.p;
        let wires = self.map_wires();
        let known = self.rows.iter().map(|r| r.h.id).collect::<BTreeSet<_>>();
        let mut on_map = placed(&wires, self.map_doc(), &known);
        if self.board.all || on_map.is_empty() {
            on_map = known.difference(&self.map_doc().hidden).copied().collect();
        }
        let mut acts = Vec::new();
        ui.scope(|ui| {
            ui.set_width(width);
            ui.set_min_height(height);
            ui.horizontal(|ui| {
                theme::heading(&p, ui, "Hosty");
                ui.label(
                    Text::new(format!("{} na mapie", on_map.len()))
                        .size(theme::UI_TEXT)
                        .color(p.muted),
                );
            });
            ui.add_space(3.);
            ui.add(
                egui::TextEdit::singleline(&mut self.board.search)
                    .min_size(vec2(0., theme::FIELD_H))
                    .margin(Margin::symmetric(8, 0))
                    .align(egui::Align2::LEFT_CENTER)
                    .desired_width(f32::INFINITY)
                    .hint_text("Szukaj: nazwa, IP, MAC, producent"),
            );
            ui.add_space(6.);
            let needle = self.board.search.trim().to_lowercase();
            let list = self
                .rows
                .iter()
                .filter(|r| needle.is_empty() || r.search.contains(&needle))
                .collect::<Vec<_>>();
            ui.spacing_mut().item_spacing.y = 6.;
            let block = vec2(ui.available_width(), 46.);
            ScrollArea::vertical()
                .id_salt("map-hosts")
                .auto_shrink([false, false])
                .show_rows(ui, block.y, list.len(), |ui, range| {
                    for row in &list[range] {
                        let id = row.h.id;
                        let c = card_of(row, &p);
                        let shown = on_map.contains(&id);
                        let response = ui
                            .dnd_drag_source(ui.scope_id().with(("drag", id)), id, |ui| {
                                let (rect, response) =
                                    ui.allocate_exact_size(block, Sense::click());
                                let selected = self.board.selected == Some(id);
                                if selected || response.hovered() {
                                    ui.painter().rect_filled(rect, 6., p.raised);
                                }
                                c.category.paint(
                                    ui,
                                    rect.left_center() + vec2(14., 0.),
                                    if shown { p.accent2 } else { p.muted },
                                );
                                let left = rect.left() + 34.;
                                let g = fit(
                                    ui,
                                    c.name,
                                    bold(theme::UI_TEXT),
                                    p.text,
                                    rect.width() - 52.,
                                );
                                ui.painter().galley(pos2(left, rect.top() + 5.), g, p.text);
                                let g = fit(
                                    ui,
                                    if c.ip.is_empty() { c.mac } else { c.ip },
                                    FontId::monospace(theme::UI_TEXT),
                                    p.muted,
                                    rect.width() - 52.,
                                );
                                ui.painter()
                                    .galley(pos2(left, rect.top() + 24.), g, p.muted);
                                if shown {
                                    ui.painter().circle_filled(
                                        rect.right_center() - vec2(8., 0.),
                                        3.,
                                        p.accent2,
                                    );
                                }
                                response
                            })
                            .inner;
                        let response = response.on_hover_text(if shown {
                            "Kliknij, aby pokazać na mapie."
                        } else {
                            "Dodaj do mapy (Enter) lub przeciągnij."
                        });
                        if response.clicked() {
                            self.board.center = Some(id);
                            acts.push(if shown {
                                Act::Select(id)
                            } else {
                                Act::Place(id)
                            });
                        }
                    }
                });
        });
        self.apply(acts, None);
    }

    /// Mapa: pasek narzędzi, płótno z blokami i połączeniami, lista połączeń.
    pub(super) fn l2(&mut self, ui: &mut Ui) {
        let wires = self.map_wires();
        let doc = self.map_doc().clone();
        let known = self.rows.iter().map(|r| r.h.id).collect::<BTreeSet<_>>();
        let scan = self.project.reviews[self.current].scan.id;
        if self.board.review != Some(scan) {
            if self.board.review.is_some() {
                self.board.selected = None;
                self.board.neighbors = false;
                self.board.connect = None;
                self.board.draft = None;
                self.board.expanded.clear();
            }
            self.board.review = Some(scan);
            self.board.zoom = 0.;
        }
        let mut acts = vec![];
        let mut on_map = placed(&wires, &doc, &known);
        if self.board.all || on_map.is_empty() {
            on_map = known.difference(&doc.hidden).copied().collect();
        }
        let selected = self.board.selected.filter(|id| on_map.contains(id));
        if selected.is_none() {
            self.board.neighbors = false;
        }
        let p = self.p;
        ui.horizontal_wrapped(|ui| {
            let mut how = doc.arrange;
            if theme::segmented(
                &p,
                ui,
                &mut how,
                &[
                    (Arrange::Tree, "Drzewo"),
                    (Arrange::Pyramid, "Piramida"),
                    (Arrange::Star, "Gwiazda"),
                ],
                254.,
            ) {
                acts.push(Act::Arrange(how));
            }
            if ui.add(ghost(&p, "+ Połączenie")).clicked() {
                acts.push(Act::New);
            }
            if ui
                .selectable_label(self.board.links, format!("Łącza  {}", wires.len()))
                .clicked()
            {
                self.board.links ^= true;
                self.board.zoom = 0.;
            }
            ui.menu_button("Widok", |ui| {
                if ui
                    .checkbox(&mut self.board.all, "Wszystkie hosty")
                    .changed()
                {
                    self.board.zoom = 0.;
                }
                ui.checkbox(&mut self.board.ports, "Etykiety portów");
                if ui
                    .checkbox(&mut self.board.ungrouped, "Rozwiń wszystkie grupy")
                    .changed()
                {
                    self.board.expanded.clear();
                    self.board.zoom = 0.;
                }
                if !self.board.expanded.is_empty() && ui.button("Zwiń grupy").clicked() {
                    self.board.expanded.clear();
                    self.board.zoom = 0.;
                    ui.close();
                }
                if ui
                    .button("Ułóż od nowa")
                    .on_hover_text("Usuwa ręczne pozycje i wybór korzenia")
                    .clicked()
                {
                    acts.push(Act::Rearrange);
                    ui.close();
                }
                if doc.edits.values().any(|e| e.removed)
                    && ui.button("Przywróć wykryte łącza").clicked()
                {
                    acts.push(Act::Restore);
                    ui.close();
                }
                if ui
                    .add_enabled(
                        self.can_export() && !wires.is_empty(),
                        Button::new("Eksport CSV"),
                    )
                    .clicked()
                {
                    acts.push(Act::Export);
                    ui.close();
                }
            });
        });
        if let Some(id) = selected {
            ui.horizontal_wrapped(|ui| {
                if let Some(row) = self.rows.iter().find(|r| r.h.id == id) {
                    ui.label(
                        Text::new(short_name(row))
                            .font(bold(theme::UI_TEXT))
                            .color(p.accent2),
                    );
                }
                if ui
                    .selectable_label(self.board.neighbors, "Tylko sąsiedzi")
                    .clicked()
                {
                    self.board.neighbors ^= true;
                    self.board.zoom = 0.;
                }
                if ui
                    .selectable_label(doc.root == Some(id), "Korzeń")
                    .on_hover_text("Ustaw początek układu automatycznego")
                    .clicked()
                {
                    acts.push(Act::Root((doc.root != Some(id)).then_some(id)));
                }
                if ui.add(ghost(&p, "Karta hosta")).clicked() {
                    acts.push(Act::Focus(id));
                }
                if ui.add(ghost(&p, "Połącz z…")).clicked() {
                    acts.push(Act::Connect(id));
                }
            });
            if self.board.neighbors {
                on_map = neighborhood(&on_map, &wires, id);
            }
        }
        let total = ui.available_height().max(120.);
        let list_h = if self.board.links {
            if total < 385. {
                total
            } else {
                (total * 0.38).clamp(166., 260.)
            }
        } else {
            0.
        };
        if total > list_h {
            self.canvas(
                ui,
                vec2(ui.available_width(), total - list_h - 8.),
                &wires,
                &doc,
                &on_map,
                &mut acts,
            );
        }
        if self.board.links {
            let filtered = wires
                .iter()
                .filter(|w| on_map.contains(&w.a) && on_map.contains(&w.b))
                .cloned()
                .collect::<Vec<_>>();
            self.wire_list(ui, list_h, &filtered, &mut acts);
        }
        let ctx = ui.ctx().clone();
        self.apply(acts, Some(&ctx));
        self.draft_window(&ctx);
    }

    #[allow(clippy::too_many_lines)]
    fn canvas(
        &mut self,
        ui: &mut Ui,
        size: Vec2,
        wires: &[Wire],
        doc: &Doc,
        on_map: &BTreeSet<Uuid>,
        acts: &mut Vec<Act>,
    ) {
        let p = self.p;
        let by_id = self
            .rows
            .iter()
            .map(|r| (r.h.id, r))
            .collect::<BTreeMap<_, _>>();
        let mut ids = on_map.iter().copied().collect::<Vec<_>>();
        ids.sort_by_key(|id| (by_id[id].address, *id));
        let pairs = wires.iter().map(|w| (w.a, w.b)).collect::<Vec<_>>();
        let groups =
            if doc.arrange == Arrange::Tree && !self.board.ungrouped && !self.board.neighbors {
                leaf_groups(&ids, &pairs, doc, &self.board)
            } else {
                BTreeMap::new()
            };
        let folded = groups
            .values()
            .flat_map(|(_, members)| members.iter().copied().skip(1))
            .collect::<BTreeSet<_>>();
        ids.retain(|id| !folded.contains(id));
        let mut points = arrange(&ids, &pairs, doc.arrange, doc.root);
        for (id, pin) in &doc.pins {
            if let Some(pt) = points.get_mut(id)
                && pin.iter().all(|v| v.is_finite())
            {
                *pt = *pin;
            }
        }
        let (rect, bg) = ui.allocate_exact_size(size, Sense::click_and_drag());
        let board = &mut self.board;
        if board.zoom <= 0. {
            fit_view(board, rect, &points);
        }
        if let Some(id) = board.center.take()
            && let Some(&[x, y]) = points.get(&id)
        {
            board.zoom = board.zoom.max(0.9);
            board.pan = -vec2(x, y) * board.zoom;
        }
        ui.painter().rect(
            rect,
            12.,
            p.surface,
            Stroke::new(1., p.border),
            egui::StrokeKind::Inside,
        );
        let painter = ui
            .painter()
            .with_clip_rect(rect.shrink(1.).intersect(ui.clip_rect()));
        // Delikatna siatka pomaga w orientacji przy przesuwaniu.
        let step = 60. * board.zoom;
        if step > 14. {
            let origin = rect.center() + board.pan;
            let mut x = origin.x - ((origin.x - rect.left()) / step).floor() * step;
            while x < rect.right() {
                let mut y = origin.y - ((origin.y - rect.top()) / step).floor() * step;
                while y < rect.bottom() {
                    painter.circle_filled(pos2(x, y), 1., p.border);
                    y += step;
                }
                x += step;
            }
        }
        let screen = |b: &Board, [x, y]: [f32; 2]| rect.center() + b.pan + vec2(x, y) * b.zoom;
        let world = |b: &Board, s: Pos2| {
            let v = (s - rect.center() - b.pan) / b.zoom;
            [v.x, v.y]
        };
        board.pan += bg.drag_delta() + keyboard_motion(&bg);
        if bg.contains_pointer()
            && let Some(ptr) = ui.ctx().pointer_hover_pos()
        {
            let (scroll, pinch) = ui.input(|i| (i.smooth_scroll_delta.y, i.zoom_delta()));
            let factor = pinch * (scroll * 0.0018).exp();
            if (factor - 1.).abs() > f32::EPSILON {
                zoom_at(board, rect, ptr, factor);
                ui.input_mut(|i| i.smooth_scroll_delta = Vec2::ZERO);
            }
        }
        if let Some(id) = bg.dnd_release_payload::<Uuid>()
            && let Some(ptr) = ui.ctx().pointer_interact_pos()
        {
            acts.push(Act::Drop(*id, world(board, ptr)));
        }
        if bg.dnd_hover_payload::<Uuid>().is_some() {
            painter.rect_stroke(
                rect.shrink(3.),
                10.,
                Stroke::new(2., p.accent2),
                egui::StrokeKind::Inside,
            );
        }
        if bg.clicked() {
            board.selected = None;
            board.connect = None;
            if board.neighbors {
                board.neighbors = false;
                board.zoom = 0.;
                ui.ctx().request_repaint();
            }
        }
        if ui.input(|i| i.key_pressed(Key::Escape)) {
            board.connect = None;
        }
        let half = BLOCK * board.zoom / 2.;
        let node_rect = |b: &Board, id: &Uuid| {
            points
                .get(id)
                .map(|pt| Rect::from_center_size(screen(b, *pt), half * 2.))
        };
        // Połączenia pod blokami.
        let mut labels = Vec::new();
        let mut parallel = BTreeMap::<(Uuid, Uuid), usize>::new();
        for w in wires {
            let (Some(ra), Some(rb)) = (node_rect(board, &w.a), node_rect(board, &w.b)) else {
                continue;
            };
            let grouped = groups.contains_key(&w.a) || groups.contains_key(&w.b);
            let pair = (w.a.min(w.b), w.a.max(w.b));
            let n = parallel.entry(pair).or_default();
            let shift = *n as f32 * 14. * board.zoom;
            *n += 1;
            let (a, b) = (ra.center(), rb.center());
            let dir = (b - a).normalized();
            let normal = vec2(-dir.y, dir.x);
            let (a, b) = (
                edge(ra, a, b) + normal * shift,
                edge(rb, b, a) + normal * shift,
            );
            let related = board.selected.is_none_or(|id| id == w.a || id == w.b);
            let color = if grouped {
                p.muted
            } else if related {
                w.medium.color(&p)
            } else {
                p.muted.gamma_multiply(0.38)
            };
            let route = if doc.arrange == Arrange::Tree
                && (ra.center().x - rb.center().x).abs() > BLOCK.x * board.zoom
            {
                let (left, right) = if ra.center().x < rb.center().x {
                    (ra, rb)
                } else {
                    (rb, ra)
                };
                let a = left.right_center() + vec2(0., shift);
                let b = right.left_center() + vec2(0., shift);
                let x = (a.x + b.x) / 2. + shift;
                vec![a, pos2(x, a.y), pos2(x, b.y), b]
            } else {
                vec![a, b]
            };
            let stroke = Stroke::new(if related { 1.8 } else { 1. }, color);
            if grouped {
                painter.extend(egui::Shape::dashed_line(&route, stroke, 4., 4.));
            } else {
                match w.confidence {
                    Some(Confidence::Probable) => {
                        painter.extend(egui::Shape::dashed_line(&route, stroke, 8., 5.))
                    }
                    Some(Confidence::Undetermined) => {
                        painter.extend(egui::Shape::dotted_line(&route, color, 6., 1.4))
                    }
                    _ => {
                        painter.add(egui::Shape::line(route.clone(), stroke));
                    }
                }
            }
            for at in [route[0], *route.last().unwrap()] {
                painter.circle_filled(at, 2.6, color);
            }
            if !grouped && (board.ports || related && board.selected.is_some()) {
                let end = *route.last().unwrap();
                let at = if route.len() > 2 {
                    end - vec2(54. * board.zoom, 11.)
                } else {
                    a + (b - a) * 0.5 - vec2(0., 10.)
                };
                labels.push((w, at));
            }
        }
        // Etykiety połączeń nad linią; kliknięcie otwiera edycję.
        if board.zoom >= 0.58 {
            for (w, at) in labels {
                let g = fit(
                    ui,
                    &w.label(),
                    FontId::proportional((11. * board.zoom.min(1.3)).max(10.)),
                    p.text,
                    if doc.arrange == Arrange::Tree {
                        100. * board.zoom
                    } else {
                        200.
                    },
                );
                let r = Rect::from_center_size(at, g.size() + vec2(10., 4.));
                if !rect.intersects(r) {
                    continue;
                }
                let id = ui.scope_id().with(("wire", format!("{:?}", w.key)));
                let response = ui
                    .interact(r.intersect(rect), id, Sense::click())
                    .on_hover_text(format!(
                        "{} · {} · {}",
                        w.label(),
                        w.origin(),
                        w.certainty()
                    ));
                painter.rect(
                    r,
                    r.height() / 2.,
                    if response.hovered() { p.raised } else { p.card },
                    Stroke::new(1., w.medium.color(&p)),
                    egui::StrokeKind::Inside,
                );
                painter.galley(r.center() - g.size() / 2., g, p.text);
                if response.clicked() {
                    acts.push(Act::Open(w.clone()));
                }
                response.context_menu(|ui| {
                    if ui.button("Edytuj połączenie").clicked() {
                        acts.push(Act::Open(w.clone()));
                    }
                    if ui.button("Usuń połączenie").clicked() {
                        acts.push(Act::Remove(w.key.clone()));
                    }
                });
            }
        }
        // Bloki hostów.
        for id in &ids {
            let Some(r) = node_rect(board, id) else {
                continue;
            };
            if !rect.intersects(r) {
                continue;
            }
            if let Some((parent, members)) = groups.get(id) {
                let response = ui
                    .interact(
                        r.intersect(rect),
                        ui.scope_id().with(("group", parent)),
                        Sense::click(),
                    )
                    .on_hover_text("Rozwiń grupę urządzeń");
                painter.rect(
                    r,
                    8.,
                    if response.hovered() { p.raised } else { p.card },
                    Stroke::new(1., p.accent2),
                    egui::StrokeKind::Inside,
                );
                let label = format!("+  {} urządzeń", members.len());
                let g = fit(ui, &label, bold(theme::UI_TEXT), p.accent2, r.width() - 8.);
                painter.galley(r.center() - g.size() / 2., g, p.accent2);
                if response.clicked() {
                    board.expanded.insert(*parent);
                    board.center = Some(*parent);
                    board.zoom = 0.;
                    ui.ctx().request_repaint();
                }
                continue;
            }
            let row = by_id[id];
            let response = ui
                .interact(
                    r.intersect(rect),
                    ui.scope_id().with(("node", id)),
                    Sense::click_and_drag(),
                )
                .on_hover_text(&row.tooltip);
            let motion = response.drag_delta() + keyboard_motion(&response);
            if motion != egui::Vec2::ZERO {
                let [x, y] = points[id];
                let d = motion / board.zoom;
                acts.push(Act::Move(*id, [x + d.x, y + d.y]));
            }
            if response.clicked() {
                match board.connect {
                    Some(from) if from != *id => acts.push(Act::Join(from, *id)),
                    _ => acts.push(Act::Select(*id)),
                }
            }
            if response.has_focus() && ui.input(|i| i.key_pressed(Key::Delete)) {
                acts.push(Act::Hide(*id));
            }
            if response.double_clicked() {
                acts.push(Act::Focus(*id));
            }
            response.context_menu(|ui| {
                if ui.button("Połącz z…").clicked() {
                    acts.push(Act::Connect(*id));
                    ui.close();
                }
                if ui.button("Pokaż w liście hostów").clicked() {
                    acts.push(Act::Focus(*id));
                    ui.close();
                }
                if ui.button("Usuń z mapy").clicked() {
                    acts.push(Act::Hide(*id));
                    ui.close();
                }
            });
            let c = card_of(row, &p);
            let selected = board.selected == Some(*id) || board.connect == Some(*id);
            let clip = ui.new_child(egui::UiBuilder::new().max_rect(rect));
            let mut clip = clip;
            clip.set_clip_rect(rect.shrink(1.).intersect(ui.clip_rect()));
            paint_block(&clip, r, &c, &p, board.zoom, (response.hovered(), selected));
        }
        if let Some(from) = board.connect
            && let Some(r) = node_rect(board, &from)
        {
            if let Some(ptr) = ui.ctx().pointer_hover_pos() {
                painter.extend(egui::Shape::dashed_line(
                    &[r.center(), ptr],
                    Stroke::new(1.6, p.accent2),
                    8.,
                    5.,
                ));
            }
            let g = fit(
                ui,
                "Kliknij urządzenie docelowe · Esc anuluje",
                bold(theme::UI_TEXT),
                p.accent_text,
                400.,
            );
            let r =
                Rect::from_min_size(rect.left_top() + vec2(12., 12.), g.size() + vec2(20., 10.));
            painter.rect_filled(r, r.height() / 2., p.accent);
            painter.galley(r.min + vec2(10., 5.), g, p.accent_text);
        }
        if ids.is_empty() {
            painter.text(
                rect.center(),
                egui::Align2::CENTER_CENTER,
                "Przeciągnij hosty z listy po lewej na mapę.\nPołączenia dodasz z menu bloku (prawy przycisk) albo przyciskiem „Dodaj połączenie”.",
                FontId::proportional(theme::UI_TEXT),
                p.muted,
            );
        }
        // Kontrolki powiększenia i legenda.
        let mut x = rect.right() - 10.;
        for (label, tip, what) in [
            ("Dopasuj", "Cała mapa w oknie", 0u8),
            ("−", "Oddal (kółko myszy)", 1),
            ("+", "Przybliż (kółko myszy)", 2),
        ] {
            let w = if what == 0 { 74. } else { 30. };
            let r = Rect::from_min_size(pos2(x - w, rect.top() + 10.), vec2(w, 30.));
            x -= w + 6.;
            let button = Button::new(Text::new(label).size(if what == 0 { 12.5 } else { 16. }))
                .fill(p.card)
                .stroke(Stroke::new(1., p.border))
                .corner_radius(15.);
            if ui.place(r, button).on_hover_text(tip).clicked() {
                match what {
                    0 => fit_view(board, rect, &points),
                    1 => zoom_at(board, rect, rect.center(), 1. / 1.25),
                    _ => zoom_at(board, rect, rect.center(), 1.25),
                }
            }
        }
        let legend = [
            ("━ ETH", p.accent2),
            ("━ FO", p.warn),
            ("┄ prawdopodobne", p.muted),
            ("··· nieustalone", p.muted),
        ];
        let mut x = rect.left() + 12.;
        for (text, color) in legend {
            let g = fit(ui, text, FontId::proportional(theme::UI_TEXT), color, 200.);
            let w = g.size().x;
            if x + w > rect.right() - 60. {
                break;
            }
            painter.galley(pos2(x, rect.bottom() - 24.), g, color);
            x += w + 14.;
        }
        painter.text(
            rect.right_bottom() - vec2(12., 10.),
            egui::Align2::RIGHT_BOTTOM,
            format!("{:.0}%", board.zoom * 100.),
            FontId::proportional(theme::UI_TEXT),
            p.muted,
        );
    }

    fn wire_list(&mut self, ui: &mut Ui, height: f32, wires: &[Wire], acts: &mut Vec<Act>) {
        let p = self.p;
        let by_id = self
            .rows
            .iter()
            .map(|r| (r.h.id, r))
            .collect::<BTreeMap<_, _>>();
        let name = |id: &Uuid| by_id.get(id).map_or_else(|| "—".into(), |r| short_name(r));
        let outer = ui.available_width();
        card(&p).inner_margin(Margin::same(12)).show(ui, |ui| {
            ui.set_width(outer - 26.);
            ui.set_height(height - 26.);
            ui.horizontal(|ui| {
                theme::heading(&p, ui, "Połączenia");
                ui.label(
                    Text::new(format!(
                        "{} · FDB pokazuje widoczność przez port, nie kabel",
                        wires.len()
                    ))
                    .size(theme::UI_TEXT)
                    .color(p.muted),
                );
            });
            ui.add_space(4.);
            const HEAD: [(&str, f32); 8] = [
                ("Od", 0.19),
                ("Port", 0.09),
                ("Do", 0.19),
                ("Port", 0.09),
                ("Typ", 0.05),
                ("Źródło", 0.15),
                ("Pewność", 0.11),
                ("", 0.13),
            ];
            let full = ui.available_width();
            let widths = HEAD.map(|(_, f)| full * f);
            let cell = |ui: &mut Ui, w: f32, text: &str, color: C, mono: bool| {
                let font = if mono {
                    FontId::monospace(theme::UI_TEXT)
                } else {
                    FontId::proportional(theme::UI_TEXT)
                };
                let (mut r, _) = ui.allocate_exact_size(vec2(w, 26.), Sense::hover());
                r.max.x -= 8.;
                theme::data_cell(ui, r, text, font, color);
            };
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 0.;
                for ((t, _), w) in HEAD.iter().zip(widths) {
                    cell(ui, w, &t.to_uppercase(), p.muted, false);
                }
            });
            if wires.is_empty() {
                ui.label(
                    Text::new(
                        "Brak połączeń. Dodaj je ręcznie albo włącz odczyt SNMP przełączników.",
                    )
                    .color(p.muted),
                );
            }
            ui.spacing_mut().interact_size.y = 27.;
            ScrollArea::vertical()
                .id_salt("wires")
                .auto_shrink([false, false])
                .show_rows(ui, 27., wires.len(), |ui, range| {
                    for w in &wires[range] {
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = 0.;
                            let port_color = |s: &str| if s.is_empty() { p.muted } else { p.text };
                            cell(ui, widths[0], &name(&w.a), p.text, false);
                            cell(ui, widths[1], port(&w.a_port), port_color(&w.a_port), true);
                            cell(ui, widths[2], &name(&w.b), p.text, false);
                            cell(ui, widths[3], port(&w.b_port), port_color(&w.b_port), true);
                            cell(ui, widths[4], w.medium.short(), w.medium.color(&p), false);
                            cell(ui, widths[5], &w.origin(), p.muted, false);
                            let tone = match w.confidence {
                                Some(Confidence::Confirmed) => p.good,
                                Some(Confidence::Probable) => p.warn,
                                Some(Confidence::Undetermined) => p.muted,
                                None => p.text,
                            };
                            cell(ui, widths[6], w.certainty(), tone, false);
                            ui.spacing_mut().item_spacing.x = 4.;
                            if ui
                                .add(
                                    egui::Button::new(Text::new("Edytuj").size(theme::UI_TEXT))
                                        .small(),
                                )
                                .clicked()
                            {
                                acts.push(Act::Open(w.clone()));
                            }
                            if ui
                                .add(
                                    egui::Button::new(Text::new("Usuń").size(theme::UI_TEXT))
                                        .small(),
                                )
                                .clicked()
                            {
                                acts.push(Act::Remove(w.key.clone()));
                            }
                        });
                    }
                });
        });
    }

    fn apply(&mut self, acts: Vec<Act>, ctx: Option<&egui::Context>) {
        for act in acts {
            match act {
                Act::Move(id, at) => {
                    self.map_doc().pins.insert(id, at);
                    self.map_changed();
                }
                Act::Drop(id, at) => {
                    let doc = self.map_doc();
                    doc.hidden.remove(&id);
                    doc.added.insert(id);
                    doc.pins.insert(id, at);
                    self.board.selected = Some(id);
                    self.map_changed();
                }
                Act::Hide(id) => {
                    if self.board.selected == Some(id) {
                        self.board.selected = None;
                        self.board.neighbors = false;
                    }
                    let doc = self.map_doc();
                    doc.added.remove(&id);
                    doc.pins.remove(&id);
                    doc.hidden.insert(id);
                    self.map_changed();
                }
                Act::Connect(id) => self.board.connect = Some(id),
                Act::Join(a, b) => {
                    self.board.connect = None;
                    self.board.draft = Some(Draft {
                        key: None,
                        a,
                        b,
                        a_port: String::new(),
                        b_port: String::new(),
                        medium: Medium::Eth,
                        found: None,
                    });
                }
                Act::New => {
                    let first = self.board.selected.or(self.rows.first().map(|r| r.h.id));
                    if let Some(a) = first {
                        let b = self
                            .rows
                            .iter()
                            .map(|r| r.h.id)
                            .find(|id| *id != a)
                            .unwrap_or(a);
                        self.board.draft = Some(Draft {
                            key: None,
                            a,
                            b,
                            a_port: String::new(),
                            b_port: String::new(),
                            medium: Medium::Eth,
                            found: None,
                        });
                    }
                }
                Act::Open(w) => {
                    let found = match &w.key {
                        WireKey::Found(k) => self
                            .map
                            .links
                            .iter()
                            .find(|l| key(l) == *k)
                            .map(|l| (l.a_port.clone(), l.b_port.clone(), w.source)),
                        WireKey::Manual(_) => None,
                    };
                    self.board.draft = Some(Draft {
                        key: Some(w.key),
                        a: w.a,
                        b: w.b,
                        a_port: w.a_port,
                        b_port: w.b_port,
                        medium: w.medium,
                        found,
                    });
                }
                Act::Remove(k) => {
                    remove(self.map_doc(), &k);
                    self.map_changed();
                }
                Act::Focus(id) => {
                    self.table_state.focus(id);
                    self.view = View::L3;
                    self.filters.clear();
                }
                Act::Place(id) => self.show_on_map(id),
                Act::Select(id) => {
                    self.board.selected = Some(id);
                    if self.board.neighbors {
                        self.board.zoom = 0.;
                    }
                    if let Some(ctx) = ctx {
                        ctx.request_repaint();
                    }
                }
                Act::Root(id) => {
                    self.map_doc().root = id;
                    self.board.zoom = 0.;
                    self.map_changed();
                }
                Act::Arrange(how) => {
                    let doc = self.map_doc();
                    doc.arrange = how;
                    self.board.zoom = 0.;
                    self.map_changed();
                }
                Act::Rearrange => {
                    self.map_doc().root = None;
                    self.map_doc().pins.clear();
                    self.board.zoom = 0.;
                    self.map_changed();
                }
                Act::Restore => {
                    for e in self.map_doc().edits.values_mut() {
                        e.removed = false;
                    }
                    self.map_changed();
                }
                Act::Export => self.action(Self::links_csv),
            }
        }
    }

    fn links_csv(&mut self) -> Result<()> {
        let wires = self.map_wires();
        let by_id = self
            .rows
            .iter()
            .map(|r| (r.h.id, r))
            .collect::<BTreeMap<_, _>>();
        let rows = csv_rows(&wires, |id| {
            by_id.get(&id).map_or_else(
                || ("—".into(), String::new()),
                |r| (short_name(r), r.fields[1].clone()),
            )
        });
        let bytes = reports::offline::encode(rows)?;
        let name = self.export_name("Polaczenia");
        self.export(&name, "csv", &bytes)
    }

    fn draft_window(&mut self, ctx: &egui::Context) {
        let Some(mut d) = self.board.draft.take() else {
            return;
        };
        let p = self.p;
        let names = self
            .rows
            .iter()
            .map(|r| (r.h.id, format!("{} · {}", short_name(r), r.fields[1])))
            .collect::<Vec<_>>();
        let label = |id: Uuid| {
            names
                .iter()
                .find(|(i, _)| *i == id)
                .map_or_else(|| "—".to_owned(), |(_, n)| n.clone())
        };
        let mut keep = true;
        let mut save = false;
        let mut delete = false;
        let title = if d.key.is_some() {
            "Połączenie"
        } else {
            "Nowe połączenie"
        };
        let close = dialog::show(
            ctx,
            p,
            egui::Id::unique("map-wire"),
            chrome::Icon::Network,
            title,
            488.,
            |ui| {
                if let Some((_, _, src)) = &d.found {
                    ui.label(
                        Text::new(format!(
                            "Wykryte automatycznie ({src}). Puste pole portu oznacza port nieustalony: wpisz go ręcznie."
                        ))
                        .size(theme::UI_TEXT)
                        .color(p.muted),
                    );
                }
                egui::Grid::new("wire-grid")
                    .num_columns(2)
                    .spacing(vec2(10., 8.))
                    .show(ui, |ui| {
                        let manual = d.found.is_none();
                        for side in 0..2 {
                            let (id, value, found) = if side == 0 {
                                (&mut d.a, &mut d.a_port, d.found.as_ref().map(|f| &f.0))
                            } else {
                                (&mut d.b, &mut d.b_port, d.found.as_ref().map(|f| &f.1))
                            };
                            ui.label(
                                Text::new(if side == 0 {
                                    "Od urządzenia"
                                } else {
                                    "Do urządzenia"
                                })
                                .size(theme::UI_TEXT)
                                .color(p.muted),
                            );
                            if manual {
                                egui::ComboBox::from_id_salt(("wire-host", side))
                                    .width(320.)
                                    .selected_text(label(*id))
                                    .show_ui(ui, |ui| {
                                        for (i, n) in &names {
                                            ui.selectable_value(id, *i, n);
                                        }
                                    });
                            } else {
                                ui.label(Text::new(label(*id)).color(p.text));
                            }
                            ui.end_row();
                            ui.label(
                                Text::new("Port fizyczny")
                                    .size(theme::UI_TEXT)
                                    .color(p.muted),
                            );
                            let hint = match found {
                                Some(f) if !f.trim().is_empty() => format!("wykryto: {f}"),
                                Some(_) => "nie wykryto, wpisz np. Gi0/1".into(),
                                None => "np. Gi0/1, eth0, X1".into(),
                            };
                            ui.add(
                                egui::TextEdit::singleline(value)
                                    .min_size(vec2(0., theme::FIELD_H))
                                    .margin(Margin::symmetric(8, 0))
                                    .align(egui::Align2::LEFT_CENTER)
                                    .desired_width(320.)
                                    .hint_text(hint),
                            );
                            ui.end_row();
                        }
                        ui.label(Text::new("Typ").size(theme::UI_TEXT).color(p.muted));
                        theme::segmented(
                            &p,
                            ui,
                            &mut d.medium,
                            &[
                                (Medium::Eth, "Ethernet (ETH)"),
                                (Medium::Fo, "Światłowód (FO)"),
                            ],
                            320.,
                        );
                        ui.end_row();
                    });
                if d.a == d.b {
                    dialog::note(ui, p, "Wybierz dwa różne urządzenia.");
                }
                ui.separator();
                ui.horizontal(|ui| {
                    if d.key.is_some() && ui.add(ghost(&p, "Usuń połączenie")).clicked() {
                        delete = true;
                    }
                    ui.with_layout(Flow::right_to_left(Align::Center), |ui| {
                        save = ui.add_enabled(d.a != d.b, primary(&p, "Zapisz")).clicked();
                        keep = !ui.add(ghost(&p, "Anuluj")).clicked();
                    });
                });
            },
        );
        if close {
            return;
        }
        if save {
            store_draft(self.map_doc(), &d);
            self.map_changed();
        } else if delete {
            if let Some(k) = &d.key {
                remove(self.map_doc(), k);
                self.map_changed();
            }
        } else if keep {
            self.board.draft = Some(d);
        }
    }
}

/// Only collapse single-link leaves. A group never changes the stored wires or CSV.
fn leaf_groups(
    ids: &[Uuid],
    pairs: &[(Uuid, Uuid)],
    doc: &Doc,
    board: &Board,
) -> BTreeMap<Uuid, (Uuid, Vec<Uuid>)> {
    let mut neighbors = ids
        .iter()
        .map(|&id| (id, Vec::new()))
        .collect::<BTreeMap<_, _>>();
    for &(a, b) in pairs {
        if a != b && neighbors.contains_key(&a) && neighbors.contains_key(&b) {
            neighbors.get_mut(&a).unwrap().push(b);
            neighbors.get_mut(&b).unwrap().push(a);
        }
    }
    let mut sets = BTreeMap::<Uuid, Vec<Uuid>>::new();
    for &id in ids {
        if let [parent] = neighbors[&id].as_slice()
            && !board.expanded.contains(parent)
            && !doc.pins.contains_key(&id)
            && ![doc.root, board.selected, board.center, board.connect].contains(&Some(id))
        {
            sets.entry(*parent).or_default().push(id);
        }
    }
    sets.into_iter()
        .filter(|(_, v)| v.len() >= 5)
        .map(|(parent, v)| (v[0], (parent, v)))
        .collect()
}

fn neighborhood(known: &BTreeSet<Uuid>, wires: &[Wire], id: Uuid) -> BTreeSet<Uuid> {
    wires
        .iter()
        .filter(|w| w.a == id || w.b == id)
        .flat_map(|w| [w.a, w.b])
        .chain([id])
        .filter(|i| known.contains(i))
        .collect()
}

fn remove(doc: &mut Doc, k: &WireKey) {
    match k {
        WireKey::Found(k) => doc.edits.entry(k.clone()).or_default().removed = true,
        WireKey::Manual(id) => doc.edges.retain(|e| e.id != *id),
    }
}

fn store_draft(doc: &mut Doc, d: &Draft) {
    let (a_port, b_port) = (d.a_port.trim().to_owned(), d.b_port.trim().to_owned());
    match &d.key {
        Some(WireKey::Found(k)) => {
            let (fa, fb) = d
                .found
                .as_ref()
                .map(|f| (f.0.trim(), f.1.trim()))
                .unwrap_or_default();
            let edit = Edit {
                a_port: if a_port == fa { String::new() } else { a_port },
                b_port: if b_port == fb { String::new() } else { b_port },
                medium: d.medium,
                removed: false,
            };
            if edit == Edit::default() {
                doc.edits.remove(k);
            } else {
                doc.edits.insert(k.clone(), edit);
            }
        }
        Some(WireKey::Manual(id)) => {
            if let Some(e) = doc.edges.iter_mut().find(|e| e.id == *id) {
                *e = Edge {
                    id: *id,
                    a: d.a,
                    a_port,
                    b: d.b,
                    b_port,
                    medium: d.medium,
                };
            }
        }
        None => {
            doc.added.extend([d.a, d.b]);
            doc.hidden.remove(&d.a);
            doc.hidden.remove(&d.b);
            doc.edges.push(Edge {
                id: Uuid::new_v4(),
                a: d.a,
                a_port,
                b: d.b,
                b_port,
                medium: d.medium,
            });
        }
    }
}

/// Punkt na krawędzi prostokąta `r` na odcinku od jego środka `from` do `to`.
fn edge(r: Rect, from: Pos2, to: Pos2) -> Pos2 {
    let d = to - from;
    if d.length_sq() < 1. {
        return from;
    }
    let tx = if d.x.abs() > f32::EPSILON {
        (r.width() / 2.) / d.x.abs()
    } else {
        f32::INFINITY
    };
    let ty = if d.y.abs() > f32::EPSILON {
        (r.height() / 2.) / d.y.abs()
    } else {
        f32::INFINITY
    };
    from + d * tx.min(ty).min(1.)
}

fn zoom_at(b: &mut Board, rect: Rect, at: Pos2, factor: f32) {
    let old = b.zoom.max(0.01);
    let new = (old * factor).clamp(*ZOOM.start(), *ZOOM.end());
    let offset = at - rect.center();
    b.pan = offset - (offset - b.pan) * (new / old);
    b.zoom = new;
}

fn fit_view(b: &mut Board, rect: Rect, points: &BTreeMap<Uuid, [f32; 2]>) {
    if points.is_empty() {
        b.zoom = 1.;
        b.pan = Vec2::ZERO;
        return;
    }
    let (mut min, mut max) = (vec2(f32::MAX, f32::MAX), vec2(f32::MIN, f32::MIN));
    for [x, y] in points.values() {
        min = min.min(vec2(*x, *y) - BLOCK / 2.);
        max = max.max(vec2(*x, *y) + BLOCK / 2.);
    }
    let size = (max - min) + vec2(64., 110.);
    let zoom = (rect.width() / size.x)
        .min(rect.height() / size.y)
        .clamp(*ZOOM.start(), 1.25);
    b.zoom = zoom;
    b.pan = -((min + max) / 2.) * zoom + vec2(0., 6.);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids(n: u128) -> Vec<Uuid> {
        (1..=n).map(Uuid::from_u128).collect()
    }

    fn link(a: Uuid, b: Uuid, kind: LinkKind, pa: &str, pb: &str) -> Link {
        Link {
            a_host: a,
            a_port: pa.into(),
            b_host: b,
            b_port: pb.into(),
            kind,
            confidence: Confidence::Confirmed,
        }
    }

    #[test]
    fn pyramid_puts_the_most_connected_device_on_top() {
        let n = ids(5);
        let pairs = [(n[1], n[0]), (n[1], n[2]), (n[1], n[3]), (n[3], n[4])];
        let pos = arrange(&n, &pairs, Arrange::Pyramid, None);
        assert_eq!(pos.len(), 5);
        let top = pos[&n[1]][1];
        assert!(pos.values().all(|p| p[1] >= top));
        assert!(pos[&n[0]][1] > top && pos[&n[4]][1] > pos[&n[3]][1]);
        // Bez nakładania się bloków.
        let all = pos.values().collect::<Vec<_>>();
        for (i, a) in all.iter().enumerate() {
            for b in &all[i + 1..] {
                assert!((a[0] - b[0]).abs() >= BLOCK.x || (a[1] - b[1]).abs() >= BLOCK.y);
            }
        }
    }

    #[test]
    fn star_surrounds_the_hub_and_keeps_blocks_apart() {
        let n = ids(9);
        let pairs = n[1..].iter().map(|b| (n[0], *b)).collect::<Vec<_>>();
        let pos = arrange(&n, &pairs, Arrange::Star, None);
        let hub = pos[&n[0]];
        for id in &n[1..] {
            let d = vec2(pos[id][0] - hub[0], pos[id][1] - hub[1]);
            assert!(d.x.abs() >= BLOCK.x || d.y.abs() >= BLOCK.y, "{d:?}");
        }
        let all = pos.values().collect::<Vec<_>>();
        for (i, a) in all.iter().enumerate() {
            for b in &all[i + 1..] {
                assert!((a[0] - b[0]).abs() >= BLOCK.x * 0.9 || (a[1] - b[1]).abs() >= BLOCK.y);
            }
        }
    }

    #[test]
    fn lonely_hosts_and_separate_parts_get_their_own_place() {
        let n = ids(5);
        let pos = arrange(&n, &[(n[0], n[1]), (n[2], n[3])], Arrange::Pyramid, None);
        assert_eq!(pos.len(), 5);
        assert!(pos[&n[4]][1] > pos[&n[1]][1]);
        assert!(pos[&n[2]][0] > pos[&n[0]][0]);
    }

    #[test]
    fn manual_ports_media_and_links_survive_a_save() {
        let n = ids(3);
        let found = vec![
            link(n[0], n[1], LinkKind::Lldp, "Gi0/1", ""),
            link(n[0], n[2], LinkKind::Fdb, "Gi0/2", ""),
        ];
        let mut doc = Doc::default();
        let w = wires(&found, &doc);
        assert_eq!(w.len(), 2);
        assert_eq!(w[0].label(), "Gi0/1 ↔ ? · ETH");
        // Port nieustalony wpisany ręcznie i zmiana na światłowód.
        store_draft(
            &mut doc,
            &Draft {
                key: Some(w[0].key.clone()),
                a: n[0],
                b: n[1],
                a_port: "Gi0/1".into(),
                b_port: "X1".into(),
                medium: Medium::Fo,
                found: Some(("Gi0/1".into(), String::new(), "LLDP")),
            },
        );
        remove(&mut doc, &w[1].key);
        store_draft(
            &mut doc,
            &Draft {
                key: None,
                a: n[1],
                b: n[2],
                a_port: " 1 ".into(),
                b_port: "2".into(),
                medium: Medium::Eth,
                found: None,
            },
        );
        let json = serde_json::to_string(&doc).unwrap();
        let doc: Doc = serde_json::from_str(&json).unwrap();
        let w = wires(&found, &doc);
        assert_eq!(w.len(), 2);
        assert_eq!(w[0].label(), "Gi0/1 ↔ X1 · FO");
        assert_eq!(w[0].origin(), "LLDP · port wpisany ręcznie");
        assert_eq!((w[1].source, w[1].a_port.as_str()), ("Ręczne", "1"));
        assert!(doc.added.contains(&n[2]));
        // Stary plik bez mapy: pusty dokument.
        let empty: Doc = serde_json::from_str("{}").unwrap();
        assert_eq!(empty, Doc::default());
    }

    #[test]
    fn hidden_hosts_leave_the_map_but_not_the_list() {
        let n = ids(3);
        let found = vec![link(n[0], n[1], LinkKind::Lldp, "1", "2")];
        let mut doc = Doc::default();
        doc.added.insert(n[2]);
        let known = n.iter().copied().collect();
        let w = wires(&found, &doc);
        assert_eq!(placed(&w, &doc, &known).len(), 3);
        doc.hidden.insert(n[1]);
        assert_eq!(
            placed(&w, &doc, &known),
            [n[0], n[2]].into_iter().collect::<BTreeSet<_>>()
        );
        assert_eq!(wires(&found, &doc).len(), 1);
    }

    #[test]
    fn csv_lists_both_ends_ports_type_and_source() {
        let n = ids(2);
        let doc = Doc {
            edges: vec![Edge {
                id: Uuid::nil(),
                a: n[0],
                a_port: "Gi0/1".into(),
                b: n[1],
                b_port: String::new(),
                medium: Medium::Fo,
            }],
            ..Default::default()
        };
        let rows = csv_rows(&wires(&[], &doc), |id| {
            (
                format!("host{}", id.as_u128()),
                format!("10.0.0.{}", id.as_u128()),
            )
        });
        assert_eq!(rows[0][0], "Od urządzenia");
        assert_eq!(
            rows[1],
            [
                "host1", "10.0.0.1", "Gi0/1", "host2", "10.0.0.2", "", "FO", "Ręczne", "ręczne"
            ]
        );
    }

    #[test]
    fn zoom_keeps_the_point_under_the_cursor() {
        let mut b = Board {
            zoom: 1.,
            ..Default::default()
        };
        let rect = Rect::from_min_size(Pos2::ZERO, vec2(800., 600.));
        let at = pos2(600., 200.);
        let before = (at - rect.center() - b.pan) / b.zoom;
        zoom_at(&mut b, rect, at, 1.5);
        let after = (at - rect.center() - b.pan) / b.zoom;
        assert!((before - after).length() < 0.01);
        zoom_at(&mut b, rect, at, 100.);
        assert!((b.zoom - ZOOM.end()).abs() < f32::EPSILON);
    }

    impl App {
        pub(in crate::ui) fn board_fit(&mut self) {
            self.board.zoom = 0.;
        }

        pub(in crate::ui) fn board_demo_draft(&mut self) {
            let w = self.map_wires();
            if let Some(w) = w.into_iter().next() {
                self.apply(vec![Act::Open(w)], None);
            }
        }
    }

    #[test]
    fn sample_map_renders_edits_and_keeps_changes_in_memory() {
        let ctx = egui::Context::default();
        let mut app = App::default();
        app.show_sample().unwrap();
        app.jump(1);
        app.view = View::L2;
        for size in [vec2(1366., 768.), vec2(1040., 640.), vec2(800., 600.)] {
            app.board_fit();
            let mut out = ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, size)),
                    ..Default::default()
                },
                |ui| app.shell(ui),
            );
            out.textures_delta.clear();
            assert!(app.board.zoom > 0.);
        }
        app.board_demo_draft();
        let mut d = app.board.draft.take().expect("editor");
        d.b_port = "X9".into();
        d.medium = Medium::Fo;
        store_draft(app.map_doc(), &d);
        app.map_changed();
        assert!(app.dirty.map);
        let w = app.map_wires();
        assert!(w.iter().any(|w| w.b_port == "X9" && w.medium == Medium::Fo));
        // Pokazanie hosta z karty dodaje go do mapy.
        let lonely = app.rows.last().unwrap().h.id;
        app.show_on_map(lonely);
        assert_eq!(app.view, View::L2);
        assert!(app.map_doc().added.contains(&lonely));
        assert_eq!(app.board.entries().unwrap().len(), 1);
    }

    #[test]
    fn keyboard_map_changes_survive_reopening() -> Result<()> {
        let d = tempfile::tempdir()?;
        let path = d.path().join("map.nexora");
        let mut app = App::default();
        app.show_sample()?;
        let r = &app.project.reviews[app.current];
        let mut db = Store::create(&path, "Test")?;
        db.save_scan(&r.scan, &r.hosts)?;
        drop(db);
        app.open(path.clone())?;
        let id = app.rows[0].h.id;
        app.apply(vec![Act::Place(id), Act::Move(id, [72., 85.])], None);
        app.flush()?;
        drop(app);
        let mut reopened = App::default();
        reopened.open(path)?;
        assert_eq!(reopened.map_doc().pins.get(&id), Some(&[72., 85.]));
        reopened.apply(vec![Act::Hide(id)], None);
        reopened.flush()?;
        drop(reopened);
        let mut hidden = App::default();
        hidden.open(d.path().join("map.nexora"))?;
        assert!(hidden.map_doc().hidden.contains(&id));
        assert!(hidden.rows.iter().any(|r| r.h.id == id));
        Ok(())
    }

    #[test]
    fn tree_groups_only_single_link_leaves_and_preserves_pins() {
        let n = ids(10);
        let mut pairs = n[1..].iter().map(|&v| (n[0], v)).collect::<Vec<_>>();
        pairs.push((n[1], n[2]));
        let mut doc = Doc::default();
        doc.pins.insert(n[3], [50., 80.]);
        let groups = leaf_groups(&n, &pairs, &doc, &Board::default());
        let (_, members) = groups.values().next().unwrap();
        assert_eq!(members, &n[4..]);
        let coords = arrange(&n, &pairs, Arrange::Tree, Some(n[2]));
        assert_eq!(coords.len(), n.len());
        assert!(coords[&n[2]][0] < coords[&n[0]][0]);
        for (i, id) in n.iter().enumerate() {
            for other in &n[i + 1..] {
                let (a, b) = (coords[id], coords[other]);
                assert!((a[0] - b[0]).abs() >= BLOCK.x || (a[1] - b[1]).abs() >= BLOCK.y);
            }
        }
    }
}
