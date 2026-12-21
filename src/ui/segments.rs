//! Segment skanu, bieżący przegląd (wizyta) i edycja segmentów projektu.

use super::*;
use crate::segments::{self as seg, Proposal, Segment, SegmentKind};
use crate::visits::{self, Purpose, Visit};

/// Wizyta bez skanu przez dobę zamyka się sama, aby skan po tygodniu nie dopisał się
/// do starego przeglądu, gdy ktoś zapomniał go zamknąć.
const VISIT_IDLE: i64 = 24 * 3600;

#[derive(Default)]
pub(super) struct SegmentState {
    /// Potwierdzenie zgody właściciela sieci (D3): okno, stan w sesji i numer zlecenia.
    pub consent_dialog: bool,
    pub consent_given: bool,
    pub consent_at: Option<i64>,
    pub order_no: String,
    /// Segmenty planowane przez wybrany szablon dla nowej wizyty.
    pub planned: Vec<Uuid>,
    pub template_id: Option<String>,
    /// Segment wybrany ręcznie; `None` oznacza propozycję.
    pub pick: Option<Uuid>,
    pub proposal: Option<Proposal>,
    /// Karta i liczba segmentów, dla których policzono propozycję.
    proposed_for: Option<(String, usize)>,
    pub attachment: String,
    pub editor: bool,
    pub purpose: Purpose,
    pub visit_name: String,
    /// Wznowienie przerwanego skanu: dopisz do bieżącego przeglądu w tym samym segmencie.
    pub resume: bool,
    /// Zakresy pominięte w bieżącym skanie (brak trasy z karty).
    pub skipped: Vec<String>,
    /// Inne adresacje zauważone w ostatnim skanie.
    pub foreign: Vec<(std::net::IpAddr, String)>,
}

impl App {
    /// Propozycja segmentu dla wybranej karty (liczona przy zmianie karty lub listy).
    pub(super) fn segment_proposal(&mut self) -> Option<&Proposal> {
        let card = self.cards.get(self.card)?;
        let key = (card.guid.clone(), self.project.segments.len());
        if self.segment.proposed_for.as_ref() != Some(&key) {
            let gateway_mac = gateway_mac(card);
            self.segment.proposal = Some(seg::propose(
                card,
                gateway_mac.as_deref(),
                &self.project.segments,
            ));
            self.segment.proposed_for = Some(key);
        }
        self.segment.proposal.as_ref()
    }

    /// Segment, do którego trafi następny skan (bez tworzenia nowego).
    pub(super) fn chosen_segment(&mut self) -> (Uuid, String, Option<String>) {
        if let Some(id) = self.segment.pick
            && self.project.segments.iter().any(|s| s.id == id)
        {
            return (id, seg::name_of(&self.project.segments, id), None);
        }
        match self.segment_proposal().cloned() {
            Some(Proposal::Existing { id, warning }) => {
                (id, seg::name_of(&self.project.segments, id), warning)
            }
            Some(Proposal::New(s)) => (s.id, format!("{} (nowy)", s.name), None),
            None => (seg::MAIN, seg::MAIN_NAME.into(), None),
        }
    }

    /// Ustala segment skanu przy zapisie; nowy segment z propozycji trafia do projektu.
    pub(super) fn take_segment(&mut self) -> Uuid {
        if self.cards.is_empty() && self.segment.pick.is_none() {
            return seg::MAIN;
        }
        let (id, _, _) = self.chosen_segment();
        if !self.project.segments.iter().any(|s| s.id == id) {
            if let Some(Proposal::New(s)) = self.segment.proposal.clone()
                && s.id == id
            {
                self.project.segments.push(s);
            } else {
                return seg::MAIN;
            }
        }
        self.segment.pick = Some(id);
        id
    }

    /// Dopisuje skan do otwartej wizyty albo zakłada nową.
    pub(super) fn attach_to_visit(&mut self, scan: Uuid, started: i64, segment: Uuid) {
        let visits = &mut self.project.visits;
        if let Some(i) = visits::current_open(visits) {
            let last = visits[i]
                .scans
                .iter()
                .filter_map(|id| self.project.scans.iter().find(|r| r.scan.id == *id))
                .map(|r| r.scan.finished.unwrap_or(r.scan.started))
                .max()
                .unwrap_or(visits[i].started);
            // Ponowny skan tego samego segmentu zaczyna nowy przegląd, aby oba skany
            // można było porównać; do bieżącego dopisują się tylko inne segmenty.
            let same_segment = visits[i].scans.iter().any(|s| {
                self.project
                    .scan_segments
                    .get(s)
                    .copied()
                    .unwrap_or(seg::MAIN)
                    == segment
            });
            if started - last > VISIT_IDLE || (same_segment && !self.segment.resume) {
                visits[i].closed = Some(last);
            }
        }
        let i = match visits::current_open(visits) {
            Some(i) => i,
            None => {
                let name = if self.segment.visit_name.trim().is_empty() {
                    format!("Przegląd {}", local(started))
                } else {
                    self.segment.visit_name.trim().to_owned()
                };
                let mut v = Visit::new(name, self.segment.purpose, started);
                v.planned_segments = std::mem::take(&mut self.segment.planned);
                v.template_id = self.segment.template_id.take();
                v.meta.operator.clone_from(&self.operator);
                visits.push(v);
                visits.len() - 1
            }
        };
        let v = &mut visits[i];
        if self.segment.consent_given && !v.meta.consent {
            v.meta.consent = true;
            v.meta.consent_at = self.segment.consent_at;
        }
        if v.meta.order_no.is_empty() {
            v.meta.order_no = self.segment.order_no.trim().to_owned();
        }
        if v.meta.app_version.is_empty() {
            v.meta.app_version = env!("CARGO_PKG_VERSION").to_owned();
        }
        if v.meta.client.is_empty() {
            v.meta.client.clone_from(&self.project.site);
        }
        v.scans.push(scan);
        if !v.planned_segments.is_empty() && !v.planned_segments.contains(&segment) {
            v.planned_segments.push(segment);
        }
        let note = self.segment.attachment.trim();
        if !note.is_empty() {
            v.meta.scans.entry(scan).or_default().attachment = note.to_owned();
        }
        self.project.scan_segments.insert(scan, segment);
        self.segment.resume = false;
    }

    /// Czy przed skanem trzeba zapytać o zgodę właściciela sieci (raz na wizytę).
    pub(super) fn consent_needed(&self) -> bool {
        !self.segment.consent_given && !self.open_visit().is_some_and(|v| v.meta.consent)
    }

    /// Okno potwierdzenia zgody. Po zatwierdzeniu skan rusza bez dalszych pytań.
    pub(super) fn consent_window(&mut self, ctx: &egui::Context) {
        if !self.segment.consent_dialog {
            return;
        }
        let p = self.p;
        let mut accept = false;
        let mut cancel = false;
        let close = dialog::show(
            ctx,
            p,
            egui::Id::unique("consent-dialog"),
            chrome::Icon::Scan,
            "Zgoda na badanie sieci",
            450.,
            |ui| {
                ui.label(
                Text::new(
                    "Skan wysyła pakiety do urządzeń w badanej sieci. Wykonuj go tylko za zgodą właściciela sieci.",
                )
                .size(theme::UI_TEXT)
                .color(p.muted),
            );
                ui.add_space(8.);
                ui.checkbox(
                    &mut self.segment.consent_given,
                    "Mam zgodę właściciela sieci na to badanie",
                );
                dialog::label(ui, p, "Numer zlecenia");
                ui.add(dialog::input(&mut self.segment.order_no, "Opcjonalnie"));
                (cancel, accept) =
                    dialog::footer(ui, p, "Skanuj", self.segment.consent_given, false);
            },
        );
        if cancel || close {
            accept = false;
            self.segment.consent_dialog = false;
            self.segment.consent_given = false;
        }
        if accept {
            self.segment.consent_dialog = false;
            self.segment.consent_at = Some(crate::domain::now());
            self.action(Self::start_scan);
        }
    }

    pub(super) fn open_visit(&self) -> Option<&Visit> {
        visits::current_open(&self.project.visits).map(|i| &self.project.visits[i])
    }

    /// Ostatni przerwany skan bieżącej wizyty, którego segment nie ma późniejszego pełnego skanu.
    pub(super) fn resumable(&self) -> Option<Uuid> {
        let v = self
            .open_visit()
            .or_else(|| self.project.visit_at(self.current))?;
        let segment_of = |id: &Uuid| {
            self.project
                .scan_segments
                .get(id)
                .copied()
                .unwrap_or(seg::MAIN)
        };
        let parts: Vec<&crate::classify::Review> = v
            .scans
            .iter()
            .filter_map(|id| self.project.scans.iter().find(|r| r.scan.id == *id))
            .collect();
        parts
            .iter()
            .filter(|r| {
                matches!(
                    r.scan.status,
                    crate::model::ScanStatus::Stopped | crate::model::ScanStatus::Interrupted
                ) && !parts.iter().any(|o| {
                    o.scan.status == crate::model::ScanStatus::Complete
                        && o.scan.started > r.scan.started
                        && segment_of(&o.scan.id) == segment_of(&r.scan.id)
                })
            })
            .max_by_key(|r| r.scan.started)
            .map(|r| r.scan.id)
    }

    /// Wznów (E4): ten sam segment i wizyta, cele to hosty bez zbadanych portów.
    pub(super) fn resume_scan(&mut self) -> Result<()> {
        let id = self
            .resumable()
            .context("Brak przerwanego skanu do wznowienia.")?;
        let review = self
            .project
            .scans
            .iter()
            .find(|r| r.scan.id == id)
            .context("Brak przerwanego skanu do wznowienia.")?;
        let targets = visits::resume_targets(review);
        ensure!(
            !targets.is_empty(),
            "Przerwany skan nie ma celów do wznowienia."
        );
        let segment = self
            .project
            .scan_segments
            .get(&id)
            .copied()
            .unwrap_or(seg::MAIN);
        self.segment.pick = Some(segment);
        self.segment.resume = true;
        self.span = false;
        self.range = targets.join(", ");
        self.wizard.active = false;
        self.term
            .push(super::scan::Tone::Info, format!("nexora-scan resume {id}"));
        self.message = format!(
            "Wznowienie: {} cel(ów) w segmencie {}. Naciśnij F5.",
            targets.len(),
            seg::name_of(&self.project.segments, segment)
        );
        self.jump(0);
        Ok(())
    }

    /// Po skanie: odśwież karty i zaproponuj segment dla nowego podłączenia.
    pub(super) fn next_segment(&mut self) -> Result<()> {
        self.load_cards()?;
        self.wizard.start(1);
        self.segment.pick = None;
        self.segment.proposed_for = None;
        self.segment.attachment.clear();
        self.reset_range();
        let (_, name, _) = self.chosen_segment();
        self.message = format!("Następny segment: {name}. Sprawdź kartę i zakres, potem F5.");
        self.jump(0);
        Ok(())
    }

    pub(super) fn close_visit(&mut self) -> Result<()> {
        let Some(i) = visits::current_open(&self.project.visits) else {
            return Ok(());
        };
        self.project.visits[i].closed = Some(crate::domain::now());
        self.project.save_structure()?;
        self.message = "Zamknięto przegląd. Następny skan rozpocznie nowy.".into();
        Ok(())
    }

    /// Pole „Segment” nad zakresem adresów w widoku Skan.
    pub(super) fn segment_field(&mut self, ui: &mut Ui) {
        self.reveal_search_result(ui, "Segment");
        let p = self.p;
        let (current, label, warning) = self.chosen_segment();
        let proposal_new =
            matches!(&self.segment.proposal, Some(Proposal::New(s)) if s.id == current);
        ui.add_enabled_ui(!self.busy() && self.project.db.is_some(), |ui| {
            ui.horizontal(|ui| {
                ui.label(Text::new("Segment").size(theme::UI_TEXT).color(p.muted));
                // Przyciski od prawej, lista wypełnia resztę wiersza (bez wychodzenia poza panel).
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui
                        .add(ghost(&p, "Segmenty…").min_size(vec2(0., theme::BUTTON_H)))
                        .on_hover_text("Nazwa, rodzaj, VLAN i notatka segmentów projektu")
                        .clicked()
                    {
                        self.segment.editor = true;
                    }
                    if ui
                        .add(ghost(&p, "Nowy segment…").min_size(vec2(0., theme::BUTTON_H)))
                        .clicked()
                    {
                        let n = self.project.segments.len() + 1;
                        let s = Segment::new(format!("Segment {n}"), SegmentKind::Lan);
                        self.segment.pick = Some(s.id);
                        self.project.segments.push(s);
                        self.segment.editor = true;
                    }
                    let mut pick = self.segment.pick;
                    egui::ComboBox::from_id_salt("scan-segment")
                        .width(ui.available_width().max(80.))
                        .selected_text(&label)
                        .show_ui(ui, |ui| {
                            let proposed = match &self.segment.proposal {
                                Some(Proposal::New(s)) => Some(format!("{} (nowy)", s.name)),
                                Some(Proposal::Existing { id, .. }) => Some(format!(
                                    "{} (propozycja)",
                                    seg::name_of(&self.project.segments, *id)
                                )),
                                None => None,
                            };
                            if let Some(text) = proposed {
                                ui.selectable_value(&mut pick, None, text);
                            }
                            for s in &self.project.segments {
                                ui.selectable_value(
                                    &mut pick,
                                    Some(s.id),
                                    format!("{} · {}", s.name, s.kind.label_pl()),
                                );
                            }
                        });
                    if pick != self.segment.pick {
                        self.segment.pick = pick;
                    }
                });
            });
            ui.horizontal(|ui| {
                ui.label(
                    Text::new("Punkt podłączenia")
                        .size(theme::UI_TEXT)
                        .color(p.muted),
                );
                ui.add(
                    egui::TextEdit::singleline(&mut self.segment.attachment)
                        .min_size(vec2(0., theme::FIELD_H))
                        .margin(Margin::ZERO)
                        .align(egui::Align2::LEFT_CENTER)
                        .desired_width(ui.available_width().max(80.))
                        .hint_text("np. szafa R2, port 14 (opcjonalnie)"),
                );
            });
        });
        if let Some(w) = warning {
            ui.label(Text::new(w).size(theme::UI_TEXT).color(p.warn));
        } else if proposal_new {
            ui.label(
                Text::new("Nowa sieć: segment zostanie dodany do projektu przy zapisie skanu.")
                    .size(theme::UI_TEXT)
                    .color(p.muted),
            );
        }
        if let Some(v) = self.open_visit() {
            let count = v.scans.len();
            ui.label(
                Text::new(format!(
                    "Przegląd „{}”: {count} skan(ów). Następny skan dopisze się do tego przeglądu.",
                    v.name
                ))
                .size(theme::UI_TEXT)
                .color(p.muted),
            );
        }
    }

    /// Okno edycji segmentów projektu.
    pub(super) fn segments_window(&mut self, ctx: &egui::Context) {
        if !self.segment.editor {
            return;
        }
        let p = self.p;
        let mut open = true;
        let mut changed = false;
        let mut remove = None;
        let counts: BTreeMap<Uuid, usize> =
            self.project
                .scan_segments
                .values()
                .fold(BTreeMap::new(), |mut m, s| {
                    *m.entry(*s).or_default() += 1;
                    m
                });
        let close = dialog::show(
            ctx,
            p,
            egui::Id::unique("segments-editor"),
            chrome::Icon::Network,
            "Segmenty projektu",
            780.,
            |ui| {
                ui.label(
                    Text::new("Segment to osobna sieć: fizycznie odseparowana, VLAN, sieć za routerem albo VPN. Hosty dopasowuje się tylko w obrębie segmentu, więc ta sama adresacja w dwóch sieciach nie tworzy konfliktów.")
                        .size(theme::UI_TEXT)
                        .color(p.muted),
                );
                ui.add_space(6.);
                egui::ScrollArea::vertical()
                    .max_height((ctx.content_rect().height() - 270.).clamp(150., 420.))
                    .show(ui, |ui| {
                        for s in &mut self.project.segments {
                            theme::card(&p).show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                ui.horizontal(|ui| {
                                    changed |= ui
                                        .add(
                                            egui::TextEdit::singleline(&mut s.name)
                                                .min_size(vec2(0., theme::FIELD_H))
                                                .margin(Margin::ZERO)
                                                .align(egui::Align2::LEFT_CENTER)
                                                .desired_width(220.),
                                        )
                                        .changed();
                                    egui::ComboBox::from_id_salt(("segment-kind", s.id))
                                        .selected_text(s.kind.label_pl())
                                        .show_ui(ui, |ui| {
                                            for k in SegmentKind::ALL {
                                                changed |= ui
                                                    .selectable_value(&mut s.kind, k, k.label_pl())
                                                    .changed();
                                            }
                                        });
                                    ui.label(Text::new("VLAN").size(theme::UI_TEXT).color(p.muted));
                                    let mut vlan = s.vlan.unwrap_or(0);
                                    if ui
                                        .add(egui::DragValue::new(&mut vlan).range(0..=4094))
                                        .on_hover_text("0 = brak")
                                        .changed()
                                    {
                                        s.vlan = (vlan > 0).then_some(vlan);
                                        changed = true;
                                    }
                                    let scans = counts.get(&s.id).copied().unwrap_or(0);
                                    ui.label(
                                        Text::new(format!("{scans} skan(ów)"))
                                            .size(theme::UI_TEXT)
                                            .color(p.muted),
                                    );
                                    if scans == 0
                                        && ui
                                            .add(
                                                Button::new(
                                                    Text::new("Usuń")
                                                        .size(theme::UI_TEXT)
                                                        .color(p.bad),
                                                )
                                                .frame(false),
                                            )
                                            .clicked()
                                    {
                                        remove = Some(s.id);
                                    }
                                });
                                ui.horizontal(|ui| {
                                    ui.label(
                                        Text::new("Notatka").size(theme::UI_TEXT).color(p.muted),
                                    );
                                    changed |= ui
                                        .add(
                                            egui::TextEdit::singleline(&mut s.note)
                                                .min_size(vec2(0., theme::FIELD_H))
                                                .margin(Margin::ZERO)
                                                .align(egui::Align2::LEFT_CENTER)
                                                .desired_width(ui.available_width()),
                                        )
                                        .changed();
                                });
                                ui.horizontal(|ui| {
                                    ui.label(
                                        Text::new("Oczekiwany serwer DHCP")
                                            .size(theme::UI_TEXT)
                                            .color(p.muted),
                                    );
                                    let mut dhcp = s.expected_dhcp.clone().unwrap_or_default();
                                    if ui
                                        .add(
                                            egui::TextEdit::singleline(&mut dhcp)
                                                .min_size(vec2(0., theme::FIELD_H))
                                                .margin(Margin::ZERO)
                                                .align(egui::Align2::LEFT_CENTER)
                                                .desired_width(160.)
                                                .hint_text("np. 10.0.0.1"),
                                        )
                                        .changed()
                                    {
                                        s.expected_dhcp = (!dhcp.trim().is_empty())
                                            .then(|| dhcp.trim().to_owned());
                                        changed = true;
                                    }
                                    if !s.ranges.is_empty() {
                                        ui.label(
                                            Text::new(format!("Zakresy: {}", s.ranges.join(", ")))
                                                .size(theme::UI_TEXT)
                                                .color(p.muted),
                                        );
                                    }
                                });
                            });
                            ui.add_space(4.);
                        }
                    });
                if let Some(e) = self
                    .project
                    .segments
                    .iter()
                    .find_map(|s| s.validate().err())
                {
                    dialog::error(ui, p, &e.to_string());
                }
                ui.separator();
                ui.horizontal(|ui| {
                    if ui.add(ghost(&p, "Dodaj segment")).clicked() {
                        let n = self.project.segments.len() + 1;
                        self.project
                            .segments
                            .push(Segment::new(format!("Segment {n}"), SegmentKind::Lan));
                        changed = true;
                    }
                    ui.with_layout(Flow::right_to_left(Align::Center), |ui| {
                        if ui.add(primary(&p, "Gotowe")).clicked() {
                            open = false;
                        }
                        ui.label(Text::new("Zmiany zapisują się automatycznie").color(p.muted));
                    });
                });
            },
        );
        if close {
            open = false;
        }
        if let Some(id) = remove {
            self.project.segments.retain(|s| s.id != id);
            if self.segment.pick == Some(id) {
                self.segment.pick = None;
            }
            changed = true;
        }
        if changed {
            let invalid = self
                .project
                .segments
                .iter()
                .find_map(|s| s.validate().err());
            if let Some(e) = invalid {
                self.message = e.to_string();
            } else {
                self.action(|s| s.project.save_structure());
            }
            self.segment.proposed_for = None;
        }
        self.segment.editor = open;
    }

    /// Nazwa segmentu skanu do pokazania w historii.
    pub(super) fn segment_name(&self, scan: Uuid) -> String {
        seg::name_of(&self.project.segments, self.project.segment_of(scan))
    }
}

impl App {
    /// Stan trasy do każdego zakresu z wybranej karty (odczyt tablicy tras systemu).
    pub(super) fn route_status(
        &self,
        card: &Adapter,
        ranges: &[String],
    ) -> Vec<(String, crate::scan::route::RouteInfo)> {
        crate::scan::route::ranges(card, ranges, crate::system::best_route, &self.cards)
    }

    /// Jedna linia stanu trasy pod polem zakresu, z przyciskiem zmiany karty.
    pub(super) fn route_lines(&mut self, ui: &mut Ui) {
        use crate::scan::route::RouteInfo;
        let p = self.p;
        let (Some(card), Ok(ranges)) = (self.cards.get(self.card).cloned(), self.ranges()) else {
            return;
        };
        let mut pick = None;
        for (range, info) in self.route_status(&card, &ranges) {
            let color = match info {
                RouteInfo::OnLink => p.muted,
                RouteInfo::ViaCardGateway(_) => p.muted,
                _ => p.warn,
            };
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    Text::new(info.text(&range))
                        .size(theme::UI_TEXT)
                        .color(color),
                );
                if let RouteInfo::ViaOtherInterface { luid, .. } = info
                    && let Some(i) = self.cards.iter().position(|c| c.luid == luid)
                    && ui.add(ghost(&p, "Wybierz tę kartę")).clicked()
                {
                    pick = Some(i);
                }
            });
        }
        if let Some(i) = pick {
            self.card = i;
        }
        let hints: Vec<(std::net::IpAddr, String)> = self.segment.foreign.clone();
        if !hints.is_empty() {
            let list = hints
                .iter()
                .take(6)
                .map(|(ip, via)| format!("{ip} ({via})"))
                .collect::<Vec<_>>()
                .join(", ");
            ui.label(
                Text::new(format!("Inne adresacje w tym segmencie: {list}"))
                    .size(theme::UI_TEXT)
                    .color(p.warn),
            );
            let mut prefixes: Vec<String> = hints
                .iter()
                .filter_map(|(ip, _)| match ip {
                    std::net::IpAddr::V4(v4) => Some(crate::scan::route::suggested_range(*v4)),
                    _ => None,
                })
                .collect();
            prefixes.sort();
            prefixes.dedup();
            ui.horizontal_wrapped(|ui| {
                for prefix in prefixes.into_iter().take(3) {
                    if ui
                        .add(ghost(&p, &format!("Dodaj zakres {prefix}")))
                        .on_hover_text("Wymaga adresu z tej sieci na karcie (ustawienia Windows) albo routera, który ją widzi.")
                        .clicked()
                    {
                        if !self.range.contains(&prefix) {
                            if !self.range.trim().is_empty() {
                                self.range.push_str(", ");
                            }
                            self.range.push_str(&prefix);
                        }
                        self.span = false;
                    }
                }
            });
        }
    }
}

/// MAC bramy z tablicy sąsiadów Windows (bez wysyłania pakietów).
fn gateway_mac(card: &Adapter) -> Option<String> {
    let gateway: IpAddrV4 = card.gateways.iter().find_map(|g| g.parse().ok())?;
    let rows = crate::system::neighbors(card.luid).ok()?;
    rows.into_iter()
        .find(|(ip, _)| *ip == std::net::IpAddr::V4(gateway))
        .and_then(|(_, mac)| mac)
        .map(crate::scan::oui::format_mac)
}

type IpAddrV4 = std::net::Ipv4Addr;
