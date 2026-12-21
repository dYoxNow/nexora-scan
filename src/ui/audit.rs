//! Karty przeglądu związane z audytem: Ustalenia i Plan działań (C1, D2).

use super::*;
use crate::{
    actions::{Actions, Status},
    findings::{self, Context, Decision, DecisionState, Finding, Severity},
    reports::offline::identities,
    scan::separation::{self, Cell, Matrix, Verdict},
};

#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub enum ReviewTab {
    #[default]
    Summary,
    Compare,
    Findings,
    Actions,
    Separation,
    Reports,
}

impl ReviewTab {
    pub const ALL: [(Self, &'static str); 6] = [
        (Self::Summary, "Podsumowanie"),
        (Self::Compare, "Porównanie"),
        (Self::Findings, "Ustalenia"),
        (Self::Actions, "Plan działań"),
        (Self::Separation, "Separacja"),
        (Self::Reports, "Raporty"),
    ];

    /// Następna (albo poprzednia) karta, po ostatniej wraca do pierwszej (Ctrl+Tab).
    pub fn step(self, forward: bool) -> Self {
        let n = Self::ALL.len();
        let at = Self::ALL.iter().position(|(t, _)| *t == self).unwrap_or(0);
        let next = if forward {
            (at + 1) % n
        } else {
            (at + n - 1) % n
        };
        Self::ALL[next].0
    }
}

#[derive(Default)]
pub(super) struct AuditState {
    pub(super) cache: Option<((Uuid, usize, usize), Vec<Finding>)>,
    pub only: Option<Severity>,
    pub resolved: bool,
    pub open: Option<String>,
    pub deciding: Option<DecisionState>,
    pub note: String,
    pub new_action: String,
    /// Tekst powiadomienia o końcu skanu, do pokazania przy następnej klatce.
    pub notice: Option<String>,
    /// Macierz separacji wizyty: (wizyta, wynik).
    matrix: Option<(Uuid, Matrix)>,
    pub cell: Option<(Uuid, Uuid)>,
    pub(super) separation: Option<std::sync::mpsc::Receiver<Vec<Cell>>>,
    /// Bez migania paska zadań po końcu skanu (E5, ustawienie aplikacji).
    pub notify_off: bool,
    /// Plan działań ułożony wg terminu zamiast kolejności dodania (D2).
    pub by_due: bool,
}

pub(super) fn color(p: &Palette, s: Severity) -> egui::Color32 {
    match s {
        Severity::Critical | Severity::High => p.bad,
        Severity::Medium => p.warn,
        Severity::Low => p.accent2,
        Severity::Info => p.muted,
    }
}

impl App {
    /// Ustalenia bieżącego przeglądu; liczone z danych, zapamiętane do zmiany przeglądu.
    pub(super) fn findings_of(&mut self, index: usize) -> Vec<Finding> {
        let reachable = self.matrix_of(index).reachable();
        let Some(r) = self.project.reviews.get(index) else {
            return Vec::new();
        };
        let key = (r.scan.id, r.hosts.len(), self.project.segments.len());
        if let Some((k, list)) = &self.audit.cache
            && *k == key
        {
            return list.clone();
        }
        let bridges = self.bridges_of(index);
        let r = &self.project.reviews[index];
        let ctx = Context {
            segments: &self.project.segments,
            reachable,
            bridges,
            now: crate::domain::now(),
            overrides: self
                .project
                .template
                .as_ref()
                .map(|t| t.overrides())
                .unwrap_or_default(),
            vulns: crate::vulns::scan(&r.scan, &r.hosts),
        };
        let list = findings::evaluate(&r.scan, &r.hosts, &ctx);
        self.audit.cache = Some((key, list.clone()));
        list
    }

    /// Kolumny listy hostów zależne od projektu: nazwa segmentu i liczba otwartych ustaleń.
    pub(super) fn fill_audit_columns(&mut self) {
        let findings = self.findings_of(self.current);
        let mut counts: BTreeMap<Uuid, usize> = BTreeMap::new();
        for f in &findings {
            if !self.project.decisions.contains_key(&f.key()) {
                *counts.entry(f.host).or_default() += 1;
            }
        }
        for row in &mut self.rows {
            row.fields[16] = crate::segments::name_of(&self.project.segments, row.segment);
            row.fields[17] = counts
                .get(&row.h.id)
                .map(ToString::to_string)
                .unwrap_or_default();
        }
    }

    /// Hosty łączące segmenty w wizycie przeglądu `index` (C3).
    pub(super) fn bridges_of(&self, index: usize) -> BTreeMap<Uuid, Vec<Uuid>> {
        let parts: Vec<(&crate::classify::Review, Uuid)> = self
            .project
            .visit_at(index)
            .map(|v| {
                self.project
                    .scans
                    .iter()
                    .filter(|s| v.scans.contains(&s.scan.id))
                    .filter_map(|s| Some((s, *self.project.scan_segments.get(&s.scan.id)?)))
                    .collect()
            })
            .unwrap_or_default();
        crate::bridges::detect(&parts)
    }

    /// Po nowym przeglądzie: dopasuj plan działań do tego, co skan znalazł teraz.
    pub(super) fn reconcile_actions(&mut self) {
        let Some(last) = self.project.reviews.len().checked_sub(1) else {
            return;
        };
        let keys: std::collections::BTreeSet<String> =
            self.findings_of(last).iter().map(Finding::key).collect();
        if self.project.actions.reconcile(&keys) > 0 {
            self.action(Self::save_actions);
        }
    }

    pub(super) fn save_actions(&mut self) -> Result<()> {
        if let Some(db) = self.project.db.as_mut() {
            db.set_meta(crate::actions::META, &self.project.actions.to_json())?;
        }
        Ok(())
    }

    pub(super) fn decide(&mut self, key: &str, state: DecisionState) -> Result<()> {
        let d = Decision::new(
            state,
            &self.audit.note,
            &self.operator,
            crate::domain::now(),
        );
        if let Some(db) = self.project.db.as_mut() {
            db.set_meta(
                &findings::decision_meta_key(key),
                &serde_json::to_string(&d)?,
            )?;
        }
        self.project.decisions.insert(key.to_owned(), d);
        self.fill_audit_columns();
        self.audit.deciding = None;
        self.audit.note.clear();
        Ok(())
    }

    pub(super) fn undo_decision(&mut self, key: &str) -> Result<()> {
        if let Some(db) = self.project.db.as_mut() {
            db.delete_meta(&findings::decision_meta_key(key))?;
        }
        self.project.decisions.remove(key);
        self.fill_audit_columns();
        Ok(())
    }

    /// Raport przeglądu (D4): ZIP z ustaleniami, planem i aktywami oraz plik `.sha256`.
    pub(super) fn make_review_report(&mut self) -> Result<()> {
        use crate::reports::review;
        let findings = self.findings_of(self.current);
        let separation = self.matrix_of(self.current);
        let bridges = self.bridges_of(self.current);
        let r = self
            .project
            .reviews
            .get(self.current)
            .context("Brak przeglądu do raportu.")?;
        let names = identities(r);
        let input = review::Input {
            site: &self.project.site,
            operator: &self.operator,
            visit: self.project.visit_at(self.current),
            review: r,
            findings: &findings,
            decisions: &self.project.decisions,
            actions: &self.project.actions,
            names: &names,
            segments: &self.project.segments,
            separation: &separation,
            bridges: &bridges,
            now: crate::domain::now(),
        };
        let data = review::bundle(&input)?;
        let name = self.export_name("Audit");
        let Some((path, replace)) = self.ask_save(&name, "zip") else {
            self.message = "Anulowano zapis.".into();
            return Ok(());
        };
        state::write_file(&path, &data, replace)?;
        let file = path
            .file_name()
            .map_or_else(String::new, |n| n.to_string_lossy().into_owned());
        let line = review::sha256_line(&data, &file)?;
        let sum = path.with_file_name(format!("{file}.sha256"));
        state::write_file(&sum, line.as_bytes(), true)?;
        let entry = serde_json::json!({
            "file": file,
            "sha256": review::sha256_hex(&data)?,
            "at": crate::domain::now(),
        });
        if let Some(db) = self.project.db.as_mut() {
            let mut list: Vec<serde_json::Value> = db
                .meta("reports")?
                .and_then(|t| serde_json::from_str(&t).ok())
                .unwrap_or_default();
            list.push(entry);
            db.set_meta("reports", &serde_json::to_string(&list)?)?;
        }
        self.message = format!("Zapisano {} i sumę SHA-256.", path.display());
        Ok(())
    }

    /// Macierz separacji wizyty bieżącego przeglądu (z projektu, zapamiętana w sesji).
    pub(super) fn matrix_of(&mut self, review: usize) -> Matrix {
        let Some(visit) = self.project.visit_at(review).map(|v| v.id) else {
            return Matrix::default();
        };
        if let Some((id, m)) = &self.audit.matrix
            && *id == visit
        {
            return m.clone();
        }
        let m = self
            .project
            .db
            .as_ref()
            .and_then(|db| db.meta(&separation::meta_key(visit)).ok().flatten())
            .map(|t| Matrix::parse(Some(&t)))
            .unwrap_or_default();
        self.audit.matrix = Some((visit, m.clone()));
        m
    }

    /// Cele testu separacji: najnowszy skan każdego innego segmentu (C4).
    pub(super) fn separation_targets(&self, from: Uuid) -> Option<Vec<separation::Target>> {
        let mut latest: BTreeMap<Uuid, &crate::classify::Review> = BTreeMap::new();
        for r in &self.project.scans {
            if let Some(seg) = self.project.scan_segments.get(&r.scan.id)
                && *seg != from
            {
                latest.insert(*seg, r);
            }
        }
        let targets: Vec<separation::Target> = latest
            .into_iter()
            .flat_map(|(seg, r)| separation::targets_of(seg, r))
            .collect();
        (!targets.is_empty()).then_some(targets)
    }

    /// Uruchamia test separacji z bieżącej karty w osobnym wątku (C4). Tylko ICMP i
    /// połączenia TCP na znane otwarte porty, w limitach wybranego profilu.
    pub(super) fn start_separation(&mut self) -> Result<()> {
        ensure!(self.audit.separation.is_none(), "Test separacji już trwa.");
        ensure!(
            self.profile != crate::scan::plan::Profile::PassiveOnly,
            "Wybierz profil przed testem separacji."
        );
        let (_, card, _) = self.plan()?;
        let source = crate::scan::plan::source_prefix(&card)
            .context("Karta nie ma adresu IPv4, z którego można testować.")?;
        let (from, _, _) = self.chosen_segment();
        let targets = self.separation_targets(from).context(
            "Brak znanych hostów w innych segmentach. Przeskanuj najpierw pozostałe segmenty.",
        )?;
        let profile = self.profile;
        let (tx, rx) = std::sync::mpsc::channel();
        self.audit.separation = Some(rx);
        std::thread::spawn(move || {
            let api = crate::system::WindowsNet;
            let flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let limits = crate::scan::rate::SafetyLimits::new(profile, flag.clone());
            let cells = separation::run(
                &api,
                &limits,
                source,
                from,
                &targets,
                crate::domain::now(),
                &|| flag.load(std::sync::atomic::Ordering::Acquire),
            );
            let _ = tx.send(cells);
        });
        self.message = "Test separacji trwa…".into();
        Ok(())
    }

    pub(super) fn poll_separation(&mut self, ctx: &egui::Context) {
        let Some(rx) = &self.audit.separation else {
            return;
        };
        ctx.request_repaint_after(std::time::Duration::from_millis(300));
        use std::sync::mpsc::TryRecvError;
        let cells = match rx.try_recv() {
            Ok(cells) => cells,
            Err(TryRecvError::Empty) => return,
            Err(TryRecvError::Disconnected) => Vec::new(),
        };
        self.audit.separation = None;
        self.action(|a| a.store_separation(cells));
    }

    fn store_separation(&mut self, cells: Vec<Cell>) -> Result<()> {
        let visit = self
            .project
            .visit_at(self.current)
            .map(|v| v.id)
            .context("Brak wizyty, do której można zapisać test separacji.")?;
        let mut m = self.matrix_of(self.current);
        m.v = 1;
        m.cells
            .retain(|old| !cells.iter().any(|c| c.from == old.from && c.to == old.to));
        let count = cells.len();
        m.cells.extend(cells);
        if let Some(db) = self.project.db.as_mut() {
            db.set_meta(&separation::meta_key(visit), &m.to_json())?;
        }
        self.audit.matrix = Some((visit, m));
        self.audit.cache = None;
        self.message = format!("Test separacji zakończony: {count} par segmentów.");
        Ok(())
    }

    pub(super) fn separation_tab(&mut self, ui: &mut Ui) {
        let p = self.p;
        let m = self.matrix_of(self.current);
        ui.label(Text::new("Separacja segmentów").font(bold(16.)));
        ui.add_space(4.);
        theme::caption(
            &p,
            ui,
            "Z tego miejsca: jedno ICMP i połączenie TCP na znane otwarte porty. Bez zapytań OT.",
        );
        ui.add_space(8.);
        let running = self.audit.separation.is_some();
        ui.horizontal(|ui| {
            if ui
                .add_enabled(!running && !self.busy(), primary(&p, "Zbadaj separację"))
                .clicked()
            {
                self.action(Self::start_separation);
            }
            if running {
                ui.spinner();
            }
        });
        ui.add_space(8.);
        if m.cells.is_empty() {
            theme::caption(&p, ui, "Brak wyniku dla tej wizyty.");
            return;
        }
        let name = |id: Uuid| crate::segments::name_of(&self.project.segments, id);
        let mut open = self.audit.cell;
        for c in &m.cells {
            let (text, fg) = match c.verdict() {
                Verdict::Isolated => (c.verdict().label(), p.good),
                Verdict::Partial => (c.verdict().label(), p.warn),
                Verdict::Open => (c.verdict().label(), p.bad),
                Verdict::Unknown => (c.verdict().label(), p.muted),
            };
            theme::card(&p).show(ui, |ui| {
                ui.set_width(ui.available_width());
                let mut toggle = false;
                ui.horizontal(|ui| {
                    let width = (ui.available_width() - 108.).max(100.);
                    ui.allocate_ui_with_layout(
                        vec2(width, 28.),
                        Flow::left_to_right(Align::Center).with_main_wrap(true),
                        |ui| {
                            ui.set_width(width);

                            ui.label(
                                Text::new(format!("{} → {}", name(c.from), name(c.to)))
                                    .font(bold(theme::UI_TEXT)),
                            );
                            theme::pill(ui, text, p.bg, fg);
                            theme::caption(&p, ui, &format!("sprawdzono {} hostów", c.tested));
                        },
                    );
                    toggle = ui
                        .add(ghost(
                            &p,
                            if open == Some((c.from, c.to)) {
                                "Zwiń"
                            } else {
                                "Szczegóły"
                            },
                        ))
                        .clicked();
                });
                if toggle {
                    open = if open == Some((c.from, c.to)) {
                        None
                    } else {
                        Some((c.from, c.to))
                    };
                }
                if open == Some((c.from, c.to)) {
                    let reached = c.reached();
                    if reached.is_empty() {
                        ui.colored_label(p.muted, "Nic nie odpowiedziało.");
                    }
                    for line in reached {
                        ui.label(line);
                    }
                }
            });
            ui.add_space(6.);
        }
        self.audit.cell = open;
    }

    pub(super) fn findings_tab(&mut self, ui: &mut Ui) {
        let p = self.p;
        let all = self.findings_of(self.current);
        let names = self
            .project
            .reviews
            .get(self.current)
            .map(identities)
            .unwrap_or_default();
        let live: Vec<&Finding> = all
            .iter()
            .filter(|f| !self.project.decisions.contains_key(&f.key()))
            .collect();
        ui.label(Text::new("Ustalenia przeglądu").font(bold(16.)));
        ui.add_space(4.);
        theme::caption(
            &p,
            ui,
            "Program podaje dowody. O zgodności z przepisami decyduje człowiek.",
        );
        ui.add_space(8.);
        let w = (ui.available_width() - 40.) / 5.;
        ui.horizontal(|ui| {
            for s in [
                Severity::Critical,
                Severity::High,
                Severity::Medium,
                Severity::Low,
                Severity::Info,
            ] {
                let n = live.iter().filter(|f| f.severity == s).count();
                theme::stat(&p, ui, &n.to_string(), s.label(), color(&p, s), w);
            }
        });
        ui.add_space(8.);
        ui.horizontal(|ui| {
            let label = self
                .audit
                .only
                .map_or("Wszystkie ważności", Severity::label);
            egui::ComboBox::from_id_salt("finding_sev")
                .selected_text(label)
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut self.audit.only, None, "Wszystkie ważności");
                    for s in [
                        Severity::Critical,
                        Severity::High,
                        Severity::Medium,
                        Severity::Low,
                        Severity::Info,
                    ] {
                        ui.selectable_value(&mut self.audit.only, Some(s), s.label());
                    }
                });
            theme::switch_row(&p, ui, &mut self.audit.resolved, "Pokaż rozstrzygnięte");
        });
        ui.add_space(8.);
        let shown: Vec<&Finding> = all
            .iter()
            .filter(|f| {
                self.audit.only.is_none_or(|s| s == f.severity)
                    && (self.audit.resolved || !self.project.decisions.contains_key(&f.key()))
            })
            .collect();
        if shown.is_empty() {
            theme::caption(&p, ui, "Brak ustaleń do pokazania.");
            return;
        }
        let mut open = self.audit.open.clone();
        let mut decide: Option<(String, Option<DecisionState>)> = None;
        let mut plan: Option<Finding> = None;
        let mut start: Option<DecisionState> = None;
        for f in shown {
            let key = f.key();
            self.reveal_search_result(ui, &key);
            let decision = self.project.decisions.get(&key);
            let host = names
                .get(&f.host)
                .cloned()
                .unwrap_or_else(|| "nieznany host".into());
            let port = f
                .port
                .as_ref()
                .map_or(String::new(), |(proto, n)| format!(" · {n}/{proto}"));
            theme::card(&p).show(ui, |ui| {
                ui.set_width(ui.available_width());
                let mut toggle = false;
                ui.horizontal(|ui| {
                    let width = (ui.available_width() - 108.).max(100.);
                    ui.allocate_ui_with_layout(
                        vec2(width, 28.),
                        Flow::left_to_right(Align::Center).with_main_wrap(true),
                        |ui| {
                            ui.set_width(width);

                            theme::pill(ui, f.severity.label(), p.bg, color(&p, f.severity));
                            ui.label(Text::new(&f.title).font(bold(theme::UI_TEXT)));
                            if let Some(d) = decision {
                                let t = match d.state {
                                    DecisionState::Accepted => "ryzyko zaakceptowane",
                                    DecisionState::FalsePositive => "fałszywy alarm",
                                };
                                theme::pill(ui, t, p.text, p.raised);
                            }
                        },
                    );
                    toggle = ui
                        .add(ghost(
                            &p,
                            if open.as_deref() == Some(&key) {
                                "Zwiń"
                            } else {
                                "Szczegóły"
                            },
                        ))
                        .clicked();
                });
                if toggle {
                    open = if open.as_deref() == Some(&key) {
                        None
                    } else {
                        Some(key.clone())
                    };
                }
                theme::caption(&p, ui, &format!("{host}{port}"));
                if open.as_deref() != Some(&key) {
                    return;
                }
                ui.add_space(6.);
                ui.label(format!("Dowód: {}", f.evidence));
                ui.label(format!("Zalecenie: {}", f.recommendation));
                if !f.nis2.is_empty() {
                    let letters: Vec<String> = f
                        .nis2
                        .iter()
                        .map(|n| format!("{}) {}", n.letter(), n.label()))
                        .collect();
                    ui.colored_label(
                        p.muted,
                        format!("NIS2 art. 21 ust. 2: {}", letters.join("; ")),
                    );
                }
                if let Some(d) = decision {
                    ui.colored_label(p.muted, format!("Decyzja: {} · {}", d.by, d.note));
                }
                ui.add_space(6.);
                ui.horizontal(|ui| {
                    if decision.is_some() {
                        if ui.add(ghost(&p, "Cofnij decyzję")).clicked() {
                            decide = Some((key.clone(), None));
                        }
                    } else {
                        if ui.add(ghost(&p, "Zaakceptuj ryzyko…")).clicked() {
                            start = Some(DecisionState::Accepted);
                        }
                        if ui.add(ghost(&p, "Fałszywy alarm…")).clicked() {
                            start = Some(DecisionState::FalsePositive);
                        }
                    }
                    if ui.add(primary(&p, "Dodaj do planu działań")).clicked() {
                        plan = Some(f.clone());
                    }
                });
                if let Some(state) = self.audit.deciding
                    && decision.is_none()
                {
                    ui.add_space(6.);
                    ui.add(
                        egui::TextEdit::singleline(&mut self.audit.note)
                            .min_size(vec2(0., theme::FIELD_H))
                            .margin(Margin::ZERO)
                            .align(egui::Align2::LEFT_CENTER)
                            .desired_width(ui.available_width())
                            .hint_text("Uzasadnienie decyzji"),
                    );
                    if ui.add(primary(&p, "Zapisz decyzję")).clicked() {
                        decide = Some((key.clone(), Some(state)));
                    }
                }
            });
            ui.add_space(6.);
        }
        if open != self.audit.open {
            self.audit.deciding = None;
            self.audit.note.clear();
            self.audit.open = open;
        }
        if let Some(s) = start {
            self.audit.deciding = Some(s);
        }
        if let Some((key, state)) = decide {
            match state {
                Some(s) => self.action(|a| a.decide(&key, s)),
                None => self.action(|a| a.undo_decision(&key)),
            }
        }
        if let Some(f) = plan {
            self.project
                .actions
                .add_from_finding(&f, crate::domain::now());
            self.action(Self::save_actions);
            self.message = "Dodano do planu działań.".into();
        }
    }

    pub(super) fn actions_tab(&mut self, ui: &mut Ui) {
        let p = self.p;
        let now = crate::domain::now();
        ui.label(Text::new("Plan działań naprawczych").font(bold(16.)));
        ui.add_space(6.);
        ui.horizontal(|ui| {
            let room = (ui.available_width() - 150.).max(100.);
            ui.add(
                egui::TextEdit::singleline(&mut self.audit.new_action)
                    .min_size(vec2(room, theme::FIELD_H))
                    .margin(Margin::ZERO)
                    .align(egui::Align2::LEFT_CENTER)
                    .hint_text("Nowe działanie"),
            );
            let ready = !self.audit.new_action.trim().is_empty();
            if ui
                .add_enabled(ready, primary(&p, "Dodaj działanie"))
                .clicked()
            {
                let title = std::mem::take(&mut self.audit.new_action);
                self.project.actions.add_manual(&title, now);
                self.action(Self::save_actions);
            }
        });
        ui.add_space(8.);
        if self.project.actions.items.is_empty() {
            theme::caption(
                &p,
                ui,
                "Brak działań. Dodaj je z karty Ustalenia albo ręcznie.",
            );
            return;
        }
        ui.horizontal(|ui| {
            theme::segmented(
                &p,
                ui,
                &mut self.audit.by_due,
                &[(false, "Kolejność dodania"), (true, "Wg terminu")],
                300.,
            );
        });
        ui.add_space(6.);
        let order = if self.audit.by_due {
            self.project.actions.order_by_due(now)
        } else {
            (0..self.project.actions.items.len()).collect()
        };
        let mut changed = false;
        let mut closed: Vec<(Uuid, Status)> = Vec::new();
        let mut remove = None;
        for k in order {
            if self.search_reveal.is_some() {
                self.reveal_search_result(ui, &self.project.actions.items[k].id.to_string());
            }
            let a = &mut self.project.actions.items[k];
            let overdue = Actions::is_overdue(a, now);
            theme::card(&p).show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.label(Text::new(&a.title).font(bold(theme::UI_TEXT)));
                });
                ui.horizontal_wrapped(|ui| {
                    if overdue {
                        theme::pill(ui, "po terminie", p.bg, p.bad);
                    }
                    if a.returned {
                        theme::pill(ui, "ustalenie wróciło", p.bg, p.warn);
                    }
                    if a.can_close {
                        theme::pill(ui, "można zamknąć", p.bg, p.good);
                    }
                });
                ui.horizontal(|ui| {
                    let mut status = a.status;
                    egui::ComboBox::from_id_salt(("action_status", a.id))
                        .width(170.)
                        .selected_text(status.label())
                        .show_ui(ui, |ui| {
                            for s in Status::ALL {
                                ui.selectable_value(&mut status, s, s.label());
                            }
                        });
                    if status != a.status {
                        closed.push((a.id, status));
                    }
                    for (text, hint, width) in [
                        (&mut a.owner, "Odpowiedzialny", 140.),
                        (&mut a.due, "Termin RRRR-MM-DD", 150.),
                    ] {
                        changed |= ui
                            .add(
                                egui::TextEdit::singleline(text)
                                    .min_size(vec2(width, theme::FIELD_H))
                                    .margin(Margin::ZERO)
                                    .align(egui::Align2::LEFT_CENTER)
                                    .hint_text(hint),
                            )
                            .lost_focus();
                    }
                    if ui.add(ghost(&p, "Usuń")).clicked() {
                        remove = Some(a.id);
                    }
                });
                changed |= ui
                    .add(
                        egui::TextEdit::singleline(&mut a.note)
                            .min_size(vec2(0., theme::FIELD_H))
                            .margin(Margin::ZERO)
                            .align(egui::Align2::LEFT_CENTER)
                            .desired_width(ui.available_width())
                            .hint_text("Notatka"),
                    )
                    .lost_focus();
            });
            ui.add_space(6.);
        }
        for (id, status) in closed {
            self.project.actions.set_status(id, status, now);
            changed = true;
        }
        if let Some(id) = remove {
            self.project.actions.items.retain(|a| a.id != id);
            changed = true;
        }
        if changed {
            self.action(Self::save_actions);
        }
    }
}
