use super::scan::Tone;
use super::*;
use crate::model::{Observation, ObservationKey, PortState, Service, Source};
use crate::scan::events::{CheckResult, ScanEvent};
use std::net::IpAddr;
use std::time::Instant;
use uuid::Uuid;

/// Protokoły OT po TCP, które można sprawdzić ręcznie, w kolejności z karty skanu.
pub(super) const PROTOCOLS: [(&str, &str); 9] = [
    ("modbus", "Modbus TCP"),
    ("sunspec", "SunSpec"),
    ("s7", "Siemens S7"),
    ("mms", "IEC 61850 MMS"),
    ("opc_ua", "OPC UA"),
    ("iec104", "IEC 60870-5-104"),
    ("dnp3", "DNP3"),
    ("enip", "EtherNet/IP"),
    ("fox", "Niagara Fox"),
];

const SOURCE_NOTE: &str = "ręczne sprawdzenie OT";
const CHECKED: &str = " · sprawdzono: ";
const WIDTH: f32 = 520.;

pub(super) fn protocol_name(key: &str) -> &'static str {
    let key = if key == "opcua" { "opc_ua" } else { key };
    PROTOCOLS
        .iter()
        .find(|(k, _)| *k == key)
        .map_or("OT", |(_, name)| name)
}

/// Polska odmiana: 1 port, 2–4 porty, 5 portów (z wyjątkiem 12–14).
pub(super) fn plural(n: usize, one: &str, few: &str, many: &str) -> String {
    let word = if n == 1 {
        one
    } else if (2..=4).contains(&(n % 10)) && !(12..=14).contains(&(n % 100)) {
        few
    } else {
        many
    };
    format!("{n} {word}")
}

/// Stan okna „Sprawdź usługi OT”. Wybór nie jest zapamiętywany: każde otwarcie
/// zaczyna od zaznaczonych portów i wyłączonych protokołów.
pub(super) struct Dialog {
    pub host: Uuid,
    pub ip: IpAddr,
    pub title: String,
    pub ports: Vec<(u16, String, bool)>,
    pub protocols: [bool; 9],
}

impl Dialog {
    pub fn new(host: Uuid, ip: IpAddr, title: String, mut ports: Vec<(u16, String)>) -> Self {
        ports.sort_by_key(|(port, _)| *port);
        ports.dedup_by_key(|(port, _)| *port);
        Self {
            host,
            ip,
            title,
            ports: ports
                .into_iter()
                .map(|(port, hint)| (port, hint, true))
                .collect(),
            protocols: [false; 9],
        }
    }

    pub fn set_ports(&mut self, on: bool) {
        self.ports
            .iter_mut()
            .for_each(|(_, _, chosen)| *chosen = on);
    }

    pub fn set_protocols(&mut self, on: bool) {
        self.protocols = [on; 9];
    }

    pub fn chosen_ports(&self) -> Vec<u16> {
        self.ports
            .iter()
            .filter(|(_, _, chosen)| *chosen)
            .map(|(port, _, _)| *port)
            .collect()
    }

    pub fn chosen_protocols(&self) -> Vec<&'static str> {
        PROTOCOLS
            .iter()
            .zip(self.protocols)
            .filter(|(_, on)| *on)
            .map(|((key, _), _)| *key)
            .collect()
    }

    pub fn counter(&self) -> String {
        format!(
            "wybrano {} z {}",
            self.chosen_ports().len(),
            self.ports.len()
        )
    }

    pub fn queries(&self) -> usize {
        self.chosen_ports().len() * self.chosen_protocols().len()
    }

    /// Górne oszacowanie: próba połączenia na port i do 3 s na zapytanie bez odpowiedzi.
    pub fn seconds(&self) -> usize {
        self.chosen_ports().len() + self.queries() * 3
    }

    pub fn summary(&self) -> String {
        format!(
            "{} × {} = {} · ok. {} s",
            plural(self.chosen_ports().len(), "port", "porty", "portów"),
            plural(
                self.chosen_protocols().len(),
                "protokół",
                "protokoły",
                "protokołów"
            ),
            plural(self.queries(), "zapytanie", "zapytania", "zapytań"),
            self.seconds()
        )
    }

    pub fn can_run(&self) -> bool {
        self.queries() > 0
    }
}

struct Found {
    port: u16,
    name: String,
    detail: String,
    fields: Vec<(ObservationKey, String)>,
    at: i64,
}

/// Trwające sprawdzanie jednego hosta.
pub(super) struct Run {
    pub handle: crate::scan::ScanHandle,
    host: Uuid,
    ip: IpAddr,
    ports: Vec<u16>,
    protocols: Vec<&'static str>,
    started: Instant,
    found: Vec<Found>,
    closed: BTreeSet<u16>,
    pub done: usize,
}

/// Otwarte porty TCP hosta bez rozpoznanej usługi, z podpowiedzią z katalogu.
pub(super) fn unknown_ports(services: &[&Service]) -> Vec<(u16, String)> {
    let mut out: Vec<(u16, String)> = services
        .iter()
        .filter(|s| s.proto == "tcp" && s.state == PortState::Open && s.name.is_empty())
        .map(|s| {
            let hint = crate::scan::catalog::CATALOG
                .hint("tcp", s.port)
                .map(|e| e.service.clone())
                .unwrap_or_default();
            (s.port, hint)
        })
        .collect();
    out.sort();
    out.dedup_by_key(|(port, _)| *port);
    out
}

/// Zmienia usługi i obserwacje hosta w przeglądzie według wyników sprawdzenia.
/// Zwraca zmienione wiersze usług i nowe obserwacje do zapisu w projekcie.
fn apply(
    scan: &mut Scan,
    host: Uuid,
    checked: &[u16],
    protocols: &[&'static str],
    closed: &BTreeSet<u16>,
    found: &[Found],
) -> (Vec<Service>, Vec<Observation>) {
    let names = protocols
        .iter()
        .map(|p| protocol_name(p))
        .collect::<Vec<_>>()
        .join(", ");
    let mut services = Vec::new();
    let mut observations = Vec::new();
    for s in scan.services.iter_mut().filter(|s| {
        s.host_id == host
            && s.proto == "tcp"
            && checked.contains(&s.port)
            && s.state == PortState::Open
    }) {
        if let Some(f) = found.iter().find(|f| f.port == s.port) {
            s.name.clone_from(&f.name);
            s.banner = format!("{} · {SOURCE_NOTE}", f.detail);
            s.at = f.at;
            for (key, value) in &f.fields {
                observations.push(Observation {
                    host_id: host,
                    source: Source::OtCheck,
                    key: *key,
                    value: value.clone(),
                    at: f.at,
                });
            }
        } else if s.name.is_empty() && !closed.contains(&s.port) {
            let base = s
                .banner
                .split(CHECKED)
                .next()
                .unwrap_or_default()
                .to_owned();
            s.banner = format!("{base}{CHECKED}{names}");
        } else {
            continue;
        }
        services.push(s.clone());
    }
    scan.observations.extend(observations.iter().cloned());
    (services, observations)
}

impl App {
    /// Otwiera okno dla hosta z rozwiniętej karty.
    pub(super) fn open_ot_check(&mut self, host: Uuid, ip: IpAddr, title: String) {
        let Some(r) = self.project.reviews.get(self.current) else {
            return;
        };
        let services = r
            .scan
            .services
            .iter()
            .filter(|s| s.host_id == host)
            .collect::<Vec<_>>();
        let ports = unknown_ports(&services);
        if !ports.is_empty() {
            self.ot_dialog = Some(Dialog::new(host, ip, title, ports));
        }
    }

    pub(super) fn start_ot_check(&mut self) -> Result<()> {
        ensure!(!self.busy(), "Najpierw zakończ skan.");
        ensure!(!self.project.locked(), "Projekt jest tylko do odczytu.");
        let dialog = self.ot_dialog.take().context("Brak wyboru.")?;
        ensure!(dialog.can_run(), "Wybierz port i protokół.");
        let card = self
            .cards
            .get(self.card)
            .cloned()
            .context("Wybierz kartę sieciową.")?;
        let plan = crate::scan::TargetedProbe {
            ip: dialog.ip,
            ports: dialog.chosen_ports(),
            protocols: dialog.chosen_protocols(),
        };
        let api: Arc<dyn crate::scan::api::NetApi> = Arc::new(crate::system::WindowsNet);
        let handle = crate::scan::probe_ports(api, plan.clone(), &card)?;
        self.begin_ot_check(handle, dialog.host, plan);
        Ok(())
    }

    pub(super) fn begin_ot_check(
        &mut self,
        handle: crate::scan::ScanHandle,
        host: Uuid,
        plan: crate::scan::TargetedProbe,
    ) {
        let ports = plan
            .ports
            .iter()
            .map(u16::to_string)
            .collect::<Vec<_>>()
            .join(",");
        let protos = plan
            .protocols
            .iter()
            .map(|p| if *p == "opc_ua" { "opcua" } else { p })
            .collect::<Vec<_>>()
            .join(",");
        self.term.push(Tone::Quiet, String::new());
        self.term.command(format!(
            "ot-probe --host {} --ports {ports} --proto {protos}",
            plan.ip
        ));
        self.ot_run = Some(Run {
            handle,
            host,
            ip: plan.ip,
            ports: plan.ports,
            protocols: plan.protocols,
            started: Instant::now(),
            found: Vec::new(),
            closed: BTreeSet::new(),
            done: 0,
        });
        self.page = 0;
    }

    pub(super) fn poll_ot_check(&mut self, ctx: &egui::Context) {
        let Some(run) = self.ot_run.as_mut() else {
            return;
        };
        ctx.request_repaint_after(std::time::Duration::from_millis(100));
        let mut finished = None;
        while let Ok(event) = run.handle.events.try_recv() {
            match event {
                ScanEvent::Port { target, state, .. } if state != PortState::Open => {
                    run.closed.insert(target.port());
                }
                ScanEvent::Service {
                    target,
                    name,
                    detail,
                    fields,
                    at,
                    ..
                } => run.found.push(Found {
                    port: target.port(),
                    name,
                    detail,
                    fields,
                    at,
                }),
                ScanEvent::OtChecked {
                    target,
                    probe,
                    result,
                } => {
                    let tone = match result {
                        CheckResult::Found(_) => Tone::Good,
                        CheckResult::PortClosed | CheckResult::Closed => Tone::Warn,
                        _ => Tone::Quiet,
                    };
                    let text = match result {
                        CheckResult::Found(_) => "rozpoznano".to_owned(),
                        other => other.label(),
                    };
                    self.term.push(
                        tone,
                        format!(
                            "ot     {:<21}  {:<15}  {text}",
                            target.to_string(),
                            protocol_name(probe)
                        ),
                    );
                }
                ScanEvent::Progress { done, .. } => run.done = done,
                ScanEvent::Finished { status, .. } => finished = Some(status),
                _ => {}
            }
        }
        if finished.is_none() && !run.handle.is_finished() {
            return;
        }
        let Some(run) = self.ot_run.take() else {
            return;
        };
        let stopped = finished != Some(crate::model::ScanStatus::Complete);
        let summary = format!(
            "└─ ot-probe: {}{} × {}, {} rozpoznano, {} s",
            if stopped { "przerwano, " } else { "" },
            plural(run.ports.len(), "port", "porty", "portów"),
            plural(run.protocols.len(), "protokół", "protokoły", "protokołów"),
            run.found.len(),
            run.started.elapsed().as_secs()
        );
        self.term
            .finish_with(if stopped { Tone::Warn } else { Tone::Good }, summary);
        // Przerwane sprawdzenie nie oznacza portów jako sprawdzonych.
        let checked = if stopped {
            run.found.iter().map(|f| f.port).collect::<Vec<_>>()
        } else {
            run.ports.clone()
        };
        self.action(|s| s.store_ot_check(&run, &checked));
    }

    fn store_ot_check(&mut self, run: &Run, checked: &[u16]) -> Result<()> {
        // Wyniki zapisuje się w najnowszym skanie, w którym był host (przegląd może
        // składać się z kilku skanów w różnych segmentach).
        let index = (0..self.project.scans.len())
            .rev()
            .find(|&i| {
                self.project.scans[i]
                    .hosts
                    .iter()
                    .any(|h| h.id == run.host)
            })
            .context("Host nie występuje już w przeglądzie.")?;
        let review = &mut self.project.scans[index];
        let mut scan = review.scan.clone();
        let (services, observations) = apply(
            &mut scan,
            run.host,
            checked,
            &run.protocols,
            &run.closed,
            &run.found,
        );
        if services.is_empty() {
            return Ok(());
        }
        if let Some(db) = self.project.db.as_mut()
            && !db.is_read_only()
        {
            db.update_services(scan.id, run.host, &services, &observations)
                .context("Nie udało się zapisać wyników sprawdzenia w projekcie.")?;
        }
        *review = Review::new(scan, &review.hosts);
        self.project.rebuild();
        self.history.clear();
        self.refresh();
        self.message = format!(
            "Sprawdzono usługi OT na {}: rozpoznano {}.",
            run.ip,
            run.found.len()
        );
        if self.project.db.is_none() {
            self.message
                .push_str(" Zapisz projekt, aby zachować wyniki na dysku.");
        }
        Ok(())
    }

    /// Okno modalne wyboru portów i protokołów.
    pub(super) fn ot_check_window(&mut self, ctx: &egui::Context) {
        let Some(dialog) = self.ot_dialog.as_mut() else {
            return;
        };
        let p = self.p;
        let mut close = false;
        let mut run = false;
        let width = WIDTH.min(ctx.content_rect().width() - 32.);
        let max_height = ctx.content_rect().height() - 48.;
        let modal = egui::Modal::new(egui::Id::unique("ot-check"))
            .backdrop_color(C::from_black_alpha(if p.dark { 150 } else { 90 }))
            .frame(theme::card(&p).fill(p.card).inner_margin(Margin::same(20)))
            .show(ctx, |ui| {
                ui.set_width(width - 40.);
                ui.set_max_height(max_height);
                ui.spacing_mut().interact_size.y = 26.;
                ui.spacing_mut().item_spacing.y = 6.;
                ui.label(Text::new("Sprawdź usługi OT").font(bold(18.)).color(p.text));
                ui.label(Text::new(&dialog.title).color(p.muted));
                ui.add_space(6.);
                ui.horizontal(|ui| {
                    ui.label(Text::new("PORTY").font(bold(11.5)).color(p.muted));
                    ui.label(Text::new(dialog.counter()).size(12.).color(p.muted));
                    ui.with_layout(Flow::right_to_left(Align::Center), |ui| {
                        if ui.add(small(&p, "Odznacz wszystkie")).clicked() {
                            dialog.set_ports(false);
                        }
                        if ui.add(small(&p, "Zaznacz wszystkie")).clicked() {
                            dialog.set_ports(true);
                        }
                    });
                });
                let row = 24.;
                Frame::new()
                    .fill(p.raised)
                    .corner_radius(10)
                    .inner_margin(Margin::symmetric(12, 6))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ScrollArea::vertical()
                            .id_salt("ot-check-ports")
                            .max_height(row * 8.)
                            .auto_shrink([false, true])
                            .show(ui, |ui| {
                                ui.spacing_mut().item_spacing.y = 0.;
                                ui.spacing_mut().interact_size.y = row;
                                for (port, hint, chosen) in &mut dialog.ports {
                                    ui.horizontal(|ui| {
                                        ui.set_height(row);
                                        ui.checkbox(
                                            chosen,
                                            Text::new(format!("tcp/{port}"))
                                                .font(FontId::monospace(13.))
                                                .color(p.text),
                                        );
                                        if !hint.is_empty() {
                                            ui.label(
                                                Text::new(format!("podpowiedź: {hint}"))
                                                    .size(12.)
                                                    .color(p.muted),
                                            );
                                        }
                                    });
                                }
                            });
                    });
                ui.add_space(4.);
                ui.horizontal(|ui| {
                    ui.label(Text::new("PROTOKOŁY OT").font(bold(11.5)).color(p.muted));
                    ui.label(
                        Text::new(format!("{}/9", dialog.chosen_protocols().len()))
                            .size(12.)
                            .color(p.muted),
                    );
                    ui.with_layout(Flow::right_to_left(Align::Center), |ui| {
                        if ui.add(small(&p, "Odznacz wszystkie")).clicked() {
                            dialog.set_protocols(false);
                        }
                        if ui.add(small(&p, "Zaznacz wszystkie")).clicked() {
                            dialog.set_protocols(true);
                        }
                    });
                });
                ui.columns(2, |cols| {
                    for (i, ((_, name), on)) in
                        PROTOCOLS.iter().zip(&mut dialog.protocols).enumerate()
                    {
                        let col = &mut cols[i % 2];
                        col.spacing_mut().item_spacing.y = 6.;
                        theme::switch_row(&p, col, on, name);
                    }
                });
                ui.add_space(4.);
                ui.label(
                    Text::new("Tylko odczyt. Włączaj w uzgodnieniu z właścicielem instalacji.")
                        .size(12.5)
                        .color(p.warn),
                );
                ui.label(Text::new(dialog.summary()).size(12.5).color(p.muted));
                ui.add_space(6.);
                let buttons = vec2(ui.available_width(), theme::BUTTON_H);
                ui.allocate_ui_with_layout(buttons, Flow::right_to_left(Align::Center), |ui| {
                    let ready = dialog.can_run();
                    if ui
                        .add_enabled(ready, theme::primary(&p, "Sprawdź"))
                        .on_disabled_hover_text("Wybierz co najmniej jeden port i jeden protokół.")
                        .clicked()
                    {
                        run = true;
                    }
                    if ui.add(theme::ghost(&p, "Anuluj")).clicked() {
                        close = true;
                    }
                });
            });
        if modal.should_close() || close {
            self.ot_dialog = None;
        } else if run {
            self.action(Self::start_ot_check);
        }
    }
}

fn small<'a>(p: &theme::Palette, label: &'a str) -> Button<'a> {
    Button::new(Text::new(label).size(12.5).color(p.text))
        .fill(C::TRANSPARENT)
        .stroke(Stroke::new(1., p.border))
        .corner_radius(13.)
        .min_size(vec2(0., 26.))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dialog() -> Dialog {
        Dialog::new(
            Uuid::nil(),
            "192.0.2.10".parse().unwrap(),
            "PLC · 192.0.2.10".into(),
            vec![(10502, String::new()), (5000, "UPnP".into())],
        )
    }

    #[test]
    fn dialog_starts_with_ports_chosen_and_protocols_off() {
        let mut d = dialog();
        assert_eq!(d.chosen_ports(), vec![5000, 10502]);
        assert!(d.chosen_protocols().is_empty());
        assert_eq!(d.counter(), "wybrano 2 z 2");
        assert!(!d.can_run());
        d.set_protocols(true);
        assert_eq!(d.chosen_protocols().len(), 9);
        d.set_ports(false);
        assert_eq!(d.counter(), "wybrano 0 z 2");
        assert!(!d.can_run());
        d.set_protocols(false);
        d.ports[1].2 = true;
        d.protocols[4] = true;
        assert!(d.can_run());
        assert_eq!(d.counter(), "wybrano 1 z 2");
        assert_eq!(d.chosen_protocols(), vec!["opc_ua"]);
        assert!(d.summary().starts_with("1 port × 1 protokół = 1 zapytanie"));
        d.set_ports(true);
        d.protocols[0] = true;
        assert!(
            d.summary()
                .starts_with("2 porty × 2 protokoły = 4 zapytania")
        );
    }

    #[test]
    fn polish_plurals() {
        assert_eq!(plural(1, "port", "porty", "portów"), "1 port");
        assert_eq!(plural(3, "port", "porty", "portów"), "3 porty");
        assert_eq!(plural(5, "port", "porty", "portów"), "5 portów");
        assert_eq!(plural(12, "port", "porty", "portów"), "12 portów");
        assert_eq!(plural(22, "port", "porty", "portów"), "22 porty");
    }

    #[test]
    fn results_mark_found_and_checked_ports() {
        let host = Uuid::new_v4();
        let mut scan = Scan::new(0, crate::model::ScanStatus::Complete);
        for port in [5000, 10502, 22] {
            scan.services.push(Service {
                host_id: host,
                proto: "tcp".into(),
                port,
                state: PortState::Open,
                name: if port == 22 {
                    "SSH".into()
                } else {
                    String::new()
                },
                banner: "Otwarty port, usługa nieustalona".into(),
                at: 0,
            });
        }
        let found = [Found {
            port: 5000,
            name: "OPC UA".into(),
            detail: "OPC UA Hello".into(),
            fields: vec![(ObservationKey::Model, "S7-1500".into())],
            at: 7,
        }];
        let (changed, obs) = apply(
            &mut scan,
            host,
            &[5000, 10502],
            &["opc_ua", "modbus"],
            &BTreeSet::new(),
            &found,
        );
        assert_eq!(changed.len(), 2);
        let s5000 = scan.services.iter().find(|s| s.port == 5000).unwrap();
        assert_eq!(s5000.name, "OPC UA");
        assert!(s5000.banner.ends_with(SOURCE_NOTE));
        let s10502 = scan.services.iter().find(|s| s.port == 10502).unwrap();
        assert!(s10502.name.is_empty());
        assert!(
            s10502.banner.ends_with("sprawdzono: OPC UA, Modbus TCP"),
            "{}",
            s10502.banner
        );
        assert_eq!(obs.len(), 1);
        assert_eq!(obs[0].source, Source::OtCheck);
        // Ponowne sprawdzenie nie dokleja drugiego dopisku.
        apply(&mut scan, host, &[10502], &["s7"], &BTreeSet::new(), &[]);
        let s10502 = scan.services.iter().find(|s| s.port == 10502).unwrap();
        assert_eq!(s10502.banner.matches("sprawdzono").count(), 1);
        assert!(s10502.banner.ends_with("sprawdzono: Siemens S7"));
    }

    #[test]
    fn checked_service_is_saved_and_returns_after_reopening() -> Result<()> {
        let d = tempfile::tempdir()?;
        let path = d.path().join("projekt.nexora");
        let mut db = Store::create(&path, "Test")?;
        for r in super::super::state::sample(&AtomicBool::new(false))? {
            db.save_scan(&r.scan, &r.hosts)?;
        }
        drop(db);
        let ctx = egui::Context::default();
        let mut app = App::default();
        app.open(path.clone())?;
        let review = &app.project.reviews[app.current];
        let target = review
            .scan
            .services
            .iter()
            .find(|s| s.proto == "tcp" && s.state == PortState::Open)
            .cloned()
            .expect("open TCP port in the sample");
        let ip: IpAddr = review
            .scan
            .observations
            .iter()
            .find(|o| o.host_id == target.host_id && o.key == ObservationKey::Ip)
            .unwrap()
            .value
            .parse()?;
        let (tx, rx) = crossbeam_channel::unbounded();
        let addr = std::net::SocketAddr::new(ip, target.port);
        for event in [
            ScanEvent::Port {
                target: addr,
                state: PortState::Open,
                at: 1,
            },
            ScanEvent::Service {
                probe: "opcua",
                target: addr,
                proto: "tcp",
                state: PortState::Open,
                name: "OPC UA".into(),
                detail: "OPC UA Hello".into(),
                fields: vec![(ObservationKey::Firmware, "9.9".into())],
                source: Source::OtCheck,
                at: 2,
            },
            ScanEvent::OtChecked {
                target: addr,
                probe: "opcua",
                result: CheckResult::Found("OPC UA".into()),
            },
            ScanEvent::Finished {
                status: crate::model::ScanStatus::Complete,
                at: 3,
            },
        ] {
            tx.send(event)?;
        }
        app.begin_ot_check(
            crate::scan::ScanHandle::recorded(rx),
            target.host_id,
            crate::scan::TargetedProbe {
                ip,
                ports: vec![target.port],
                protocols: vec!["opc_ua"],
            },
        );
        assert!(app.busy());
        app.poll_ot_check(&ctx);
        assert!(!app.busy());
        assert!(app.term.contains("OPC UA           rozpoznano"));
        assert!(
            app.term
                .contains("└─ ot-probe: 1 port × 1 protokół, 1 rozpoznano")
        );
        let mut again = App::default();
        again.open(path)?;
        let review = &again.project.reviews[again.current];
        let saved = review
            .scan
            .services
            .iter()
            .filter(|s| s.host_id == target.host_id && s.proto == "tcp" && s.port == target.port)
            .collect::<Vec<_>>();
        assert_eq!(saved.len(), 1);
        assert_eq!(saved[0].name, "OPC UA");
        assert!(saved[0].banner.ends_with(SOURCE_NOTE));
        assert!(
            review
                .scan
                .observations
                .iter()
                .any(|o| o.host_id == target.host_id
                    && o.source == Source::OtCheck
                    && o.value == "9.9")
        );
        Ok(())
    }
}
